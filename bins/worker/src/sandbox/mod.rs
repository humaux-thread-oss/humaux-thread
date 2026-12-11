//! `worker::sandbox` — Per-request exec, framed exchange and startup availability for parse-sandbox.
//! Depends-on: crates=[libc]; services=[subprocess(current_exe)]; env=[];
//!   modules=[worker::extract, worker::sandbox::frame, worker::sandbox::limits, worker::sandbox::probe, worker::scan]
//! Called-by: [worker::main, worker::scan]
//! Invariants: [no processing before sandbox installation; failed setup is WAITING]
//! Spec: Baseline §4.3; ADR-0119

use std::ffi::OsString;
use std::process::ExitCode;

pub(super) const WAITING: u8 = 75;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "aarch64", target_arch = "x86_64")
))]
pub(super) const POISON: u8 = 65;

pub(super) fn dispatch(args: impl Iterator<Item = OsString>) -> ExitCode {
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "aarch64", target_arch = "x86_64")
    ))]
    return linux::dispatch(args);
    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "aarch64", target_arch = "x86_64")
    )))]
    {
        drop(args);
        eprintln!("WAITING");
        ExitCode::from(WAITING)
    }
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "aarch64", target_arch = "x86_64")
))]
mod frame;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "aarch64", target_arch = "x86_64")
))]
mod limits;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "aarch64", target_arch = "x86_64")
))]
pub(super) mod probe;

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
pub(super) use linux::wait_for;

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
pub(super) fn budget_for_scanner(envelope: &std::path::Path) -> std::io::Result<(u64, u64)> {
    let budget = limits::scanner_budget(envelope)?;
    Ok((budget.memory_bytes, budget.address_bytes))
}

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
pub(super) fn read_frame(cap: u32) -> std::io::Result<Vec<u8>> {
    frame::read(std::io::stdin().lock(), cap)
}

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
pub(super) fn write_frame(reply: &[u8], cap: u32) -> std::io::Result<()> {
    frame::write(std::io::stdout().lock(), reply, cap)
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "aarch64", target_arch = "x86_64")
))]
mod linux {
    use super::{ExitCode, OsString, POISON, WAITING, frame, limits, limits::Limits, probe};
    use std::{
        env,
        ffi::OsStr,
        fs, io,
        io::Write,
        os::fd::AsRawFd,
        path::PathBuf,
        process::{Child, Command, ExitStatus, Stdio},
        thread,
        time::{Duration, Instant},
    };

    struct Settings {
        limits: Limits,
        session: Option<PathBuf>,
        cgroup: Option<PathBuf>,
    }

    pub(super) fn dispatch(mut args: impl Iterator<Item = OsString>) -> ExitCode {
        let Some(mode) = args.next() else {
            return report(64);
        };
        if mode == "--child" || mode == "--child-scratch" {
            return ExitCode::from(child(mode == "--child-scratch", args));
        }
        #[cfg(target_arch = "aarch64")]
        if mode == "--scanner-child" {
            return ExitCode::from(crate::scan::child(args));
        }
        let scanner = mode == "secret-scan" || mode == "--probe-secret-scan";
        let mut settings = Settings {
            limits: Limits::default(),
            session: None,
            cgroup: None,
        };
        while let Some(flag) = args.next() {
            let Some(value) = args.next() else {
                return report(64);
            };
            match flag.to_str() {
                // Both directories are server-owned, never taken from the document or its metadata.
                Some("--session-dir") if settings.session.is_none() => {
                    settings.session = Some(value.into())
                }
                Some("--cgroup") if settings.cgroup.is_none() => {
                    settings.cgroup = Some(value.into())
                }
                Some("--address-space-bytes") if scanner => return report(64),
                _ if settings.limits.set(&flag, &value).is_some() => (),
                _ => return report(64),
            }
        }
        if mode == "--probe-scanner-budget" {
            if cfg!(target_arch = "aarch64")
                && let Some(envelope) = settings.cgroup.as_deref()
                && let Ok(budget) = limits::scanner_budget(envelope)
            {
                println!(
                    "SCANNER_BUDGET_READY memory_max={} memory_swap_max=0 address_space={}",
                    budget.memory_bytes, budget.address_bytes
                );
                return ExitCode::SUCCESS;
            }
            return report(WAITING);
        }
        if mode == "--probe" {
            return match run(OsStr::new("probe"), probe::SAMPLE, &settings) {
                Ok(reply) if reply == probe::SAMPLE => {
                    println!("READY");
                    ExitCode::SUCCESS
                }
                _ => report(WAITING),
            };
        }
        if scanner {
            #[cfg(target_arch = "aarch64")]
            return match crate::scan::dispatch(
                mode == "--probe-secret-scan",
                settings.cgroup.as_deref(),
                [
                    settings.limits.cpu_seconds,
                    settings.limits.file_bytes,
                    settings.limits.open_files,
                ],
                settings.limits.frame_bytes,
                settings.limits.wall,
            ) {
                Ok(()) => ExitCode::SUCCESS,
                Err(code) => report(code),
            };
            #[cfg(not(target_arch = "aarch64"))]
            return report(WAITING);
        }
        if mode != "probe" && mode != "image-png" {
            return report(WAITING);
        }
        let cap = settings.limits.frame_bytes;
        let result = frame::read(io::stdin().lock(), cap)
            .map_err(|_| POISON)
            .and_then(|input| run(&mode, &input, &settings))
            .and_then(|reply| frame::write(io::stdout().lock(), &reply, cap).map_err(|_| POISON));
        match result {
            Ok(()) => ExitCode::SUCCESS,
            Err(code) => report(code),
        }
    }

    fn report(code: u8) -> ExitCode {
        eprintln!(
            "{}",
            match code {
                WAITING => "WAITING",
                POISON => "POISON",
                _ => "INVALID_ARGUMENT",
            }
        );
        ExitCode::from(code)
    }

    fn child(scratch: bool, mut args: impl Iterator<Item = OsString>) -> u8 {
        let Some(processor) = args.next() else {
            return WAITING;
        };
        let read_number = |value: OsString| value.to_str()?.parse::<u64>().ok();
        let Some(numbers) = args.map(read_number).collect::<Option<Vec<_>>>() else {
            return WAITING;
        };
        let [as_bytes, cpu, file_bytes, fds, frame_bytes] = numbers.as_slice() else {
            return WAITING;
        };
        let Ok(cap) = u32::try_from(*frame_bytes) else {
            return WAITING;
        };
        if env::vars_os().next().is_some()
            || probe::isolate(scratch, [*as_bytes, *cpu, *file_bytes, *fds]).is_err()
        {
            return WAITING;
        }
        let Ok(body) = frame::read(io::stdin().lock(), cap) else {
            return POISON;
        };
        if !probe::controls(scratch) {
            return WAITING;
        }
        let reply = match processor.to_str() {
            Some("probe") => body,
            Some("image-png") => match crate::extract::decode_png(&body) {
                Some(reply) => reply,
                None => return POISON,
            },
            _ => return WAITING,
        };
        if frame::write(io::stdout().lock(), &reply, cap).is_ok() {
            0
        } else {
            POISON
        }
    }

    fn run(processor: &OsStr, input: &[u8], settings: &Settings) -> Result<Vec<u8>, u8> {
        let limits = &settings.limits;
        // dep: subprocess(current_exe) — exec a fresh process before handling a document.
        let mut command = Command::new(env::current_exe().map_err(|_| WAITING)?);
        command
            .arg("parse-sandbox")
            .arg(if settings.session.is_some() {
                "--child-scratch"
            } else {
                "--child"
            })
            .arg(processor)
            .args(
                [
                    limits.address_space,
                    limits.cpu_seconds,
                    limits.file_bytes,
                    limits.open_files,
                    u64::from(limits.frame_bytes),
                ]
                .map(|n| n.to_string()),
            )
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        if let Some(dir) = &settings.session {
            command.current_dir(dir);
        }
        let start = Instant::now();
        let mut child = command.spawn().map_err(|_| WAITING)?;
        if let Some(dir) = &settings.cgroup {
            let moved = fs::OpenOptions::new()
                .write(true)
                .open(dir.join("cgroup.procs"))
                .and_then(|mut procs| {
                    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
                    probe::checked(
                        unsafe { libc::fstatfs(procs.as_raw_fd(), stat.as_mut_ptr()) } as _,
                    )?;
                    if unsafe { stat.assume_init() }.f_type as u32
                        != libc::CGROUP2_SUPER_MAGIC as u32
                    {
                        return Err(io::ErrorKind::InvalidInput.into());
                    }
                    write!(procs, "{}", child.id())
                });
            if moved.is_err() {
                let _ = child.kill();
                let _ = child.wait();
                return Err(WAITING);
            }
        }
        let stdin = child.stdin.take().expect("piped sandbox stdin");
        let stdout = child.stdout.take().expect("piped sandbox stdout");
        let cap = limits.frame_bytes;
        thread::scope(|scope| {
            let exchange = scope.spawn(move || {
                frame::write(stdin, input, cap)?;
                frame::read(stdout, cap)
            });
            let status = wait_for(&mut child, start, limits.wall)?;
            match status.code() {
                Some(0) => exchange.join().map_err(|_| POISON)?.map_err(|_| POISON),
                Some(code) if code == i32::from(WAITING) => Err(WAITING),
                _ => Err(POISON),
            }
        })
    }

    pub(crate) fn wait_for(
        child: &mut Child,
        start: Instant,
        wall: Duration,
    ) -> Result<ExitStatus, u8> {
        loop {
            match child.try_wait() {
                Ok(Some(status)) => return Ok(status),
                Ok(None) if start.elapsed() < wall => thread::sleep(Duration::from_millis(5)),
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(POISON);
                }
            }
        }
    }
}
