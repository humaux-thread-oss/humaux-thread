//! `worker::scan` — Fixed Gitleaks processor for one complete C-M17-3 text unit.
//! Depends-on: crates=[ciborium, libc, serde, serde_json, sha2]; services=[subprocess(current_exe), subprocess(gitleaks)]; env=[]; modules=[worker::sandbox, worker::sandbox::frame, worker::sandbox::limits, worker::sandbox::probe]
//! Called-by: [worker::sandbox]
//! Invariants: [file identity is verified before isolated exec; incomplete scans never return text]
//! Spec: ADR-0118 D-A/B/C; ADR-0119 D-A

use super::{POISON, WAITING, frame, limits, limits::Limits, probe, wait_for};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    env,
    ffi::OsString,
    fs::{File, OpenOptions},
    io::{self, Cursor, Read, Seek, Write},
    ops::Range,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            fs::{MetadataExt, OpenOptionsExt},
            process::ExitStatusExt,
        },
    },
    path::Path,
    process::{Command, Stdio},
    ptr, thread,
    time::Instant,
};

const SCANNER: &str = "/usr/local/bin/gitleaks";
const FINDING: i32 = 23;
// A seekable stdin and this cap keep the unit within Gitleaks 8.30.1's 100,000-byte fragment.
const UNIT_BYTES: u32 = 64 * 1024;
const REPORT_BYTES: u64 = 1024 * 1024;
const LOG_BYTES: u64 = 16 * 1024;
const INPUT_SEALS: i32 =
    libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE;

#[derive(Serialize)]
struct ScanReply {
    scan_state: &'static str,
    text: Option<String>,
    counts: BTreeMap<String, u32>,
}

impl ScanReply {
    fn unknown() -> Self {
        Self {
            scan_state: "unknown",
            text: None,
            counts: BTreeMap::new(),
        }
    }
}

pub(super) fn dispatch(
    startup_probe: bool,
    envelope: Option<&Path>,
    limits: &Limits,
) -> Result<(), u8> {
    let envelope = envelope.ok_or(WAITING)?;
    let budget = limits::scanner_budget(envelope).map_err(|_| WAITING)?;
    if startup_probe {
        let sample = ["gh", "p_", "RkqFzVpLwNyHtBvDgXsWuCePjMoTnAiSyEkl"].concat();
        let (result, pid) = run(sample, envelope, &budget, limits).map_err(|_| WAITING)?;
        if result.scan_state == "redacted" && result.counts.get("github-pat") == Some(&1) {
            println!(
                "READY pid={pid} memory_max={} memory_swap_max=0 address_space={}",
                budget.memory_bytes, budget.address_bytes
            );
            return Ok(());
        }
        return Err(WAITING);
    }
    let result = match read_unit(limits.frame_bytes) {
        Some(unit) => {
            if let Some((first, second)) = unit.split_at_checked(48) {
                let first = run(first.to_owned(), envelope, &budget, limits)?.0;
                let second = run(second.to_owned(), envelope, &budget, limits)?.0;
                if first.scan_state == "clean" && second.scan_state == "clean" {
                    ScanReply { scan_state: "clean", text: Some(unit), counts: BTreeMap::new() }
                } else {
                    ScanReply::unknown()
                }
            } else {
                run(unit, envelope, &budget, limits)?.0
            }
        },
        None => ScanReply::unknown(),
    };
    let mut encoded = Vec::new();
    ciborium::into_writer(&result, &mut encoded).map_err(|_| POISON)?;
    frame::write(io::stdout().lock(), &encoded, limits.frame_bytes).map_err(|_| POISON)
}

fn read_unit(frame_cap: u32) -> Option<String> {
    let body = frame::read(io::stdin().lock(), frame_cap.min(UNIT_BYTES + 5)).ok()?;
    let mut reader = Cursor::new(&body);
    let text: String = ciborium::from_reader(&mut reader).ok()?;
    (reader.position() == body.len() as u64 && text.len() <= UNIT_BYTES as usize).then_some(text)
}

fn run(
    unit: String,
    envelope: &Path,
    budget: &limits::ScannerBudget,
    limits: &Limits,
) -> Result<(ScanReply, u32), u8> {
    let stdin = sealed_input(unit.as_bytes()).map_err(|_| WAITING)?;
    // dep: subprocess(current_exe) — install isolation in a fresh child before executing the scanner.
    let mut command = Command::new(env::current_exe().map_err(|_| WAITING)?);
    command
        .args(["parse-sandbox", "--scanner-child"])
        .arg(envelope)
        .args(
            [
                budget.address_bytes,
                limits.cpu_seconds,
                limits.file_bytes,
                limits.open_files,
            ]
            .map(|value| value.to_string()),
        )
        .current_dir("/")
        .env_clear()
        .stdin(stdin)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let start = Instant::now();
    let mut child = command.spawn().map_err(|_| WAITING)?;
    let pid = child.id();
    let stdout = child.stdout.take().expect("piped scanner stdout");
    let stderr = child.stderr.take().expect("piped scanner stderr");
    thread::scope(|scope| {
        let output = scope.spawn(move || bounded(stdout, REPORT_BYTES));
        let logs = scope.spawn(move || bounded(stderr, LOG_BYTES));
        let status = wait_for(&mut child, start, limits.wall)?;
        if status.code() == Some(i32::from(WAITING)) {
            return Err(WAITING);
        }
        if matches!(status.signal(), Some(libc::SIGXCPU | libc::SIGXFSZ)) {
            return Err(POISON);
        }
        let output = output.join().ok().flatten();
        let logs = logs.join().ok().flatten();
        let result = status
            .code()
            .zip(output)
            .zip(logs)
            .and_then(|((code, output), logs)| {
                let receipt = format!(
                    "SCANNER_START {pid} {} 0 {}",
                    budget.memory_bytes, budget.address_bytes
                );
                let logs = std::str::from_utf8(&logs).ok()?;
                if logs.lines().next()? != receipt {
                    return None;
                }
                result(unit, code, &output, logs)
            })
            .unwrap_or_else(ScanReply::unknown);
        Ok((result, pid))
    })
}

fn sealed_input(bytes: &[u8]) -> io::Result<File> {
    let fd = probe::checked(unsafe {
        libc::syscall(
            libc::SYS_memfd_create,
            c"scan-input".as_ptr(),
            libc::MFD_CLOEXEC | libc::MFD_NOEXEC_SEAL | libc::MFD_ALLOW_SEALING,
        )
    })?;
    let mut file = unsafe { File::from_raw_fd(fd as _) };
    file.write_all(bytes)?;
    file.rewind()?;
    probe::checked(unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, INPUT_SEALS) } as _)?;
    Ok(file)
}

fn bounded(reader: impl Read, cap: u64) -> Option<Vec<u8>> {
    let mut data = Vec::new();
    reader.take(cap + 1).read_to_end(&mut data).ok()?;
    (data.len() as u64 <= cap).then_some(data)
}

pub(super) fn child(args: impl Iterator<Item = OsString>) -> u8 {
    fn exec(mut args: impl Iterator<Item = OsString>) -> Option<()> {
        let envelope = args.next()?;
        let args = args
            .map(|arg| arg.to_str()?.parse().ok())
            .collect::<Option<Vec<u64>>>()?;
        let limits: [u64; 4] = args.try_into().ok()?;
        if env::vars_os().next().is_some() {
            return None;
        }
        probe::close_descriptors(3).ok()?;
        if !input_is_sealed() {
            return None;
        }
        let budget = limits::scanner_budget(Path::new(&envelope)).ok()?;
        if limits[0] != budget.address_bytes {
            return None;
        }
        let scanner = locked_executable().ok()?;
        probe::isolate_scanner(scanner.as_raw_fd(), limits).ok()?;
        if !probe::controls(false) {
            return None;
        }
        writeln!(
            io::stderr().lock(),
            "SCANNER_START {} {} 0 {}",
            std::process::id(),
            budget.memory_bytes,
            budget.address_bytes
        )
        .ok()?;
        // dep: subprocess(gitleaks) — Landlock only grants execution to the checked inode.
        let args = [
            c"gitleaks",
            c"stdin",
            c"--no-banner",
            c"--no-color",
            c"--ignore-gitleaks-allow",
            c"--gitleaks-ignore-path=/dev/null/.gitleaksignore",
            c"--max-target-megabytes=0",
            c"--max-archive-depth=0",
            c"--redact=100",
            c"--report-format=json",
            c"--report-path=-",
            c"--exit-code=23",
        ]
        .map(std::ffi::CStr::as_ptr);
        let argv = args.into_iter().chain([ptr::null()]).collect::<Vec<_>>();
        let env = [
            c"GITLEAKS_CONFIG_TOML=[extend]\nuseDefault=true".as_ptr(),
            ptr::null(),
        ];
        unsafe {
            libc::syscall(
                libc::SYS_execveat,
                scanner.as_raw_fd(),
                c"".as_ptr(),
                argv.as_ptr(),
                env.as_ptr(),
                libc::AT_EMPTY_PATH,
            );
        }
        None
    }
    let _ = exec(args);
    WAITING
}

fn input_is_sealed() -> bool {
    let fd = io::stdin().as_raw_fd();
    let seals = unsafe { libc::fcntl(fd, libc::F_GET_SEALS) };
    let required = INPUT_SEALS | libc::F_SEAL_EXEC;
    if seals < 0 || seals & required != required {
        return false;
    }
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    if unsafe { libc::fstat(fd, stat.as_mut_ptr()) } != 0 {
        return false;
    }
    (0..=i64::from(UNIT_BYTES)).contains(&unsafe { stat.assume_init() }.st_size)
}

fn locked_executable() -> io::Result<File> {
    let mut scanner = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(SCANNER)?;
    let meta = scanner.metadata()?;
    if !meta.is_file()
        || meta.uid() != 0
        || meta.mode() & 0o7222 != 0
        || meta.len() > 64 * 1024 * 1024
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let expected = include_str!("../../../release.lock")
        .lines()
        .find_map(|line| line.strip_suffix("  gitleaks"))
        .ok_or(io::ErrorKind::InvalidData)?;
    let mut digest = Sha256::new();
    let mut buffer = [0; 16 * 1024];
    let mut input = (&mut scanner).take(meta.len() + 1);
    loop {
        let count = input.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        digest.update(&buffer[..count]);
    }
    if input.limit() != 1 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let actual: String = digest
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    if actual != expected {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(scanner)
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Finding {
    #[serde(rename = "RuleID")]
    rule: String,
    start_line: usize,
    end_line: usize,
    start_column: usize,
    end_column: usize,
}

fn result(unit: String, code: i32, report: &[u8], log: &str) -> Option<ScanReply> {
    if !matches!(code, 0 | FINDING) {
        return None;
    }
    let mut lengths = log.lines().filter_map(|line| {
        let (_, summary) = line.split_once("scanned ~")?;
        let (bytes, _) = summary.split_once(" bytes (")?;
        bytes.parse::<usize>().ok()
    });
    if lengths.next()? != unit.len() || lengths.next().is_some() {
        return None;
    }
    let findings: Option<Vec<Finding>> = serde_json::from_slice(report).ok()?;
    let findings = findings.unwrap_or_default();
    if code == 0 && findings.is_empty() {
        return Some(ScanReply {
            scan_state: "clean",
            text: Some(unit),
            counts: BTreeMap::new(),
        });
    }
    if code != FINDING || findings.is_empty() {
        return None;
    }
    let (text, counts) = redact(&unit, findings)?;
    Some(ScanReply {
        scan_state: "redacted",
        text: Some(text),
        counts,
    })
}

fn redact(unit: &str, findings: Vec<Finding>) -> Option<(String, BTreeMap<String, u32>)> {
    // Gitleaks counts its first one-based column from the preceding newline on later lines.
    let bases: Vec<_> = std::iter::once(0)
        .chain(unit.match_indices('\n').map(|(index, _)| index))
        .collect();
    let mut matches = Vec::<(Range<usize>, String)>::new();
    let mut counts = BTreeMap::new();
    for finding in findings {
        if !finding
            .rule
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            || finding.rule.is_empty()
        {
            return None;
        }
        let start = bases
            .get(finding.start_line.checked_sub(1)?)?
            .checked_add(finding.start_column.checked_sub(1)?)?;
        let end = bases
            .get(finding.end_line.checked_sub(1)?)?
            .checked_add(finding.end_column)?;
        if start >= end || unit.get(start..end).is_none() {
            return None;
        }
        *counts.entry(finding.rule.clone()).or_default() += 1;
        matches.push((start..end, finding.rule));
    }
    matches.sort_unstable_by(|left, right| (left.0.start, &left.1).cmp(&(right.0.start, &right.1)));
    let mut text = String::with_capacity(unit.len());
    let mut cursor = 0;
    for (range, rule) in matches {
        if range.start >= cursor {
            text.push_str(&unit[cursor..range.start]);
            text.push_str("[REDACTED:");
            text.push_str(&rule);
            text.push(']');
        }
        cursor = cursor.max(range.end);
    }
    text.push_str(&unit[cursor..]);
    Some((text, counts))
}
