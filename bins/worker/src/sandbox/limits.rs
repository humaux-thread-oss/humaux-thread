//! `worker::sandbox::limits` — Configured processing budgets and lowered Linux resource limits.
//! Depends-on: crates=[libc]; services=[]; env=[]; modules=[worker::sandbox::frame, worker::sandbox::probe]
//! Called-by: [worker::sandbox, worker::sandbox::probe]
//! Invariants: [never raises inherited limits; core size is zero]
//! Spec: Baseline §4.3; ADR-0119

use std::{ffi::OsStr, time::Duration};

pub(super) struct Limits {
    pub(super) address_space: u64,
    pub(super) cpu_seconds: u64,
    pub(super) file_bytes: u64,
    pub(super) open_files: u64,
    pub(super) wall: Duration,
    pub(super) frame_bytes: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            address_space: 512 * 1024 * 1024,
            cpu_seconds: 60,
            file_bytes: u64::from(super::frame::MAX_FRAME),
            open_files: 32,
            wall: Duration::from_secs(65),
            frame_bytes: super::frame::MAX_FRAME,
        }
    }
}

impl Limits {
    pub(super) fn set(&mut self, flag: &OsStr, value: &OsStr) -> Option<()> {
        let value: u64 = value.to_str()?.parse().ok()?;
        match flag.to_str()? {
            "--address-space-bytes" if value > 0 => self.address_space = value,
            "--cpu-seconds" if value > 0 => self.cpu_seconds = value,
            "--file-bytes" if value > 0 => self.file_bytes = value,
            "--open-files" if value >= 3 => self.open_files = value,
            "--wall-ms" if value > 0 => self.wall = Duration::from_millis(value),
            "--frame-bytes" if (1..=u64::from(super::frame::MAX_FRAME)).contains(&value) => {
                self.frame_bytes = value as u32
            }
            _ => return None,
        }
        Some(())
    }
}

pub(super) fn install([as_bytes, cpu, file_bytes, fds]: [u64; 4]) -> std::io::Result<()> {
    for (resource, cap) in [
        (libc::RLIMIT_AS, as_bytes),
        (libc::RLIMIT_CPU, cpu),
        (libc::RLIMIT_FSIZE, file_bytes),
        (libc::RLIMIT_NOFILE, fds),
        (libc::RLIMIT_CORE, 0),
    ] {
        let mut value = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        super::probe::checked(unsafe { libc::getrlimit(resource, &mut value) } as _)?;
        let cap = cap.min(value.rlim_cur).min(value.rlim_max);
        value = libc::rlimit {
            rlim_cur: cap,
            rlim_max: cap,
        };
        super::probe::checked(unsafe { libc::setrlimit(resource, &value) } as _)?;
    }
    Ok(())
}
