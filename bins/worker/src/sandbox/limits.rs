//! `worker::sandbox::limits` — Configured processing budgets and lowered Linux resource limits.
//! Depends-on: crates=[libc]; services=[]; env=[]; modules=[worker::sandbox::frame, worker::sandbox::probe]
//! Called-by: [worker::sandbox, worker::sandbox::probe, worker::scan]
//! Invariants: [never raises inherited limits; core size is zero]
//! Spec: Baseline §4.3; ADR-0119

use std::{ffi::OsStr, fs, io, os::fd::AsRawFd, path::Path, time::Duration};

const WORKER_MEMORY_BYTES: u64 = 512 * 1024 * 1024;
const SCANNER_ADDRESS_BYTES: u64 = 6 * 1024 * 1024 * 1024;
const CGROUP_ROOT: &str = "/sys/fs/cgroup";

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

pub(super) struct ScannerBudget {
    pub(super) memory_bytes: u64,
    pub(super) address_bytes: u64,
}

pub(super) fn scanner_budget(envelope: &Path) -> io::Result<ScannerBudget> {
    let root = Path::new(CGROUP_ROOT);
    let envelope = fs::canonicalize(envelope)?;
    let membership = fs::read_to_string("/proc/self/cgroup")?;
    let member = membership
        .lines()
        .find_map(|line| line.strip_prefix("0::/"))
        .ok_or_else(unproved_budget)?;
    let member = fs::canonicalize(root.join(member))?;
    if envelope == root || !envelope.starts_with(root) || !member.starts_with(&envelope) {
        return Err(unproved_budget());
    }
    require_cgroup_v2(root)?;
    // A namespace projection of a non-root group hides its budget ancestors.
    match fs::symlink_metadata(root.join("memory.max")) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Ok(_) => return Err(unproved_budget()),
        Err(error) => return Err(error),
    }

    let (memory_bytes, swap_bytes) = effective_memory(&member, root)?;
    if !(1..=WORKER_MEMORY_BYTES).contains(&memory_bytes)
        || swap_bytes != 0
        || fs::read_to_string(envelope.join("memory.swap.current"))?.trim() != "0"
        || fs::read_to_string(envelope.join("memory.oom.group"))?.trim() != "1"
        || fs::read_to_string("/proc/self/oom_score_adj")?.trim() == "-1000"
    {
        return Err(unproved_budget());
    }
    // The named envelope bounds all concurrent requests, even if a leaf is tighter.
    let (envelope_memory, envelope_swap) = effective_memory(&envelope, root)?;
    if envelope_memory > WORKER_MEMORY_BYTES || envelope_swap != 0 {
        return Err(unproved_budget());
    }
    let mut inherited = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    super::probe::checked(unsafe { libc::getrlimit(libc::RLIMIT_AS, &mut inherited) } as _)?;
    if inherited.rlim_cur.min(inherited.rlim_max) < SCANNER_ADDRESS_BYTES {
        return Err(unproved_budget());
    }
    Ok(ScannerBudget {
        memory_bytes,
        address_bytes: SCANNER_ADDRESS_BYTES,
    })
}

fn effective_memory(group: &Path, root: &Path) -> io::Result<(u64, u64)> {
    let mut memory = u64::MAX;
    let mut swap = u64::MAX;
    for ancestor in group.ancestors().take_while(|path| *path != root) {
        require_cgroup_v2(ancestor)?;
        match read_cgroup_limit(ancestor, "memory.max") {
            Ok(limit) => memory = memory.min(limit),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let parent = ancestor.parent().ok_or_else(unproved_budget)?;
                let controllers = fs::read_to_string(parent.join("cgroup.subtree_control"))?;
                if controllers
                    .split_whitespace()
                    .any(|controller| controller == "memory")
                {
                    return Err(error);
                }
                continue;
            }
            Err(error) => return Err(error),
        }
        swap = swap.min(read_cgroup_limit(ancestor, "memory.swap.max")?);
    }
    Ok((memory, swap))
}

fn read_cgroup_limit(group: &Path, name: &str) -> io::Result<u64> {
    let value = fs::read_to_string(group.join(name))?;
    // Linux cgroup v2 emits a newline-terminated limit record.
    match value.as_str() {
        "max\n" => Ok(u64::MAX),
        limit => limit
            .strip_suffix('\n')
            .ok_or_else(unproved_budget)?
            .parse()
            .map_err(|_| unproved_budget()),
    }
}

fn require_cgroup_v2(path: &Path) -> io::Result<()> {
    let directory = fs::File::open(path)?;
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    super::probe::checked(unsafe { libc::fstatfs(directory.as_raw_fd(), stat.as_mut_ptr()) } as _)?;
    if unsafe { stat.assume_init() }.f_type as u32 != libc::CGROUP2_SUPER_MAGIC as u32 {
        return Err(unproved_budget());
    }
    Ok(())
}

fn unproved_budget() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "scanner resource budget is unproved",
    )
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
        let value = libc::rlimit {
            rlim_cur: cap,
            rlim_max: cap,
        };
        super::probe::checked(unsafe { libc::setrlimit(resource, &value) } as _)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn m17_scanner_budget_keeps_parser_address_limit() {
        assert_eq!(super::Limits::default().address_space, 536_870_912);
    }
}
