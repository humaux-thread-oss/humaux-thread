//! `worker::sandbox::probe` — Installs and exercises the Linux isolation primitives.
//! Depends-on: crates=[libc]; services=[]; env=[]; modules=[worker::sandbox::limits]
//! Called-by: [worker::sandbox, worker::sandbox::limits]
//! Invariants: [Landlock ABI >= 4; seccomp allowlist; only frame descriptors survive setup]
//! Spec: Baseline §4.3; ADR-0119

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

pub(super) const SAMPLE: &[u8] = b"\x45probe";

pub(super) fn checked(result: libc::c_long) -> io::Result<libc::c_long> {
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(result)
    }
}

pub(super) fn isolate(scratch: bool, limits: [u64; 4]) -> io::Result<()> {
    // ADR-0119: drop ambient descriptors before Landlock, which cannot revoke an open file.
    checked(unsafe { libc::syscall(libc::SYS_close_range, 2_u32, u32::MAX, 0_u32) })?;
    checked(unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } as _)?;
    checked(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } as _)?;
    landlock(scratch)?;
    super::limits::install(limits)?;
    seccomp()
}

fn landlock(scratch: bool) -> io::Result<()> {
    let abi = checked(unsafe { libc::syscall(libc::SYS_landlock_create_ruleset, 0, 0, 1) })?;
    if abi < 4 {
        return Err(io::ErrorKind::Unsupported.into());
    }
    // ABI 4 handles FS bits 0–14 and TCP bind/connect. No port is granted.
    let attr = [(1_u64 << 15) - 1, 3_u64];
    let rules = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            attr.as_ptr(),
            size_of_val(&attr),
            0,
        )
    };
    let rules = unsafe { OwnedFd::from_raw_fd(checked(rules)? as _) };
    if scratch {
        #[repr(C, packed)]
        struct PathRule {
            access: u64,
            fd: i32,
        }
        let root =
            checked(unsafe { libc::open(c".".as_ptr(), libc::O_PATH | libc::O_DIRECTORY) } as _)?;
        let root = unsafe { OwnedFd::from_raw_fd(root as _) };
        let path = PathRule {
            // Read/write/list/remove, make dirs/files, rename and truncate. No execution or special files.
            access: 0x01fe | (1 << 13) | (1 << 14),
            fd: root.as_raw_fd(),
        };
        checked(unsafe {
            libc::syscall(libc::SYS_landlock_add_rule, rules.as_raw_fd(), 1, &path, 0)
        })?;
    }
    checked(unsafe { libc::syscall(libc::SYS_landlock_restrict_self, rules.as_raw_fd(), 0) })?;
    Ok(())
}

fn seccomp() -> io::Result<()> {
    #[cfg(target_arch = "aarch64")]
    const AUDIT_ARCH: u32 = 0xc000_00b7;
    #[cfg(target_arch = "x86_64")]
    const AUDIT_ARCH: u32 = 0xc000_003e;
    let load = |k| libc::sock_filter {
        code: 0x20,
        jt: 0,
        jf: 0,
        k,
    };
    let eq = |k, jt, jf| libc::sock_filter {
        code: 0x15,
        jt,
        jf,
        k,
    };
    let ret = |k| libc::sock_filter {
        code: 0x06,
        jt: 0,
        jf: 0,
        k,
    };
    let mut filter = vec![
        load(4),
        eq(AUDIT_ARCH, 1, 0),
        ret(libc::SECCOMP_RET_KILL_PROCESS),
        load(0),
    ];
    for syscall in [
        libc::SYS_read,
        libc::SYS_write,
        libc::SYS_readv,
        libc::SYS_writev,
        libc::SYS_close,
        libc::SYS_openat,
        libc::SYS_fstat,
        libc::SYS_lseek,
        libc::SYS_pread64,
        libc::SYS_pwrite64,
        libc::SYS_getdents64,
        libc::SYS_mkdirat,
        libc::SYS_unlinkat,
        libc::SYS_renameat2,
        libc::SYS_ftruncate,
        libc::SYS_brk,
        libc::SYS_mmap,
        libc::SYS_munmap,
        libc::SYS_mprotect,
        libc::SYS_mremap,
        libc::SYS_madvise,
        libc::SYS_clock_gettime,
        libc::SYS_getrandom,
        libc::SYS_futex,
        libc::SYS_rt_sigreturn,
        libc::SYS_exit,
        libc::SYS_exit_group,
    ] {
        filter.extend([eq(syscall as u32, 0, 1), ret(libc::SECCOMP_RET_ALLOW)]);
    }
    filter.push(ret(libc::SECCOMP_RET_ERRNO | libc::EPERM as u32));
    let program = libc::sock_fprog {
        len: filter.len() as _,
        filter: filter.as_mut_ptr(),
    };
    checked(
        unsafe { libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, &program) } as _,
    )?;
    Ok(())
}

pub(super) fn controls(scratch: bool) -> bool {
    for family in [libc::AF_INET, libc::AF_INET6] {
        let fd = unsafe { libc::socket(family, libc::SOCK_STREAM, 0) };
        if fd >= 0 {
            unsafe { libc::close(fd) };
            return false;
        }
        if io::Error::last_os_error().raw_os_error() != Some(libc::EPERM) {
            return false;
        }
    }
    matches!(std::fs::File::open("/dev/null"), Err(e) if e.raw_os_error() == Some(libc::EACCES))
        && (!scratch || std::fs::File::open(".").is_ok())
}
