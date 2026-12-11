//! `worker::main` — `humaux-worker` 进程入口（最小必要进程集见 §4.2；admin 探针契约见 §4.4）。
//! Depends-on: crates=[]; services=[]; env=[]; modules=[worker::extract, worker::sandbox]
//! Called-by: [process(humaux-worker)]
//! Invariants: []
//! Spec: Baseline §4; §4.2; §4.4; §67.2

#[cfg(all(
    target_os = "linux",
    any(target_arch = "aarch64", target_arch = "x86_64")
))]
mod extract;
mod sandbox;
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
mod scan;

fn main() -> std::process::ExitCode {
    let mut args = std::env::args_os().skip(1);
    if args.next().as_deref() == Some(std::ffi::OsStr::new("parse-sandbox")) {
        return sandbox::dispatch(args);
    }
    // T 后续任务接线；进程职责与凭证边界以 §4 / §67.2 为准。
    println!("humaux-worker: not wired yet (Phase 0 scaffold)");
    std::process::ExitCode::SUCCESS
}
