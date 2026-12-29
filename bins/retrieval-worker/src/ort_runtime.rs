//! `retrieval-worker::ort_runtime` — process-wide ONNX Runtime owner shared by the rerank and local-embed lanes.
//! Depends-on: crates=[ort]; services=[]; env=[]; modules=[]
//! Called-by: [retrieval-worker::local_embed, retrieval-worker::rerank]
//! Invariants: [one `ort::init_from` per process; a later call with a different absolute library path is refused;
//!   a relative or empty path is refused before the library is loaded]
//! Spec: ADR-0084 D-B; ADR-0140
//!
//! `ort` allows one environment per process. Both lanes call [`init_once`] with the deployment's absolute
//! `onnxruntime_path`. The first successful call loads that library and commits the environment; a later call with
//! the same path reuses it; a later call with a different path fails closed.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use ort::environment::Environment;

struct RuntimeOwner {
    path: PathBuf,
    environment: Environment,
}

static OWNER: Mutex<Option<RuntimeOwner>> = Mutex::new(None);

/// Path-guard used by [`init_once`] and by unit tests that must not load a real dylib.
pub(crate) fn path_guard(initialized: Option<&Path>, requested: &Path) -> Result<bool, String> {
    if requested.as_os_str().is_empty() || !requested.is_absolute() {
        return Err(
            "onnxruntime path: an absolute path is required (relative or empty paths are refused)"
                .to_owned(),
        );
    }
    match initialized {
        None => Ok(false),
        Some(current) if current == requested => Ok(true),
        Some(current) => Err(format!(
            "onnxruntime path conflict: already initialized from {}, refused {}",
            current.display(),
            requested.display()
        )),
    }
}

/// Loads ONNX Runtime from `onnxruntime_path` once per process. A matching re-entry is a no-op.
pub fn init_once(onnxruntime_path: &Path) -> Result<(), String> {
    let mut owner = OWNER
        .lock()
        .map_err(|_| "onnxruntime: a previous init panicked; restart the worker".to_owned())?;
    let already = path_guard(
        owner.as_ref().map(|runtime| runtime.path.as_path()),
        onnxruntime_path,
    )?;
    if already {
        return Ok(());
    }
    let environment = ort::init_from(onnxruntime_path)
        .map_err(|error| {
            format!(
                "onnxruntime library {}: {error}",
                onnxruntime_path.display()
            )
        })?
        .with_name("humaux-retrieval-worker")
        .with_telemetry(false)
        .build()
        .map_err(|error| format!("onnxruntime: {error}"))?;
    *owner = Some(RuntimeOwner {
        path: onnxruntime_path.to_path_buf(),
        environment,
    });
    Ok(())
}

/// The committed process environment. [`init_once`] must have succeeded first.
pub(crate) fn environment() -> Result<Environment, String> {
    let owner = OWNER
        .lock()
        .map_err(|_| "onnxruntime: a previous init panicked; restart the worker".to_owned())?;
    owner
        .as_ref()
        .map(|runtime| runtime.environment.clone())
        .ok_or_else(|| "onnxruntime: init_once has not loaded a library".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn a_relative_or_empty_path_is_refused() {
        let relative = path_guard(None, Path::new("lib/libonnxruntime.so"))
            .expect_err("a relative library path is refused");
        assert!(relative.contains("absolute"), "{relative}");
        let empty = path_guard(None, Path::new("")).expect_err("an empty library path is refused");
        assert!(empty.contains("absolute"), "{empty}");
        let via_init = init_once(Path::new("libonnxruntime.so"))
            .expect_err("init_once refuses a relative path before loading");
        assert!(via_init.contains("absolute"), "{via_init}");
    }

    #[test]
    fn same_path_reentry_succeeds_without_a_dylib() {
        let path = Path::new("/opt/humaux/libonnxruntime.so");
        assert!(!path_guard(None, path).expect("first absolute path needs init"));
        assert!(
            path_guard(Some(path), path).expect("the same absolute path re-enters"),
            "same-path re-entry is a no-op"
        );
    }

    #[test]
    fn a_conflicting_path_is_refused() {
        let first = Path::new("/opt/humaux/libonnxruntime.so");
        let other = Path::new("/opt/humaux/other/libonnxruntime.so");
        let error =
            path_guard(Some(first), other).expect_err("a different library path is refused");
        assert!(error.contains("conflict"), "{error}");
        assert!(error.contains("/opt/humaux/libonnxruntime.so"), "{error}");
        assert!(
            error.contains("/opt/humaux/other/libonnxruntime.so"),
            "{error}"
        );
    }
}
