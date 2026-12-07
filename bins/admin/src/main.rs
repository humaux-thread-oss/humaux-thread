//! `admin::main` — `humaux-admin` 进程入口（最小必要进程集见 §4.2；探针契约见 §4.4）。
//! Depends-on: crates=[humaux-adapters, humaux-telemetry]; services=[]; env=[CARGO_PKG_VERSION, HUMAUX_BUILD_GIT_SHA, HUMAUX_BUILD_TIME];
//!   modules=[adapters::postgres, admin::mechanism, admin::probe, admin::render, humaux-telemetry]
//! Called-by: [process(humaux-admin)]
//! Invariants: [`version` / `--version` read no configuration and exit 2 rather than print a sha the build does not
//!   carry]
//! Spec: Baseline §1.14; §4.2; §4.4; ADR-0003; ADR-0061 D-J; ADR-0066 D-D
//!
//! §1.14: registry rendering is separate from `q` because it does not have the §4.4 probe envelope.

mod cell_resources;
mod mechanism;
mod ops_status;
mod probe;
mod render;
mod tls_expiry;

fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let factory = humaux_adapters::postgres::ADMIN_POOL_FACTORY;
    let code = match args.get(1).map(String::as_str) {
        Some("mechanism") => match args.get(2).map(String::as_str) {
            Some("status") => mechanism::status(&args[3..], factory),
            _ => usage(),
        },
        Some("render") => match args.get(2).map(String::as_str) {
            Some("mechanism-registry") => render::mechanism_registry(&args[3..], factory),
            _ => usage(),
        },
        Some("q") => match args.get(2) {
            Some(name) => probe::run(name, &args[3..], factory),
            None => usage(),
        },
        Some("version" | "--version") if args.len() == 2 => {
            return humaux_telemetry::version_mode(
                "humaux-admin",
                env!("CARGO_PKG_VERSION"),
                option_env!("HUMAUX_BUILD_GIT_SHA"),
                option_env!("HUMAUX_BUILD_TIME"),
            );
        }
        _ => usage(),
    };
    std::process::ExitCode::from(u8::try_from(code).unwrap_or(1))
}

fn usage() -> i32 {
    eprintln!(
        "usage: humaux-admin <render mechanism-registry [--deployment ID --cell ID] | mechanism status --deployment ID --cell ID | q <name> | version | --version>"
    );
    2
}
