use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Once;

static BUILD_ONCE: Once = Once::new();

pub fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

pub fn guest_dir(name: &str) -> PathBuf {
    repo_root().join("guests").join(name)
}

pub fn ensure_guests_built() {
    BUILD_ONCE.call_once(|| {
        let guests_root = repo_root().join("guests");
        let status = Command::new("cargo")
            .args(["build", "--release", "--target", "wasm32-wasip2"])
            .current_dir(&guests_root)
            .status()
            .expect("failed to invoke cargo build for guests");
        assert!(status.success(), "guests cargo build failed");
    });
}

pub fn guest_wasm(name: &str) -> Vec<u8> {
    ensure_guests_built();
    let crate_name = name.replace('-', "_");
    let wasm_path = repo_root()
        .join("guests")
        .join("target")
        .join("wasm32-wasip2")
        .join("release")
        .join(format!("{crate_name}.wasm"));
    std::fs::read(&wasm_path).unwrap_or_else(|e| {
        panic!(
            "failed to read compiled guest wasm at {}: {e}",
            Path::display(&wasm_path)
        )
    })
}
