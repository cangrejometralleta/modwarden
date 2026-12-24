use modwarden::bundle::{
    format_patch_origin, format_route_slug, read_bundle, write_bundle, Bundle, PatchInfo,
};
use modwarden::cases::{Expect, GuardCase};
use modwarden::publish::publish_outbox;
use serde_json::json;
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::TempDir;

const BRANCH: &str = "hotpatch/guards";
const ROUTE_DIR: &str = "hotpatch/post-hello/hello-input-guard";

fn sample(lib_rs: &str) -> Bundle {
    Bundle {
        guard_name: "hello-input-guard".to_string(),
        lib_rs: lib_rs.to_string(),
        manifest_toml: "name = \"hello-input-guard\"\n".to_string(),
        cases: vec![GuardCase {
            body: json!({"name": "a b"}),
            expect: Expect::Refuse,
        }],
        report_md: "# report\n".to_string(),
        patch: PatchInfo {
            route: "POST /hello".to_string(),
            handler_sha256: "abc".to_string(),
            rule: "sensitive-kv".to_string(),
            created_at: chrono::Utc::now(),
            replaces: None,
        },
    }
}

fn git(dir: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

fn create_remote() -> (TempDir, String) {
    let remote = TempDir::new().unwrap();
    git(remote.path(), &["init", "--bare", "--quiet"]);
    let url = remote.path().to_string_lossy().into_owned();
    (remote, url)
}

fn show(remote: &TempDir, path: &str) -> String {
    git(remote.path(), &["show", &format!("{BRANCH}:{path}")])
}

fn list_files(remote: &TempDir) -> Vec<String> {
    git(remote.path(), &["ls-tree", "-r", "--name-only", BRANCH])
        .lines()
        .map(str::to_string)
        .collect()
}

#[test]
fn a_bundle_reads_back_as_written() {
    let outbox = TempDir::new().unwrap();
    let bundle = sample("fn main() {}\n");
    let dir = write_bundle(outbox.path(), &bundle).unwrap();

    assert_eq!(format_route_slug("PUT /profile"), "put-profile");
    assert!(dir.ends_with(PathBuf::from("post-hello").join("hello-input-guard")));
    assert_eq!(read_bundle(&dir).unwrap(), bundle);
}

#[test]
fn a_checkout_with_windows_line_endings_is_the_same_patch() {
    let outbox = TempDir::new().unwrap();
    let bundle = sample("fn main() {}\n");
    let dir = write_bundle(outbox.path(), &bundle).unwrap();

    for file in ["src/lib.rs", "module.toml", "report.md"] {
        let text = std::fs::read_to_string(dir.join(file)).unwrap();
        std::fs::write(dir.join(file), text.replace('\n', "\r\n")).unwrap();
    }

    assert_eq!(read_bundle(&dir).unwrap(), bundle);
    assert_eq!(
        format_patch_origin("POST /hello", "a\r\nb", "c"),
        format_patch_origin("POST /hello", "a\nb", "c")
    );
}

#[test]
fn a_bundle_with_an_unexpected_or_oversized_file_is_refused() {
    let outbox = TempDir::new().unwrap();
    let dir = write_bundle(outbox.path(), &sample("fn main() {}\n")).unwrap();

    std::fs::write(dir.join("build.rs"), "fn main() {}").unwrap();
    assert!(read_bundle(&dir)
        .unwrap_err()
        .to_string()
        .contains("build.rs"));

    std::fs::remove_file(dir.join("build.rs")).unwrap();
    std::fs::write(dir.join("report.md"), vec![b'x'; 300 * 1024]).unwrap();
    assert!(read_bundle(&dir)
        .unwrap_err()
        .to_string()
        .contains("report.md"));
}

#[test]
fn publishing_commits_the_bundle_and_empties_the_outbox() {
    let (remote, url) = create_remote();
    let outbox = TempDir::new().unwrap();
    write_bundle(outbox.path(), &sample("fn first() {}\n")).unwrap();

    let published = publish_outbox(outbox.path(), &url, BRANCH).unwrap();

    assert_eq!(published, vec![ROUTE_DIR.to_string()]);
    assert_eq!(
        show(&remote, &format!("{ROUTE_DIR}/src/lib.rs")),
        "fn first() {}"
    );
    assert_eq!(list_files(&remote).len(), 5);
    assert!(publish_outbox(outbox.path(), &url, BRANCH)
        .unwrap()
        .is_empty());
}

#[test]
fn a_different_patch_under_the_same_name_is_added_beside_the_first() {
    let (remote, url) = create_remote();
    let outbox = TempDir::new().unwrap();
    write_bundle(outbox.path(), &sample("fn first() {}\n")).unwrap();
    publish_outbox(outbox.path(), &url, BRANCH).unwrap();

    write_bundle(outbox.path(), &sample("fn second() {}\n")).unwrap();
    let published = publish_outbox(outbox.path(), &url, BRANCH).unwrap();

    assert!(
        published[0].starts_with(&format!("{ROUTE_DIR}-")),
        "{published:?}"
    );
    assert_eq!(
        show(&remote, &format!("{ROUTE_DIR}/src/lib.rs")),
        "fn first() {}"
    );
    assert_eq!(git(remote.path(), &["rev-list", "--count", BRANCH]), "2");
}

#[test]
fn a_rejected_push_is_retried() {
    let (remote, url) = create_remote();
    // Refuses the first push only.
    let hook = remote.path().join("hooks").join("pre-receive");
    std::fs::write(
        &hook,
        "#!/bin/sh\nif [ -e refused ]; then exit 0; fi\n: > refused\nexit 1\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let outbox = TempDir::new().unwrap();
    write_bundle(outbox.path(), &sample("fn first() {}\n")).unwrap();

    assert_eq!(
        publish_outbox(outbox.path(), &url, BRANCH).unwrap().len(),
        1
    );
    assert!(remote.path().join("refused").exists(), "the hook never ran");
    assert_eq!(list_files(&remote).len(), 5);
}

#[test]
fn an_invalid_bundle_is_left_behind_and_the_valid_ones_are_published() {
    let (remote, url) = create_remote();
    let outbox = TempDir::new().unwrap();
    write_bundle(outbox.path(), &sample("fn first() {}\n")).unwrap();
    let mut other = sample("fn other() {}\n");
    other.patch.route = "PUT /profile".to_string();
    let bad = write_bundle(outbox.path(), &other).unwrap();
    std::fs::write(bad.join("secrets.env"), "TOKEN=1").unwrap();

    let published = publish_outbox(outbox.path(), &url, BRANCH).unwrap();

    assert_eq!(published, vec![ROUTE_DIR.to_string()]);
    assert!(bad.exists());
    assert!(list_files(&remote).iter().all(|f| !f.contains("secrets")));
}

#[test]
fn the_publish_command_empties_the_outbox_once() {
    let (remote, url) = create_remote();
    let outbox = TempDir::new().unwrap();
    write_bundle(outbox.path(), &sample("fn first() {}\n")).unwrap();

    assert_cmd::Command::cargo_bin("modwarden")
        .unwrap()
        .args(["publish", "--once", "--remote", &url, "--outbox"])
        .arg(outbox.path())
        .assert()
        .success();

    assert_eq!(list_files(&remote).len(), 5);
}
