//! `modwarden publish`: moves bundles from the outbox to a git branch. It runs apart from
//! `serve`, holds the only write credential, and executes nothing from a bundle.

use crate::bundle::{format_route_slug, list_bundle_dirs, read_bundle, write_bundle, Bundle};
use anyhow::Context;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

pub const DEFAULT_HOTPATCH_BRANCH: &str = "hotpatch/guards";
/// Root of the bundles inside the branch.
pub const HOTPATCH_DIR: &str = "hotpatch";
const PUBLISHED_DIR: &str = ".published";
const PUSH_ATTEMPTS: usize = 5;
/// Nothing from the fetched tree may run or point outside the clone.
const GIT_SAFETY: [&str; 12] = [
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "core.symlinks=false",
    "-c",
    "core.autocrlf=false",
    "-c",
    "commit.gpgsign=false",
    "-c",
    "user.name=modwarden-publisher",
    "-c",
    "user.email=publisher@modwarden.invalid",
];

/// Commits every valid bundle in the outbox and returns the paths that were added. Invalid
/// bundles are reported and left where they are.
pub fn publish_outbox(outbox: &Path, remote: &str, branch: &str) -> anyhow::Result<Vec<String>> {
    let pending = read_pending(outbox)?;
    if pending.is_empty() {
        return Ok(Vec::new());
    }

    let mut attempt = 1;
    let published = loop {
        // A fresh clone each time, so a rejected push starts again from the remote head.
        match push_bundles(&pending, remote, branch) {
            Ok(published) => break published,
            Err(err) if attempt >= PUSH_ATTEMPTS => return Err(err),
            Err(_) => attempt += 1,
        }
    };

    for (dir, bundle) in &pending {
        archive_bundle(outbox, dir, bundle)?;
    }
    Ok(published)
}

fn read_pending(outbox: &Path) -> anyhow::Result<Vec<(PathBuf, Bundle)>> {
    let mut pending = Vec::new();
    for dir in list_bundle_dirs(outbox)? {
        match read_bundle(&dir) {
            Ok(bundle) => pending.push((dir, bundle)),
            Err(err) => eprintln!("publish: skipped {}: {err:#}", dir.display()),
        }
    }
    Ok(pending)
}

fn push_bundles(
    pending: &[(PathBuf, Bundle)],
    remote: &str,
    branch: &str,
) -> anyhow::Result<Vec<String>> {
    let clone = tempfile::TempDir::new()?;
    let repo = clone.path();
    checkout_branch(repo, remote, branch)?;

    let root = repo.join(HOTPATCH_DIR);
    let mut added = Vec::new();
    for (_, bundle) in pending {
        let dir = write_bundle(&root, bundle)?;
        let name = dir.file_name().context("bundle has no name")?;
        added.push(format!(
            "{HOTPATCH_DIR}/{}/{}",
            format_route_slug(&bundle.patch.route),
            name.to_string_lossy()
        ));
    }

    run_git(repo, &["add", "--all", "--", HOTPATCH_DIR])?;
    let staged = run_git(repo, &["diff", "--cached", "--name-only"])?;
    let staged = String::from_utf8_lossy(&staged.stdout);
    added.retain(|path| staged.lines().any(|f| f.starts_with(&format!("{path}/"))));
    if added.is_empty() {
        return Ok(added);
    }

    let message = format!("hotpatch: {}", added.join(", "));
    run_git(repo, &["commit", "--quiet", "-m", &message])?;
    run_git(
        repo,
        &[
            "push",
            "--quiet",
            "origin",
            &format!("HEAD:refs/heads/{branch}"),
        ],
    )?;
    Ok(added)
}

/// An empty repository with `branch` checked out from the remote, or new if it has none.
fn checkout_branch(repo: &Path, remote: &str, branch: &str) -> anyhow::Result<()> {
    run_git(repo, &["init", "--quiet"])?;
    run_git(repo, &["remote", "add", "origin", remote])?;
    let head = format!("refs/heads/{branch}");
    let listed = run_git(repo, &["ls-remote", "origin", &head])?;
    if listed.stdout.is_empty() {
        run_git(repo, &["symbolic-ref", "HEAD", &head])?;
    } else {
        run_git(repo, &["fetch", "--quiet", "--depth", "1", "origin", &head])?;
        run_git(repo, &["checkout", "--quiet", "-B", branch, "FETCH_HEAD"])?;
    }
    Ok(())
}

fn run_git(repo: &Path, args: &[&str]) -> anyhow::Result<Output> {
    let output = Command::new("git")
        .args(GIT_SAFETY)
        .args(args)
        .current_dir(repo)
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .context("failed to run git")?;
    anyhow::ensure!(
        output.status.success(),
        "git {} failed: {}",
        args[0],
        redact_credentials(&String::from_utf8_lossy(&output.stderr))
    );
    Ok(output)
}

/// Drops `user:secret@` from any URL git echoes back.
fn redact_credentials(message: &str) -> String {
    message
        .split_inclusive(char::is_whitespace)
        .map(|word| match (word.find("://"), word.rfind('@')) {
            (Some(scheme), Some(at)) if at > scheme => {
                format!("{}{}", &word[..scheme + 3], &word[at + 1..])
            }
            _ => word.to_string(),
        })
        .collect()
}

fn archive_bundle(outbox: &Path, dir: &Path, bundle: &Bundle) -> anyhow::Result<()> {
    let archive = outbox
        .join(PUBLISHED_DIR)
        .join(format_route_slug(&bundle.patch.route));
    std::fs::create_dir_all(&archive)?;
    let target = archive.join(format!(
        "{}-{}",
        bundle.guard_name,
        bundle.patch.created_at.timestamp_millis()
    ));
    if target.exists() {
        std::fs::remove_dir_all(dir)?;
    } else {
        std::fs::rename(dir, target)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::redact_credentials;

    #[test]
    fn git_errors_do_not_repeat_credentials() {
        let message = "fatal: unable to access 'https://bot:s3cret@example.test/r.git/': 403";

        let redacted = redact_credentials(message);

        assert!(!redacted.contains("s3cret"), "{redacted}");
        assert!(redacted.contains("https://example.test/r.git/"));
    }
}
