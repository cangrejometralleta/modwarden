//! Replica side of propagation: attach the guards a read-only checkout of the hotpatch branch
//! holds, each one rebuilt and re-verified here. A `.wasm` from git is never run.

use crate::admission::review::{AdmissionDecision, Reviewer};
use crate::admission::store::AdmissionStore;
use crate::app::providers::LoadedModule;
use crate::app::service::{PipelineHandle, PipelineTable};
use crate::bundle::{format_patch_origin, list_bundle_dirs, read_bundle, Bundle};
use crate::manifest::{RouteId, RouteSpec};
use crate::postmortem::{
    canonical_canaries, verify_published_guard, GuardWorkspace, PostmortemArtifact,
};
use crate::publish::HOTPATCH_DIR;
use crate::runtime::Runtime;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{sync_channel, RecvTimeoutError, SyncSender};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

const FOLLOWED_DIR: &str = "followed";
const ORIGIN_DIR_LEN: usize = 16;

pub struct FollowerConfig {
    /// Checkout of the hotpatch branch, kept up to date by something else.
    pub source_dir: PathBuf,
    pub state_dir: PathBuf,
    pub wit_dir: PathBuf,
    pub guards_dir: PathBuf,
    pub target_dir: Option<PathBuf>,
}

/// A guard this follower answers for: it goes when its bundle does.
#[derive(Clone)]
struct Followed {
    route: RouteId,
    origin: String,
}

struct Candidate {
    dir: PathBuf,
    bundle: Bundle,
    origin: String,
}

pub struct Follower {
    cfg: FollowerConfig,
    runtime: Arc<Runtime>,
    table: Arc<PipelineTable>,
    reviewer: Arc<dyn Reviewer>,
    followed: BTreeMap<PathBuf, Followed>,
    /// Patches refused here; not rebuilt until their content changes.
    refused: HashSet<String>,
    unreadable: BTreeSet<PathBuf>,
}

impl Follower {
    pub fn new(
        cfg: FollowerConfig,
        runtime: Arc<Runtime>,
        table: Arc<PipelineTable>,
        reviewer: Arc<dyn Reviewer>,
    ) -> Self {
        Self {
            cfg,
            runtime,
            table,
            reviewer,
            followed: BTreeMap::new(),
            refused: HashSet::new(),
            unreadable: BTreeSet::new(),
        }
    }

    /// Makes the pipelines match the checkout.
    pub fn reconcile(&mut self) -> anyhow::Result<()> {
        // No checkout says nothing about the patches; an empty one does.
        if !self.cfg.source_dir.is_dir() {
            return Ok(());
        }
        let candidates = self.read_candidates()?;
        let replaced: BTreeSet<PathBuf> = candidates
            .iter()
            .filter_map(|c| {
                let name = c.bundle.patch.replaces.as_ref()?;
                Some(c.dir.parent()?.join(name))
            })
            .collect();

        // Replacements first, so the old guard stays until the new one is attached.
        let (old, new): (Vec<_>, Vec<_>) =
            candidates.iter().partition(|c| replaced.contains(&c.dir));
        for candidate in new {
            self.follow(candidate);
        }
        for candidate in old {
            let superseded = candidates.iter().any(|c| {
                c.bundle.patch.replaces.as_deref() == Some(&candidate.bundle.guard_name)
                    && c.dir.parent() == candidate.dir.parent()
                    && self.check_attached(&c.dir)
            });
            if superseded {
                self.drop_guard(&candidate.dir);
            } else {
                self.follow(candidate);
            }
        }

        let gone: Vec<PathBuf> = self
            .followed
            .keys()
            .filter(|dir| !dir.exists())
            .cloned()
            .collect();
        for dir in gone {
            self.drop_guard(&dir);
        }
        Ok(())
    }

    fn read_candidates(&mut self) -> anyhow::Result<Vec<Candidate>> {
        let mut candidates = Vec::new();
        for dir in list_bundle_dirs(&self.cfg.source_dir.join(HOTPATCH_DIR))? {
            match read_bundle(&dir) {
                Ok(bundle) => {
                    self.unreadable.remove(&dir);
                    let origin = format_patch_origin(
                        &bundle.patch.route,
                        &bundle.lib_rs,
                        &bundle.manifest_toml,
                    );
                    candidates.push(Candidate {
                        dir,
                        bundle,
                        origin,
                    });
                }
                // A half-written checkout must not detach anything; report it once.
                Err(err) => {
                    if self.unreadable.insert(dir.clone()) {
                        eprintln!("follow: skipped {}: {err:#}", dir.display());
                    }
                }
            }
        }
        Ok(candidates)
    }

    fn follow(&mut self, candidate: &Candidate) {
        if let Err(err) = self.try_follow(candidate) {
            // Build or reviewer outages are retried on the next pass.
            eprintln!("follow: {} not attached: {err:#}", candidate.dir.display());
        }
    }

    fn try_follow(&mut self, candidate: &Candidate) -> anyhow::Result<()> {
        let patch = &candidate.bundle.patch;
        let route: RouteId = patch.route.parse()?;
        let Some(pipeline) = self.table.find(&route) else {
            return Ok(());
        };
        let snapshot = pipeline.snapshot();
        if snapshot.handler.sha256 != patch.handler_sha256 {
            return Ok(());
        }
        // Already in place, whether followed earlier or synthesized here.
        if check_origin_present(&pipeline, &candidate.origin) {
            self.adopt(candidate, route);
            return Ok(());
        }
        // The cases are part of the verdict: a person may correct one on the branch.
        let refusal_key = format!(
            "{}:{}:{}",
            candidate.origin,
            patch.handler_sha256,
            serde_json::to_string(&candidate.bundle.cases)?
        );
        if self.refused.contains(&refusal_key) {
            return Ok(());
        }

        let spec = snapshot
            .handler
            .route
            .clone()
            .ok_or_else(|| anyhow::anyhow!("handler declares no [route]"))?;
        let Some(guard) = self.verify(candidate, &spec)? else {
            self.refused.insert(refusal_key);
            return Ok(());
        };
        if let Some(version) = pipeline
            .prepend_guard_for(guard, snapshot.handler_since)
            .map_err(|fault| anyhow::anyhow!("{fault:?}"))?
        {
            eprintln!(
                "follow: attached '{}' to {route} (pipeline_version={version})",
                candidate.bundle.guard_name
            );
            self.adopt(candidate, route);
        }
        Ok(())
    }

    /// Rebuilds and re-checks the bundle; `None` when this replica refuses it.
    fn verify(
        &self,
        candidate: &Candidate,
        spec: &RouteSpec,
    ) -> anyhow::Result<Option<LoadedModule>> {
        let work_dir = self
            .cfg
            .guards_dir
            .join(FOLLOWED_DIR)
            .join(&candidate.origin[..ORIGIN_DIR_LEN]);
        if work_dir.exists() {
            std::fs::remove_dir_all(&work_dir)?;
        }
        let bundle = &candidate.bundle;
        let store = AdmissionStore::open(&self.cfg.state_dir)?;
        let verified = verify_published_guard(
            PostmortemArtifact {
                guard_name: bundle.guard_name.clone(),
                report_markdown: bundle.report_md.clone(),
                guard_lib_rs: bundle.lib_rs.clone(),
                guard_manifest_toml: bundle.manifest_toml.clone(),
            },
            &bundle.cases,
            &canonical_canaries(spec)?,
            self.reviewer.as_ref(),
            &GuardWorkspace {
                runtime: &self.runtime,
                store: &store,
                guards_dir: &work_dir,
                wit_dir: &self.cfg.wit_dir,
                target_dir: self.cfg.target_dir.as_deref(),
                active_guards: &[],
            },
        )?;
        match verified.decision {
            AdmissionDecision::Admit { .. } => {
                let prepared = self.runtime.load_admitted(&verified.guard_dir)?;
                let guard = LoadedModule::from(prepared);
                Ok(Some(guard.with_origin(candidate.origin.clone(), true)))
            }
            refused => {
                eprintln!("follow: refused {}: {refused:?}", candidate.dir.display());
                Ok(None)
            }
        }
    }

    fn adopt(&mut self, candidate: &Candidate, route: RouteId) {
        let followed = Followed {
            route,
            origin: candidate.origin.clone(),
        };
        // The same directory with new content: the earlier guard goes once the new one is in.
        let earlier = self.followed.insert(candidate.dir.clone(), followed);
        if let Some(earlier) = earlier.filter(|e| e.origin != candidate.origin) {
            self.detach(&earlier);
        }
    }

    fn check_attached(&self, dir: &Path) -> bool {
        self.followed.get(dir).is_some_and(|followed| {
            self.table
                .find(&followed.route)
                .is_some_and(|p| check_origin_present(&p, &followed.origin))
        })
    }

    fn drop_guard(&mut self, dir: &Path) {
        if let Some(followed) = self.followed.remove(dir) {
            self.detach(&followed);
        }
    }

    fn detach(&self, followed: &Followed) {
        // Another bundle may still ask for the same guard.
        if self.followed.values().any(|f| f.origin == followed.origin) {
            return;
        }
        let Some(pipeline) = self.table.find(&followed.route) else {
            return;
        };
        if let Some(version) = pipeline.detach_guard(&followed.origin) {
            eprintln!(
                "follow: detached a guard from {} (pipeline_version={version})",
                followed.route
            );
        }
    }
}

fn check_origin_present(pipeline: &PipelineHandle, origin: &str) -> bool {
    let snapshot = pipeline.snapshot();
    snapshot
        .guards
        .iter()
        .any(|g| g.origin.as_deref() == Some(origin))
}

/// Stops the follower thread when dropped.
pub struct FollowerController {
    stop: Option<SyncSender<()>>,
    worker: Option<JoinHandle<()>>,
}

impl Drop for FollowerController {
    fn drop(&mut self) {
        self.stop.take();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

/// Reconciles now and then every `interval`, off the request path.
pub fn spawn_follower(mut follower: Follower, interval: Duration) -> FollowerController {
    let (stop, stopped) = sync_channel::<()>(1);
    let worker = thread::spawn(move || loop {
        if let Err(err) = follower.reconcile() {
            eprintln!("follow: {err:#}");
        }
        if stopped.recv_timeout(interval) != Err(RecvTimeoutError::Timeout) {
            break;
        }
    });
    FollowerController {
        stop: Some(stop),
        worker: Some(worker),
    }
}
