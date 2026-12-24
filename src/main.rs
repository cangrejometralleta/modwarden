use clap::{Parser, Subcommand, ValueEnum};
use modwarden::admission::admit;
use modwarden::admission::review::{
    AdmissionDecision, FakeReviewer, LlmReviewer, Reviewer, Verdict,
};
use modwarden::admission::store::AdmissionStore;
use modwarden::events::{JsonlSink, MemorySink};
use modwarden::follow::{spawn_follower, Follower, FollowerConfig};
use modwarden::hash::sha256_hex;
use modwarden::llm::build_chat_model;
use modwarden::manifest::Manifest;
use modwarden::monitor::{
    read_alerts, write_triage, LlmTriage, Monitor, RunObservation, DEFAULT_BASELINE_RUNS,
};
use modwarden::postmortem::{
    read_handler_spec,
    run_postmortem, LlmPostmortem, MaliciousPostmortem, PostmortemSynthesizer, SpecGuardPostmortem,
};
use modwarden::remediation::{attach_auto_remediation, RemediationConfig};
use modwarden::publish::{publish_outbox, DEFAULT_HOTPATCH_BRANCH};
use modwarden::runtime::caps::seed_demo_hello_kv;
use modwarden::runtime::{RunError, Runtime, RuntimeConfig};
use modwarden::server::{router, PipelineTable, ServerState};
use modwarden::settings::{load_llm_settings, LlmOverrides, LlmProvider};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

const DEFAULT_PUBLISH_INTERVAL_SECS: u64 = 5;
const DEFAULT_FOLLOW_INTERVAL_SECS: u64 = 10;

#[derive(Parser)]
#[command(
    name = "modwarden",
    version,
    about = "Deterministic Wasm runtime & zero-downtime postmortem host"
)]
struct Cli {
    #[arg(long, global = true, default_value = ".modwarden")]
    state: PathBuf,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, ValueEnum)]
enum ProviderArg {
    Ollama,
    Openai,
    Claude,
    Gemini,
}

impl From<ProviderArg> for LlmProvider {
    fn from(val: ProviderArg) -> Self {
        match val {
            ProviderArg::Ollama => LlmProvider::Ollama,
            ProviderArg::Openai => LlmProvider::OpenAi,
            ProviderArg::Claude => LlmProvider::Claude,
            ProviderArg::Gemini => LlmProvider::Gemini,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum ReviewerKind {
    Ollama,
    Openai,
    Claude,
    Gemini,
    FakeApprove,
    FakeReject,
}

#[derive(Clone, Copy, ValueEnum)]
enum SynthesizerKind {
    Ollama,
    Openai,
    Claude,
    Gemini,
    Deterministic,
    MaliciousSim,
}

#[derive(Subcommand)]
enum Commands {
    /// Build a guest crate to wasm32-wasip2 and copy module.wasm
    Build { dir: PathBuf },
    /// Run static inspection + LLM review and record admission
    Admit {
        dir: PathBuf,
        #[arg(long, value_enum)]
        reviewer: Option<ReviewerKind>,
        #[arg(long)]
        model: Option<String>,
        #[arg(long, visible_alias = "ollama-url")]
        api_url: Option<String>,
        #[arg(long)]
        api_key: Option<String>,
        #[arg(long)]
        accept_flagged: bool,
    },
    /// Execute an admitted module once
    Run {
        dir: PathBuf,
        #[arg(long, default_value = "")]
        input: String,
        #[arg(long)]
        no_triage: bool,
        #[arg(long, value_enum)]
        provider: Option<ProviderArg>,
        #[arg(long)]
        model: Option<String>,
        #[arg(long, visible_alias = "ollama-url")]
        api_url: Option<String>,
        #[arg(long)]
        api_key: Option<String>,
    },
    /// Start the live HTTP pipeline server (with event-driven auto-postmortem enabled by default)
    Serve {
        /// One directory per endpoint; each module.toml declares its [route]
        #[arg(required = true)]
        handler_dirs: Vec<PathBuf>,
        #[arg(long, default_value = "127.0.0.1:3000")]
        addr: String,
        #[arg(long)]
        seed_demo_kv: bool,
        #[arg(long)]
        no_auto_postmortem: bool,
        #[arg(long, default_value = "wit")]
        wit: PathBuf,
        #[arg(long)]
        guards_dir: Option<PathBuf>,
        /// Leave attached guards here for `modwarden publish`
        #[arg(long)]
        outbox: Option<PathBuf>,
        /// Attach the guards found in this read-only checkout of the hotpatch branch
        #[arg(long)]
        follow_hotpatches: Option<PathBuf>,
        /// Seconds between scans of that checkout
        #[arg(long, default_value_t = DEFAULT_FOLLOW_INTERVAL_SECS)]
        follow_interval: u64,
        #[arg(long, value_enum)]
        synthesizer: Option<SynthesizerKind>,
        #[arg(long, value_enum)]
        reviewer: Option<ReviewerKind>,
        #[arg(long)]
        model: Option<String>,
        #[arg(long, visible_alias = "ollama-url")]
        api_url: Option<String>,
        #[arg(long)]
        api_key: Option<String>,
    },
    /// Commit guards from an outbox to a git branch; the only command that needs write access
    Publish {
        #[arg(long)]
        outbox: PathBuf,
        /// URL or path of the repository that receives the patches
        #[arg(long)]
        remote: String,
        #[arg(long, default_value = DEFAULT_HOTPATCH_BRANCH)]
        branch: String,
        /// Publish what is pending and exit
        #[arg(long)]
        once: bool,
        /// Seconds between scans of the outbox
        #[arg(long, default_value_t = DEFAULT_PUBLISH_INTERVAL_SECS)]
        interval: u64,
    },
    /// Diagnose an alert, build + admit a Wasm guard, and hot-attach it live
    Postmortem {
        #[arg(long)]
        alert: Option<Uuid>,
        #[arg(long, default_value = "guests/hello")]
        handler: PathBuf,
        #[arg(long, default_value = "wit")]
        wit: PathBuf,
        #[arg(long, default_value = "guests")]
        guards_dir: PathBuf,
        #[arg(long, value_enum)]
        synthesizer: Option<SynthesizerKind>,
        #[arg(long, value_enum)]
        reviewer: Option<ReviewerKind>,
        #[arg(long)]
        model: Option<String>,
        #[arg(long, visible_alias = "ollama-url")]
        api_url: Option<String>,
        #[arg(long)]
        api_key: Option<String>,
        #[arg(long)]
        server: Option<String>,
    },
    /// Hot-attach an already-admitted guard module to a running server
    Attach {
        guard_dir: PathBuf,
        /// Pipeline to patch, e.g. "PUT /profile"
        #[arg(long)]
        route: String,
        #[arg(long, default_value = "http://127.0.0.1:3000")]
        server: String,
    },
    /// List recorded alerts
    Alerts,
    /// Release a quarantined module (requires --yes)
    Release {
        dir: PathBuf,
        #[arg(long)]
        yes: bool,
    },
}

fn resolve_reviewer(
    kind: Option<ReviewerKind>,
    model: Option<String>,
    api_url: Option<String>,
    api_key: Option<String>,
) -> anyhow::Result<Arc<dyn Reviewer>> {
    match kind {
        Some(ReviewerKind::FakeApprove) => return Ok(Arc::new(FakeReviewer(Verdict::Approve))),
        Some(ReviewerKind::FakeReject) => return Ok(Arc::new(FakeReviewer(Verdict::Reject))),
        _ => {}
    }

    let provider = match kind {
        Some(ReviewerKind::Ollama) => Some(LlmProvider::Ollama),
        Some(ReviewerKind::Openai) => Some(LlmProvider::OpenAi),
        Some(ReviewerKind::Claude) => Some(LlmProvider::Claude),
        Some(ReviewerKind::Gemini) => Some(LlmProvider::Gemini),
        None => None,
        _ => unreachable!(),
    };

    let settings = load_llm_settings(
        Path::new("."),
        &LlmOverrides {
            provider,
            model,
            api_key,
            api_url,
        },
    )?;
    let chat_model = build_chat_model(&settings)?;
    Ok(Arc::new(LlmReviewer(chat_model)))
}

fn resolve_synthesizer(
    kind: Option<SynthesizerKind>,
    model: Option<String>,
    api_url: Option<String>,
    api_key: Option<String>,
) -> anyhow::Result<Arc<dyn PostmortemSynthesizer>> {
    match kind {
        Some(SynthesizerKind::Deterministic) => return Ok(Arc::new(SpecGuardPostmortem)),
        Some(SynthesizerKind::MaliciousSim) => return Ok(Arc::new(MaliciousPostmortem)),
        _ => {}
    }

    let provider = match kind {
        Some(SynthesizerKind::Ollama) => Some(LlmProvider::Ollama),
        Some(SynthesizerKind::Openai) => Some(LlmProvider::OpenAi),
        Some(SynthesizerKind::Claude) => Some(LlmProvider::Claude),
        Some(SynthesizerKind::Gemini) => Some(LlmProvider::Gemini),
        None => None,
        _ => unreachable!(),
    };

    let settings = load_llm_settings(
        Path::new("."),
        &LlmOverrides {
            provider,
            model,
            api_key,
            api_url,
        },
    )?;
    let chat_model = build_chat_model(&settings)?;
    Ok(Arc::new(LlmPostmortem(chat_model)))
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run_cli(cli) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::from(1)
        }
    }
}

fn run_cli(cli: Cli) -> anyhow::Result<ExitCode> {
    match cli.command {
        Commands::Build { dir } => {
            let manifest = Manifest::load(&dir.join("module.toml"))?;
            let cargo_toml = dir.join("Cargo.toml");
            let crate_name = parse_cargo_package_name(&cargo_toml)
                .unwrap_or_else(|| manifest.name.replace('-', "_"));

            let status = Command::new("cargo")
                .args(["build", "--release", "--target", "wasm32-wasip2"])
                .current_dir(&dir)
                .status()?;
            if !status.success() {
                anyhow::bail!("cargo build failed for {}", dir.display());
            }

            let target_wasm = find_built_wasm(&dir, &crate_name)?;
            std::fs::copy(&target_wasm, dir.join("module.wasm"))?;
            println!("built {}", dir.join("module.wasm").display());
            Ok(ExitCode::SUCCESS)
        }

        Commands::Admit {
            dir,
            reviewer,
            model,
            api_url,
            api_key,
            accept_flagged,
        } => {
            let store = AdmissionStore::open(&cli.state)?;
            let rev = resolve_reviewer(reviewer, model, api_url, api_key)?;
            let decision = admit(&dir, rev.as_ref(), &store, accept_flagged)?;
            match decision {
                AdmissionDecision::Admit {
                    review,
                    accepted_flagged,
                } => {
                    println!(
                        "ADMITTED (model={}, accepted_flagged={}, risks={:?})",
                        review.model, accepted_flagged, review.risks
                    );
                    Ok(ExitCode::SUCCESS)
                }
                AdmissionDecision::NeedsHuman { review } => {
                    println!(
                        "NEEDS_HUMAN (model={}, risks={:?})",
                        review.model, review.risks
                    );
                    Ok(ExitCode::from(2))
                }
                AdmissionDecision::Reject { reasons } => {
                    println!("REJECTED (reasons={reasons:?})");
                    Ok(ExitCode::from(3))
                }
            }
        }

        Commands::Run {
            dir,
            input,
            no_triage,
            provider,
            model,
            api_url,
            api_key,
        } => {
            let rt = Runtime::new(RuntimeConfig {
                state_dir: cli.state.clone(),
            })?;
            let mem_sink = Arc::new(MemorySink::new());
            let out = rt.run(&dir, &input, mem_sink.clone());

            let events = mem_sink.events();
            if let Ok(jsonl) = JsonlSink::open(&cli.state.join("events.jsonl")) {
                use modwarden::events::EventSink;
                for ev in &events {
                    jsonl.emit(ev.clone());
                }
            }

            if !matches!(out.result, Err(RunError::NotAdmitted(_))) {
                if let (Ok(manifest), Ok(wasm)) = (
                    Manifest::load(&dir.join("module.toml")),
                    std::fs::read(dir.join("module.wasm")),
                ) {
                    let sha = sha256_hex(&wasm);
                    let store = AdmissionStore::open(&cli.state)?;
                    let mon = Monitor::new(&cli.state, store, DEFAULT_BASELINE_RUNS);
                    let route = manifest.route.as_ref().map(|r| r.id().to_string());
                    let alerts = mon.observe(&RunObservation {
                        route: route.as_deref(),
                        module: &manifest.name,
                        role: manifest.role,
                        wasm_sha256: &sha,
                        trigger_input: Some(&input),
                        events: &events,
                        output: out.result.as_ref().ok().map(String::as_str),
                        sensitive_reads: &out.sensitive_reads,
                    });
                    if !no_triage && !alerts.is_empty() {
                        let settings = load_llm_settings(
                            Path::new("."),
                            &LlmOverrides {
                                provider: provider.map(Into::into),
                                model,
                                api_key,
                                api_url,
                            },
                        )?;
                        match build_chat_model(&settings) {
                            Ok(chat_model) => {
                                let triage = LlmTriage(chat_model);
                                for a in &alerts {
                                    write_triage(&cli.state, &triage, a, &events);
                                }
                            }
                            Err(e) => eprintln!("triage skipped: {e}"),
                        }
                    }
                }
            }

            match out.result {
                Ok(val) => {
                    println!("{val}");
                    Ok(ExitCode::SUCCESS)
                }
                Err(RunError::NotAdmitted(msg)) => {
                    eprintln!("NotAdmitted: {msg}");
                    Ok(ExitCode::from(4))
                }
                Err(err) => {
                    eprintln!("{err}");
                    Ok(ExitCode::from(5))
                }
            }
        }

        Commands::Serve {
            handler_dirs,
            addr,
            seed_demo_kv,
            no_auto_postmortem,
            wit,
            guards_dir,
            outbox,
            follow_hotpatches,
            follow_interval,
            synthesizer,
            reviewer,
            model,
            api_url,
            api_key,
        } => {
            if seed_demo_kv {
                seed_demo_hello_kv(&cli.state)?;
            }
            let rt = Arc::new(Runtime::new(RuntimeConfig {
                state_dir: cli.state.clone(),
            })?);
            let store = AdmissionStore::open(&cli.state)?;
            let mut handlers = Vec::new();
            for dir in &handler_dirs {
                let prepared = rt.load_admitted(dir)?;
                if !no_auto_postmortem {
                    if let Some(route) = &prepared.manifest.route {
                        read_handler_spec(route)?;
                    }
                }
                handlers.push(prepared.into());
            }
            let table = Arc::new(
                PipelineTable::open(handlers)
                    .map_err(|fault| anyhow::anyhow!("cannot serve: {fault:?}"))?,
            );
            let monitor = Arc::new(Monitor::new(&cli.state, store, DEFAULT_BASELINE_RUNS));
            let sink = Arc::new(JsonlSink::open(&cli.state.join("events.jsonl"))?);

            let effective_guards = guards_dir.unwrap_or_else(|| cli.state.join("guards"));
            let shared_target = PathBuf::from("guests").join("target");
            let target_dir = shared_target.exists().then_some(shared_target);
            let _auto_remediation = if !no_auto_postmortem {
                let synth = resolve_synthesizer(
                    synthesizer,
                    model.clone(),
                    api_url.clone(),
                    api_key.clone(),
                )?;
                let rev = resolve_reviewer(
                    reviewer,
                    model.clone(),
                    api_url.clone(),
                    api_key.clone(),
                )?;
                Some(attach_auto_remediation(
                    RemediationConfig {
                        state_dir: cli.state.clone(),
                        wit_dir: wit.clone(),
                        guards_dir: effective_guards.clone(),
                        target_dir: target_dir.clone(),
                        outbox,
                    },
                    &monitor,
                    rt.clone(),
                    table.clone(),
                    synth,
                    rev,
                ))
            } else {
                None
            };

            let _follower = match follow_hotpatches {
                Some(source_dir) => {
                    let reviewer = resolve_reviewer(reviewer, model, api_url, api_key)?;
                    let cfg = FollowerConfig {
                        source_dir,
                        state_dir: cli.state.clone(),
                        wit_dir: wit,
                        guards_dir: effective_guards,
                        target_dir,
                    };
                    let follower = Follower::new(cfg, rt.clone(), table.clone(), reviewer);
                    let interval = Duration::from_secs(follow_interval.max(1));
                    Some(spawn_follower(follower, interval))
                }
                None => None,
            };

            let state = Arc::new(ServerState {
                runtime: rt,
                table,
                monitor,
                sink,
            });
            let app = router(state);

            let runtime = tokio::runtime::Runtime::new()?;
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::bind(&addr).await?;
                println!("modwarden serving on http://{addr}");
                axum::serve(listener, app).await?;
                Ok::<(), anyhow::Error>(())
            })?;
            Ok(ExitCode::SUCCESS)
        }

        Commands::Publish {
            outbox,
            remote,
            branch,
            once,
            interval,
        } => loop {
            match publish_outbox(&outbox, &remote, &branch) {
                Ok(published) => {
                    for path in published {
                        println!("published {path}");
                    }
                }
                Err(err) if once => return Err(err),
                // The bundles stay in the outbox for the next scan.
                Err(err) => eprintln!("publish failed: {err:#}"),
            }
            if once {
                return Ok(ExitCode::SUCCESS);
            }
            std::thread::sleep(Duration::from_secs(interval.max(1)));
        },

        Commands::Postmortem {
            alert,
            handler,
            wit,
            guards_dir,
            synthesizer,
            reviewer,
            model,
            api_url,
            api_key,
            server,
        } => {
            let synth = resolve_synthesizer(
                synthesizer,
                model.clone(),
                api_url.clone(),
                api_key.clone(),
            )?;
            let rev = resolve_reviewer(reviewer, model, api_url, api_key)?;
            let target_cache = guards_dir.join("target");
            let target_opt = if target_cache.exists() {
                Some(target_cache.as_path())
            } else {
                None
            };

            let outcome = run_postmortem(
                &cli.state,
                alert,
                &handler,
                &wit,
                &guards_dir,
                target_opt,
                synth.as_ref(),
                rev.as_ref(),
                server.as_deref(),
            )?;

            println!("postmortem report: {}", outcome.report_path.display());
            println!("guard dir: {}", outcome.guard_dir.display());
            match &outcome.decision {
                AdmissionDecision::Admit { .. } => {
                    println!(
                        "guard admitted (pipeline_version={:?})",
                        outcome.pipeline_version
                    );
                    Ok(ExitCode::SUCCESS)
                }
                AdmissionDecision::NeedsHuman { .. } => {
                    println!("guard flagged (NeedsHuman)");
                    Ok(ExitCode::from(2))
                }
                AdmissionDecision::Reject { reasons } => {
                    println!("guard rejected: {reasons:?}");
                    Ok(ExitCode::from(3))
                }
            }
        }

        Commands::Attach {
            guard_dir,
            route,
            server,
        } => {
            let attach_url = format!("{}/admin/pipeline/guards", server.trim_end_matches('/'));
            let payload = serde_json::json!({ "module_dir": guard_dir, "route": route }).to_string();
            let resp = ureq::post(&attach_url)
                .set("Content-Type", "application/json")
                .send_string(&payload)?;
            println!("{}", resp.into_string()?);
            Ok(ExitCode::SUCCESS)
        }

        Commands::Alerts => {
            let alerts = read_alerts(&cli.state)?;
            if alerts.is_empty() {
                println!("no alerts");
            } else {
                println!(
                    "{:<36}  {:<6}  {:<16}  {:<12}  {:<14}  DETAIL",
                    "ID", "SEV", "RULE", "MODULE", "ROUTE"
                );
                for a in alerts {
                    println!(
                        "{:<36}  {:<6?}  {:<16}  {:<12}  {:<14}  {}",
                        a.id,
                        a.severity,
                        a.rule,
                        a.module,
                        a.route.as_deref().unwrap_or("-"),
                        a.detail
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Release { dir, yes } => {
            if !yes {
                anyhow::bail!("refusing to release quarantine without --yes");
            }
            let wasm = std::fs::read(dir.join("module.wasm"))?;
            let sha = sha256_hex(&wasm);
            let store = AdmissionStore::open(&cli.state)?;
            if store.release(&sha)? {
                println!("released quarantine for {sha}");
            } else {
                println!("module {sha} was not quarantined");
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn parse_cargo_package_name(cargo_toml: &Path) -> Option<String> {
    let raw = std::fs::read_to_string(cargo_toml).ok()?;
    let val: toml::Value = toml::from_str(&raw).ok()?;
    val.get("package")?
        .get("name")?
        .as_str()
        .map(|s| s.replace('-', "_"))
}

fn find_built_wasm(dir: &Path, crate_name: &str) -> anyhow::Result<PathBuf> {
    let filename = format!("{crate_name}.wasm");
    let local = dir
        .join("target")
        .join("wasm32-wasip2")
        .join("release")
        .join(&filename);
    if local.exists() {
        return Ok(local);
    }
    if let Some(parent) = dir.parent() {
        let workspace = parent
            .join("target")
            .join("wasm32-wasip2")
            .join("release")
            .join(&filename);
        if workspace.exists() {
            return Ok(workspace);
        }
    }
    anyhow::bail!("could not locate compiled {filename}")
}
