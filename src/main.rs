use clap::{Parser, Subcommand, ValueEnum};
use modwarden::admission::admit;
use modwarden::admission::review::{
    AdmissionDecision, FakeReviewer, OllamaReviewer, Reviewer, Verdict,
};
use modwarden::admission::store::AdmissionStore;
use modwarden::events::{JsonlSink, MemorySink};
use modwarden::hash::sha256_hex;
use modwarden::manifest::Manifest;
use modwarden::monitor::{read_alerts, write_triage, Monitor, OllamaTriage, DEFAULT_BASELINE_RUNS};
use modwarden::ollama::{OllamaClient, DEFAULT_OLLAMA_MODEL, DEFAULT_OLLAMA_URL};
use modwarden::postmortem::{
    run_postmortem, MaliciousPostmortem, OllamaPostmortem, PostmortemSynthesizer,
    SpecGuardPostmortem,
};
use modwarden::runtime::caps::seed_demo_hello_kv;
use modwarden::runtime::{RunError, Runtime, RuntimeConfig};
use modwarden::server::{router, PipelineHandle, ServerState};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::Arc;
use uuid::Uuid;

#[derive(Parser)]
#[command(name = "modwarden", version, about = "Deterministic Wasm runtime & zero-downtime postmortem host")]
struct Cli {
    #[arg(long, global = true, default_value = ".modwarden")]
    state: PathBuf,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, ValueEnum)]
enum ReviewerKind {
    Ollama,
    FakeApprove,
    FakeReject,
}

#[derive(Clone, Copy, ValueEnum)]
enum SynthesizerKind {
    Ollama,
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
        #[arg(long, value_enum, default_value_t = ReviewerKind::Ollama)]
        reviewer: ReviewerKind,
        #[arg(long, default_value = DEFAULT_OLLAMA_MODEL)]
        model: String,
        #[arg(long, default_value = DEFAULT_OLLAMA_URL)]
        ollama_url: String,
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
        #[arg(long, default_value = DEFAULT_OLLAMA_MODEL)]
        model: String,
        #[arg(long, default_value = DEFAULT_OLLAMA_URL)]
        ollama_url: String,
    },
    /// Start the live HTTP pipeline server
    Serve {
        handler_dir: PathBuf,
        #[arg(long, default_value = "127.0.0.1:3000")]
        addr: String,
        #[arg(long)]
        seed_demo_kv: bool,
    },
    /// Diagnose an alert, build + admit a Wasm guard, and hot-attach it live
    Postmortem {
        #[arg(long)]
        alert: Option<Uuid>,
        #[arg(long, default_value = "guests/hello")]
        handler: PathBuf,
        #[arg(long, default_value = "docs/hello-spec.md")]
        spec: PathBuf,
        #[arg(long, default_value = "wit")]
        wit: PathBuf,
        #[arg(long, default_value = "guests")]
        guards_dir: PathBuf,
        #[arg(long, value_enum, default_value_t = SynthesizerKind::Deterministic)]
        synthesizer: SynthesizerKind,
        #[arg(long, value_enum, default_value_t = ReviewerKind::FakeApprove)]
        reviewer: ReviewerKind,
        #[arg(long, default_value = DEFAULT_OLLAMA_MODEL)]
        model: String,
        #[arg(long, default_value = DEFAULT_OLLAMA_URL)]
        ollama_url: String,
        #[arg(long)]
        server: Option<String>,
    },
    /// Hot-attach an already-admitted guard module to a running server
    Attach {
        guard_dir: PathBuf,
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

fn build_reviewer(kind: ReviewerKind, url: &str, model: &str) -> Box<dyn Reviewer> {
    match kind {
        ReviewerKind::Ollama => Box::new(OllamaReviewer(OllamaClient::new(url, model))),
        ReviewerKind::FakeApprove => Box::new(FakeReviewer(Verdict::Approve)),
        ReviewerKind::FakeReject => Box::new(FakeReviewer(Verdict::Reject)),
    }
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
            ollama_url,
            accept_flagged,
        } => {
            let store = AdmissionStore::open(&cli.state)?;
            let rev = build_reviewer(reviewer, &ollama_url, &model);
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
            model,
            ollama_url,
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
                    let alerts =
                        mon.observe_run(&manifest.name, manifest.role, &sha, Some(&input), &events);
                    if !no_triage {
                        let triage = OllamaTriage(OllamaClient::new(&ollama_url, &model));
                        for a in &alerts {
                            write_triage(&cli.state, &triage, a, &events);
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
            handler_dir,
            addr,
            seed_demo_kv,
        } => {
            if seed_demo_kv {
                seed_demo_hello_kv(&cli.state)?;
            }
            let rt = Arc::new(Runtime::new(RuntimeConfig {
                state_dir: cli.state.clone(),
            })?);
            let store = AdmissionStore::open(&cli.state)?;
            let handler = rt.load_admitted(&handler_dir)?;
            let pipeline = Arc::new(PipelineHandle::new(handler, store.clone()));
            let monitor = Arc::new(Monitor::new(&cli.state, store, DEFAULT_BASELINE_RUNS));
            let sink = Arc::new(JsonlSink::open(&cli.state.join("events.jsonl"))?);

            let state = Arc::new(ServerState {
                runtime: rt,
                pipeline,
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

        Commands::Postmortem {
            alert,
            handler,
            spec,
            wit,
            guards_dir,
            synthesizer,
            reviewer,
            model,
            ollama_url,
            server,
        } => {
            let synth: Box<dyn PostmortemSynthesizer> = match synthesizer {
                SynthesizerKind::Ollama => {
                    Box::new(OllamaPostmortem(OllamaClient::new(&ollama_url, &model)))
                }
                SynthesizerKind::Deterministic => Box::new(SpecGuardPostmortem),
                SynthesizerKind::MaliciousSim => Box::new(MaliciousPostmortem),
            };
            let rev = build_reviewer(reviewer, &ollama_url, &model);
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
                &spec,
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

        Commands::Attach { guard_dir, server } => {
            let attach_url = format!("{}/admin/pipeline/guards", server.trim_end_matches('/'));
            let payload = serde_json::json!({ "module_dir": guard_dir }).to_string();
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
                println!("{:<36}  {:<6}  {:<16}  {:<12}  DETAIL", "ID", "SEV", "RULE", "MODULE");
                for a in alerts {
                    println!(
                        "{:<36}  {:<6?}  {:<16}  {:<12}  {}",
                        a.id, a.severity, a.rule, a.module, a.detail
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
