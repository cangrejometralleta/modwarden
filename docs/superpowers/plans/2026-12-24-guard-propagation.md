# Guard propagation — implementation plan

**Spec:** `docs/superpowers/specs/2026-12-24-guard-propagation-design.md`. Each task is test first;
`cargo test --all` passes before the next one starts.

## 1. Code rules, cases first, red/green
- `src/cases.rs`: `GuardCase{body, expect: Expect{Refuse, Accept}}`, `assemble_cases`, `verify_guard_cases`.
- `guards/CODE_RULES.md`, included in the synthesis prompt.
- `src/postmortem.rs`: `PostmortemSynthesizer::propose_cases`, `lint_guard_crate` (rustfmt, clippy),
  `synthesize_verified_guard` (red check, one retry with feedback), used by the server and the CLI.

## 2. Bundle and publisher
- `src/bundle.rs`: `Bundle`, `write_bundle`, `read_bundle`, `list_bundle_dirs`.
- `src/publish.rs`: `publish_outbox(outbox, remote, branch)`, in a throwaway clone, never forced.
- CLI: `serve --outbox`, `publish --outbox --remote [--branch] [--once]`.

## 3. Follower
- `LoadedModule` gains `origin` and `must_be_pure`; `PipelineHandle::detach_guard`.
- `src/follow.rs`: `Follower::reconcile`.
- CLI: `serve --follow-hotpatches <dir> [--follow-interval]`.
- Dockerfile (`rustfmt`, `clippy`, `publisher` target), README and design docs in both languages.
