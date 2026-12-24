# Create, test, propagate: AI guards across replicas — design

Date: 2026-12-24. Status: **approved and implemented**.

## Intent

When AI can find and generate attacks faster than vendors can patch, a running cluster has to cover
itself in the meantime. A guard synthesized on one replica must reach the others without a human, and
a human must be able to improve or withdraw it afterwards.

Cycle: **create, test, propagate**, then humans refine.

## Goals

- Synthesized code follows the project's code rules, and the host enforces them.
- Test first: the cases exist before the code, and only a guard that passes them is published.
- Every replica applies a published guard automatically, after verifying it itself.
- Git holds the history. The key that writes to it is never where LLM code is compiled.
- A human can withdraw or replace a guard by changing the branch.

## Non-goals and anti-goals

- No automatic commit to `main`, and no automatic change to handler code.
- No human approval before a guard is applied.
- A replica never runs a `.wasm` taken from git.
- No agreement protocol between replicas; they converge by reading the same branch.

## Flow

1. **Cases first.** The LLM returns test cases as data: `[{"body": {...}, "expect": "refuse" | "accept"}]`.
   The host adds the observed attack (`refuse`) and the route canaries (`accept`); the LLM cannot
   remove them. This is a separate call, made before any code exists.
2. **Red.** At least one `refuse` case must pass the current pipeline. If none does, there is nothing
   to patch.
3. **Code.** A second call writes `lib.rs`. Its prompt includes the project's guard code rules.
4. **Green.** `rustfmt --check`, `clippy -D warnings`, pinned build, static admission, every case in
   Wasmtime, LLM review. One retry with the failure fed back; then stop and publish nothing.
5. **Attach locally**, as today.
6. **Package.** The server writes a bundle to an outbox directory.
7. **Publish.** A separate process commits the bundle to the `hotpatch/guards` branch.
8. **Follow.** Each replica verifies new bundles (step 4, with its own build) and attaches them.

Cases are data, never Rust tests: `cargo test` would run LLM code natively, outside the Wasm boundary.

## Pieces

| Piece | Has | Does not have |
|---|---|---|
| `modwarden serve` | LLM, compiler, outbox, read-only checkout | Any git credential |
| `modwarden publish` | Outbox, write key for one repository | LLM, compiler |
| Sync sidecar | Read key | Everything else |

**Bundle:** `hotpatch/<route-slug>/<guard_name>/` with `src/lib.rs`, `module.toml`, `cases.json`,
`report.md` and `patch.json` (`route`, `handler_sha256`, `rule`, `created_at`, optional `replaces`).

**Publisher:** accepts only those file names, with size limits, refuses links and paths outside the
bundle, and never executes anything. It appends commits and retries on a rejected push. It never
force-pushes.

**Follower** (`serve --follow-hotpatches <dir>`): applies a bundle only when the route is served and
`handler_sha256` matches the active handler. A fixed handler therefore stops receiving old guards.
Removing a bundle from the branch detaches its guard; `replaces` swaps one guard for another.

## Safety

- Whoever can write to the branch can add a guard to every replica. Protect the branch.
- A guard has no `net` or `kv`. Its worst case is refusing or altering requests.
- The current gates check purity only on canaries. **Followed guards must return their input
  unchanged on every request, and the host enforces it at run time.**
- Replicas build from source, so they run `rustc` on code from git. The same lexical checks apply,
  and they need the `full` image.
- If publishing fails, the local guard stays attached and the failure is reported.

## Docker

The image holds no secrets. `full` adds the `rustfmt` and `clippy` components. The publisher is a
small image with `git`. Keys are mounted at run time.

## Approaches

| Approach | Trade-off | Decision |
|---|---|---|
| A. The server commits and pushes to `main` | Simplest; puts the write key next to the compiler | Rejected |
| B. Separate publisher to a `hotpatch/` branch | One more process to deploy | **Chosen** |
| C. Shared volume between replicas | No git credential; does not cross clusters | Rejected |

## Delivery order

1. Code rules, cases first, red/green (useful on a single replica).
2. Bundle and publisher.
3. Follower, run-time purity and withdrawal.

## Left to the builder

Polling interval, git invocation, outbox cleanup, where the guard code rules live.

## Related

`2026-12-21-ai-patch-notifications-design.md` (approved, not implemented) covers telling a human that a
patch happened. A published commit helps, but does not replace it.

## Acceptance

1. A guard whose cases fail is never attached or published.
2. With two replicas, an attack on one leaves both refusing it, with no failed valid requests.
3. The `serve` process holds no credential that can write to the repository.
4. Removing the bundle detaches the guard on both.
