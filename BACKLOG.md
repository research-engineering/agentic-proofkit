# Proofkit Backlog

This file is the canonical active-work ledger for
`research-engineering/agentic-proofkit`.

It tracks only current `NEXT`, `BLOCKED`, or `DEFERRED` work. It is not a
roadmap, release log, proof registry, architecture document, CLI manual, or
historical completion archive.

## Current State

Active work is limited to the rows below. Durable rules and reusable
architecture live in their owner surfaces:

- `README.md` for human orientation;
- `ADOPTION.md` for adoption, distribution, rendering, requirement, contract,
  test, and agent-guidance models;
- `NON_CLAIMS.md` for boundary denials;
- `docs/proofkit-contract-map.md` for command-family routing and agent
  decision procedure;
- `docs/release-process.md` for release-channel evidence and publication
  process;
- `docs/specs/**/requirements.v2.json` for durable machine requirements;
- `proofkit/*.json` for shipped machine contracts and proof routes;
- source, tests, package metadata, and workflows for executable behavior.

## Admission Rules

Add a row only when new work is accepted and cannot be represented more
precisely by an existing owner surface.

Every row must be falsifiable and include:

- `Status`: `NEXT`, `BLOCKED`, or `DEFERRED`;
- `ID`: stable owner-scoped identifier;
- `Scope`: one bounded reason to change;
- `Completion condition`: objective proof or explicit retirement condition.

When a row is completed, remove it from this active backlog after its durable
rule, evidence, or behavior is represented by the owning source, test,
contract, release artifact, provider record, or documentation surface. Do not
retain completed rows here as history.

Historical evidence belongs in pull requests, release artifacts, registry
records, generated release manifests, or the owning docs named above.

## Open Rows

| Status | ID | Scope | Completion condition |
|---|---|---|---|
| DEFERRED | GATE-DIFF-01 | Let a closeout gate inherit the verdicts of unchanged steps from a passing parent tree instead of rerunning every step. Inheritance is unsound today: `proofkit/witness-plan.json` input selectors do not declare every path some gate steps read (`go:test` and `self:coverage` read every tracked file, and `browser:check` and the Go format, vet and staticcheck steps read paths outside their selectors), and `go:vulncheck` is not deterministic because it consults a network vulnerability database. Deferred on its measured cost (2026-10-24). Over 40 consecutive first-parent commits, the rules of this row would have saved a mean of at most 2.1 s per commit, 0.2 % of a 22.7-minute hosted gate, even with an admitted traced receipt for every parent and a free trace check: 34 of the 40 commits change a gate-definition file or an input of `self:receipt` or `release:closeout` and so run the full gate (32, for a mean saving of 2.2 s, without the `release:closeout` inputs, which no selector declares yet), and the costliest steps cannot be inherited. The trace check that every gate needs multiplied median wall time by 1.5 for file reads and by 11 for process spawns in Linux micro-benchmarks, in its cheapest mode that sees reads, enumerations and failed lookups (`strace --seccomp-bpf`). Premises found false: `browser:check` lists the whole worktree with `git status` and reads the commit identity, the `./...` steps (`go:test`, `go:vet`, staticcheck and govulncheck) enumerate every directory, and the compact, receipt and boundary contract steps build the CLI with Go's VCS stamping, which runs `git status` too, so none of these steps can have narrow selectors; `browser:check` and `boundary-contract:check` each gave both verdicts on one unchanged tree, on three and five trees; on macOS the only unprivileged mechanism found that also covers failed lookups, `sandbox-exec`, hangs Firefox unless Firefox's own sandboxes are disabled, so it cannot trace `browser:check` unchanged; `release:closeout` has no witness command and so no selector for the full-gate trigger to match; the toolchain list named only Go, Node, npm and the browser engines, while gate steps also run git, Python and the shellcheck found on `PATH` and look up pyflakes there; and the full gate replayed cached `go:test` verdicts until `go:test` ran with `-count=1`. The known causes of the `boundary-contract:check` flips are fixed since: an early-refusal EPIPE race by the shared CLI transport assertion, and a lost macOS Unix-socket wake-up behind `spawnSync`'s `input` option by giving spawned CLI children their input as a file. In the `browser:check` flips, twice a WebKit navigation in one test of `tests/browser/workspace.spec.mjs` did not reach its target document and six page operations did not complete (three clicks, a page evaluation and a focus assertion in Firefox, one click in Chromium), each at the 30-second test timeout with zero retries and in a local full gate whose browser tests took 2.6 to 4.6 times as long as on the passing rerun of the same tree; no load was sampled during those runs, so none of these failures is known to lie inside the reopen condition's load envelope. | Reopen only when all of these hold: 20 consecutive full gates of one unchanged tree pass `browser:check` and `boundary-contract:check` with zero retries inside a load envelope, at least five of them with a median load per CPU of at least 3; fewer than half of the last 40 first-parent commits hit a full-gate trigger; and a trace overhead measured on the real hosted gate is below the mean saving then measured. Load per CPU is the 1-minute load average divided by the logical CPU count, sampled at least once a minute during those two steps and kept with the gate's record; inside the envelope its median is at most 6 and its maximum at most 12. A failure inside the envelope restarts the count; a gate that leaves the envelope is recorded with its verdict and samples and neither counts nor restarts the count; no timeout is raised, no retry is added and no CSP, console or security-policy check is weakened. A reopened row first traces every step's file reads, directory enumerations and failed lookups on its own tree, recomputes the saving over its own recent first-parent commits and resolves each false premise in its scope. Its requirement: every gate, full or differential, traces each step it runs and fails when a file read, directory enumeration or failed path lookup is not covered by that step's declared selectors (an enumerated directory only by a selector over its whole subtree, a failed lookup only by a selector that matches the probed path), and every step declares in its `proofkit/witness-plan.json` policy, validated by `witness-scheduler-plan`, whether its verdict is a deterministic function of its inputs, pinned toolchain and platform; the witness plan's cache policies, environment-class vocabulary and reuse non-claims are reconciled with that reuse in the same change. Only then does `AGENTS.md` admit differential closeout: a step's verdict is inherited from the parent's passing gate, run on a clean materialization of the parent's exact tree, only when the run that produced it passed that trace check, the step is deterministic, none of its selectors matches a changed path (a rename counts both paths), and the toolchain (Go, Node, npm, Python, git, shellcheck, pyflakes and the browser engines), operating system, architecture and the step's environment are identical; nondeterministic steps and steps without selectors always run, and the full gate runs for release objects, for changes to the gate definition (`package.json`, `package-lock.json`, `go.mod`, `go.sum`, `go.work`, `proofkit/witness-plan.json`, `playwright.config.mjs`, `tsconfig.browser.json`, `.github` and the sources of the trace check and the inheritance decision) and for changes that match a selector of `self:receipt` or of a witness command for `release:closeout`, which must first be added; both run only in a full gate. Mutation tests show that an undeclared read, a new file in an enumerated directory, a previously absent probed path (for example `vendor/modules.txt`), a read added by a step rerun in a differential gate, a rename, a nondeterministic step, a step without selectors, a toolchain or platform change, a gate-definition change, a change to a `self:receipt` input and a release object each force a rerun or the full gate. Until then every publishable object runs the full gate. |
| BLOCKED | GOVERNANCE-01 | Evaluate a generic explicit-inventory governance-observation command without promoting one consumer's policy into Proofkit; detailed candidate contract is retained in [issue #64](https://github.com/research-engineering/agentic-proofkit/issues/64). | A sanitized reproducible fixture detects one named failure without classifying its false-positive counterexample, existing owners are proven insufficient, and either a second independent consumer reproduces the predicate or the owner admits recurring first-consumer cost; otherwise retire the candidate. |
| DEFERRED | VALUE-01 | Admit exact value-evidence comparisons only after a real producer and downstream consumer establish the public record boundary; detailed candidate contract is retained in [issue #65](https://github.com/research-engineering/agentic-proofkit/issues/65). | A real execution-receipt projection, baseline producer, and downstream consumer prove an exact producer-output-to-admission round trip plus compact/full-graph inclusion or an intentional omission non-claim; otherwise no public command is added. |
| BLOCKED | RELOCATION-01 | Add provenance-bounded witness relocation candidates without introducing a second binding path or trusting a caller-authored prior digest; detailed candidate contract is retained in [issue #66](https://github.com/research-engineering/agentic-proofkit/issues/66). | An owner-admitted content-addressed baseline binds witness id, prior path and digest, source revision, evidence class, authentication non-claims, and freshness non-claims; the scanner then proves the zero/one/many match partition while remaining non-current until fresh execution evidence exists. |
