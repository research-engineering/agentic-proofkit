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
| DEFERRED | GATE-DIFF-01 | Evaluate reuse of individual step verdicts from a passing parent. The full gate remains mandatory for every publishable object. | All [reopening and acceptance conditions](#gate-diff-01) must hold before allowing inheritance. |
| DEFERRED | VALUE-01 | Admit exact value-evidence comparisons only for a real producer and downstream decision. [Proposal #65](https://github.com/research-engineering/agentic-proofkit/issues/65) retains the candidate contract. | Demonstrate one real execution-receipt projection binding witness and metric identities, a real baseline producer and a downstream consumer admitting the emitted projection unchanged for that same comparison. Exercise a decision-changing value and a mismatched reference. Prove inclusion or explicitly document intentional omission in both compact and full graph projections. Otherwise add no public command. |
| BLOCKED | RELOCATION-01 | Find candidates for a moved witness while keeping a single authoritative binding path. [Proposal #66](https://github.com/research-engineering/agentic-proofkit/issues/66) retains the candidate contract. | First require an owner-admitted, content-addressed baseline binding witness ID, prior path and digest, source revision, evidence class and authentication and freshness non-claims. A scanner must resolve that reference to one binding and reject caller-authored prior digests. Separate absent candidates from zero, one and multiple matches among readable files. Fail on unsafe or unreadable existing paths. No match count establishes current proof. Require fresh execution evidence at the new path. |

### GATE-DIFF-01

**Why the present design cannot save work on ordinary edits.** Both
`self:receipt` and `release:closeout` validate the package execution against
the [source snapshot](internal/tools/repositorysnapshot/snapshot.go).
The snapshot [reads each included file](internal/tools/repositorysnapshot/filesystem.go).
A complete selector set must therefore cover every such path. The proposed
full-gate trigger below then fires even for a change to one tracked document.
An empty diff also cannot renew an execution record for a different revision.
The [record validator](internal/tools/packageartifactrecord/record.go)
checks both revision and content.

At `1ea9ace`, 27 of the last 40 first-parent changes touched a gate
definition and 25 matched the declared `self:receipt` inputs. With 23 in
both sets, at least 29 would trigger the full gate. The limit is 19.
All 40 changed a tracked regular file. With complete snapshot selectors,
all 40 would trigger it. This bound follows from dependencies alone.
Hosted tracing overhead remains unmeasured. The plan still lacks a
separate `release:closeout` witness.
See [the earlier cost study](https://github.com/research-engineering/agentic-proofkit/pull/235)
for the previous window and the tracing and toolchain limitations.

**Reopen only when all three conditions hold.**

1. On one unchanged tree, 20 consecutive in-envelope full gates pass
   `browser:check` and `boundary-contract:check` with zero retries. Record
   the one-minute load average divided by logical CPU count at least once
   a minute during both steps and retain samples with each gate record.
   Median load must be at most 6 and maximum load at most 12.
   Five or more qualifying gates must have a median of at least 3.
   An in-envelope failure resets the count. Retain the verdict
   and samples for an out-of-envelope run without counting it or resetting
   the count. Do not extend timeouts, add retries or weaken CSP, console
   or security-policy checks.
2. Fewer than 20 of the latest 40 first-parent changes hit a full-gate
   trigger. Count both paths of a rename.
3. Measured tracing overhead on the real hosted gate is below the mean
   saving measured for that window.

**Before admitting reuse**, trace each step on its own tree, recompute
the saving and resolve the outstanding premises from the cost study.
Every full or differential gate must trace every step it runs and fail
on any file read, directory enumeration or failed path lookup outside
that step's declared selectors. A directory requires coverage of its
entire subtree. A failed lookup requires a selector matching the probed
path.

Each step's policy in `proofkit/witness-plan.json` must declare whether
its verdict is a deterministic function of its inputs, pinned toolchain
and platform. Validate the declaration in `witness-scheduler-plan` and
reconcile cache policies, environment classes and reuse non-claims in
the same change. Only then may `AGENTS.md` authorize inheritance from a
passing gate on a clean materialization of the exact parent tree. Require
the producing run to have passed the trace check, no changed path to
match the step's selectors and identical OS, architecture, step environment
and toolchain (Go, Node, npm, Python, Git, ShellCheck, pyflakes and browser
engines). Always rerun nondeterministic steps and steps without selectors.

Release objects, gate-definition changes and changes matching inputs of
`self:receipt` or `release:closeout` require a full gate. Both steps run
only in a full gate. Add the missing release witness and its selectors
before evaluating that trigger. Gate definitions include `package.json`,
`package-lock.json`, `go.mod`, `go.sum`, `go.work`, `proofkit/witness-plan.json`,
`playwright.config.mjs`, `tsconfig.browser.json`, `.github` and the sources
of the trace check and inheritance decision.

Mutation tests must detect an undeclared read, including one added by a
rerun step in a differential gate. Require a rerun or full gate for a new
file in an enumerated directory, a newly present probed path such as
`vendor/modules.txt`, a matching rename, nondeterminism, missing selectors
or a toolchain, platform or environment change. Test each full-gate trigger
independently, including a release object and a changed receipt input.
