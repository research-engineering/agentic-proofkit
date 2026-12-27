# Non-Claims

Proofkit owns reusable proof infrastructure primitives only after the relevant
source, contracts, tests, and release evidence are imported and reviewed.

This repository state does not claim:

- runtime implementation readiness;
- package publication readiness;
- public-source provenance for a package version unless that version was
  released from an intentionally public source repository and its release
  assets, registry identity, and checksum manifests are artifact-closed;
- source-code completeness;
- production readiness;
- vulnerability absence;
- license approval for future dependencies;
- consumer repository security coverage;
- consuming repository requirement meaning;
- consuming repository proof-binding adequacy;
- consuming repository command policy;
- native witness execution;
- command pass evidence;
- receipt authenticity;
- proof freshness;
- a measured improvement over a baseline from an admitted receipt,
  a compact proof route or an evidence graph alone;
- merge approval;
- rollout approval;
- deployment approval;
- package-registry access-control proof;
- provider-side CodeQL, OSV, Scorecard, secret-scanning, or dependency-scanning
  absence-of-findings, ingestion freshness, or dashboard processing success;
- GitHub branch-protection proof;
- Trusted Publisher or OIDC publication proof;
- generated HTML, Markdown, reports, lookup graphs, or agent envelopes as
  canonical repository source;
- remote publication, hosting, authentication, access control, TLS,
  revocation, or freshness of specification views; the browser server serves
  only on literal loopback hosts and consumer-hosted copies are under consumer
  control;
- execution or verification on macOS 13 or 14: Darwin binaries declare a macOS
  13.0 Mach-O minimum, so those releases are binary-compatible by toolchain
  metadata only. Required CI executes Darwin arm64 on `macos-15`. Darwin x86_64
  is cross-built; the release workflow separately requires native Intel macOS 15
  qualification of original npm and Python candidates before publication. This
  does not qualify an unexecuted candidate or retroactively qualify earlier
  releases, nor does that gate prove execution on macOS 13 or 14.
  The result of a specific runner does not qualify every later macOS release.

Consuming repositories must keep their own specifications, proof bindings,
native witnesses, CI gates, rollback policy, and rollout decisions.

Integration source/check provides bounded portable generation and read-only
generated-byte freshness. Managed integration plan/apply/recover provides
explicit install, update, removal and recovery through the repository
transaction owner. Neither proves host instruction discovery or activation,
grants tool permissions, or authorizes native execution. Manual shell export
does not prove native-host integration. `current` neither proves semantic full
proof nor guarantees stability after return. Consumed registered-contract
identity is not complete transitive native-semantic identity, and byte budgets
are not token counts.

Declared witness routes do not prove execution. Installed npm/Python integration
smokes and final frozen-tree closure require actual execution against the named
source and artifacts. Native-host discovery, body loading, and approved-launcher
invocation require separate isolated evidence; direct CLI calls cannot prove
skill use. Removing an on-disk file does not revoke already-loaded instructions.
Read-only checks do not suppress filesystem-owned access metadata updates or
exclude uncooperative writers. Cancellation after the final pre-emission check
cannot retract bytes accepted by an external stdout writer, and prefix-accepting
transport failure does not imply an atomic sink.

Reference infrastructure boundary:

```text
Proofkit may own reusable grammar, algorithms, reports, rendering/view-model
machinery, selective planning, impact routing, receipt validation, and agent
guidance when those capabilities are generic.
Consuming repositories provide the requirement sentences, policies, witnesses,
receipts, and rollout decisions.
```
