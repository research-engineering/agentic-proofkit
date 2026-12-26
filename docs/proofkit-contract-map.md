# Proofkit Contract Map

Status: maintained consumer routing surface.

Owner: `proofkit`.

## Purpose

This map helps consuming repositories choose the smallest Proofkit CLI command
or JSON contract without loading the full README or source tree. It is not an
exhaustive schema reference. The canonical command inventory is
`proofkit/cli-contract.v2.json`. The process contract publishes flag operand
counts and the standalone `--version` invocation. Released binaries report
the version embedded from the package manifest. Source builds report
`(devel)`.

Every value-taking flag admits one occurrence, except the append-valued
`--touched-rule-id` and `--local-environment-class` selectors. Repeated scalar
flags are refused before input is read, including equal repeated values.

In a command direction, `childDefinitionBindings` binds `pathSegments` to the
one shipped `definitionRef` and its digest; `*` means each array element.
`pathRelations` declares a native-owned derived path rule, while
`handoffClauses` scopes the changed anchor schema to the submitted one-shot
variant. These records describe named changed children only. Every published
contract definition is a structural JSON Schema that describes nested fields
too; structure does not claim their semantics, so native admission and runtime
witnesses remain mandatory.
Its `commandRouteGrammar.omittedRoutePolicy` field owns how consumers expand a
command record that omits an explicit `route`.

Compact proof declaration v2 has one structural definition:
`proofkit.compact-proof-contract.input.v2.json-schema`. Its raw table headers
may be permuted or padded; the normalized column name selects each cell type,
including the independently permutable witness rows. Load this schema resource
once and compose `$ref` references to its `$id`, rather than duplicating the
identified schema inline. Child bindings apply to the child value when present
and non-null in the admitted variant; they do not make an optional child required.
Native admission still owns canonical numeric tokens, privacy, normalization,
identity parsing and cross-record references. Parent commands publish their
own structural schemas with the same native-semantic limits. The installed
machine-contract resource is bounded to 8 MiB; this does not raise other
package entry limits.
The source JSON keeps one compact command or definition per line so a Git diff
shows which records changed.

Each structural variant `schema` is a self-contained JSON Schema document.
A repeated object subschema of its root resource is shared when it contains no
`$id`, `$anchor`, `$dynamicAnchor`, `$dynamicRef`, `$recursiveAnchor` or
`$recursiveRef`, is neither the root nor a direct root `$defs` entry, and
sharing it reduces the canonical byte count. Larger subschemas are decided
first. When a subschema is shared, its first counted occurrence in canonical
order becomes the entry: copies inside that occurrence keep counting as
repetitions, and copies inside its other occurrences no longer count. A shared
subschema is published once as a root `$defs` entry named `shared-` plus the
first 16 hexadecimal digits of the SHA-256 of its canonical expanded JSON,
and every counted occurrence becomes a pure `$ref` to it.
Other repetitions stay inline; for an eligible subschema this means that one
reference per copy plus the entry would not be shorter than the copies.
Inlining exactly the `shared-` entries yields the native owner schema;
embedded `$id` resources are never shared. Compile each variant as its own
document, because its references resolve only at its root.

In a source checkout, the schema-completeness oracles check the published
structural schemas against a test-owned manifest: every command direction and
variant is enumerated, the structural constraint classes each schema expresses
are recomputed, and class-targeted mutants of recorded native observations are
refused. The manifest's native-owned constraint records are a verified lower
bound, not an inventory: each recorded owner is reachable from its command
route, and an input class recorded as absent means only that no indicator of
that class is reachable from the route. The schemas never become semantic or
policy authority; native admission remains authoritative and may refuse values
a schema admits.

A fresh scaffold routes its generated witness input to `witness-plan` and
marks requirement bindings as caller content. The workflow accepts a
`bootstrap_witness_plan` reference for that first step. A `witness_plan`
reference continues to name a scheduler-plan input.

Fragment-v3 binding rows place `owned_invariant` before `invariant_role`.
The nine-cell form starts with `requirement_id`, `owned_invariant`,
`invariant_role`; the ten-cell form inserts `scenario_id` immediately after
`requirement_id`. The remaining cells are `blocking_status`,
`required_environment_classes`, `positive_witness`, `falsification_witness`,
`verify_commands` and `declared_mutation_claim_id`. Canonical output has its
own explicit column order, with `invariant_role` before `owned_invariant`.

Repository-relative path selectors are anchored to the repository root. A
matched directory selects its descendants. Within a segment `*` matches
characters other than a slash. A complete `**` segment may cross directory
boundaries. Adjacent `**` operators within a complete segment have the same
meaning.

For temporary endpoint evidence, provide `policy.endpointEvaluationTime` as an
RFC 3339 UTC timestamp. An expiry must be strictly later than the supplied
instant. Admission uses that declared instant and does not fetch endpoint or
clock evidence.

`receipt-currentness-scope` and `receipt-trust-class` publish nested input and
output structures, including required nullable fields and typed report
diagnostics. Their optional inputs in
`selective-gate-obligation-decision-input` bind those same owners. Native
admission still owns normalized uniqueness, reference resolution and declared
trust-policy evaluation. Check IDs must be unique across both check lists of
each obligation receipt. A failed JSON report is an admitted negative result,
not an input-admission error; the latter produces stderr without a report.

Input-admission stderr is a human diagnostic, not a machine contract. A JSON
syntax rejection of `--input` ends with `at line L, column C (byte offset B)`:
line and column are 1-based, the column counts Unicode scalar values and the
byte offset is 0-based. Commands whose frozen predecessor-stream corpora pin
exact stderr bytes, such as `self-check`, keep the unlocated message. Requirement
source admission describes up to eight independent faults of one rejected
source on one `; `-separated line and counts the remainder as `N more`; a line
longer than 512 Unicode scalar values keeps its first 512 and ends with
`...<truncated-diagnostic>`, so later descriptions and the `N more` count can be
cut off.

A command's `contractId` versions its admitted semantics; `schemaVersion`
names the outer JSON wire shape.

Precisely, a direction's `contractId` versions its wire shape and its
specified meaning. Between two releases it changes exactly when (a) the outer
`schemaVersion` changes, the new release emits a record shape the previous
release never emitted, or the new release requires an input shape the previous
release did not accept; or (b) the CLI contract or a bound requirement
statement gives a record that both releases admit or emit a meaning different
from the one the previous release's text gave it. It does not change for
implementation-only changes: a defect correction, narrower or wider admission,
a changed value of a behavior the previous text did not specify, human
diagnostics, or text, Markdown or HTML renderings. The release change record
declares each such observable change and states whether it is breaking. The
specified text is the direction's shipped CLI contract record (compatibility
summary, field descriptions, structural schema) and the requirement statements
bound to the command; guides such as the README, `ADOPTION.md` and this map's
prose, runtime messages and code comments are not. A change that makes the
previous text false for a record both releases handle must change that text,
so (b) applies. Correcting published text that the previous release's
behavior already contradicted is a defect correction, not a change of
specified meaning. The rule governs changes made after its adoption; identities
set before it are retained.

Adoption workflow output contracts use semantic v2 with wire
`schemaVersion: 1`, including the workflow carrier of
`adoption-contract-envelope`. The workflow embedded in
`scaffold-project-structure` keeps those semantics.
The enclosing scaffold output uses semantic v3 and its profile plan uses
semantic v2, both with wire version 1. In profile provenance, `default`
identifies the built-in spec glob used without an explicit glob or preset.
An explicit copy of that glob remains `caller_input`. For grouped JSON
specifications supply the matching repository globs explicitly.
For `new_repository` and `existing_gradual_adoption`, missing `presetId`
requests `preset_choice`;
missing prepared inputs request `missing_context_ref`. Envelope actions and
the `what changed` question refer to exact local `contextRefs[].refId` values,
not raw plan input IDs. Prepared input paths cannot be the stdin sentinel
`-`; the workflow command itself can still receive JSON through `--input -`.
Workflow blockers publish `inputAlternatives` as an OR of complete AND bundles
of still-missing input kinds. An empty array denotes a scalar preset choice,
not a satisfied input bundle. Supplying one entire bundle resolves that blocker;
it does not resolve unrelated blockers or approve the supplied content.
Prepared scaffold and bootstrap input paths also refuse `-`; ordinary output
filenames are not subject to that input-role restriction.
Bootstrap input uses semantic v2 and scaffold input semantic v3, both with wire
schemaVersion 1. Scaffold-owned input paths are normalized; child-owned bootstrap
references preserve their exact admitted paths. Materialization rejects both
equal file paths and file/descendant conflicts. Child roles come from their
owner, not filenames, and executable input bindings require the expected
materialization source, JSON content and available-payload status.

Generated gradual-adoption guidance is portable source data. Its optional
`agentGuidance.proofkitCommands` maps the closed operations `gradual-adoption`,
`gradual-adoption-guidance` and `witness-plan` to exact materialized input paths;
`agentGuidance.commands` remains caller-authored text. The actual invocation
profile renders generated commands on read, so saving guidance never pins a
launcher or Python interpreter. The guidance input uses semantic v3 and the
delegating aggregate input uses semantic v5. The guidance and bootstrap
outputs retain semantic v2.
Their wire headers are unchanged. Invalid optional guidance values retain the
existing collected-failure behavior rather than creating executable routes.
If bounds remove a generated command's required context, its argv is omitted.
An independently admitted caller command with the same display may remain under
the same local ID as scalar diagnostic text, without argv; text equality alone
does not confer caller provenance or a structural role.
The native-witness action uses only independently declared caller commands;
prepared Proofkit operations remain planning or inspection routes. Guidance
references resolve through source-role contexts, including the declared owner,
rather than interpreting raw caller text as a local ID. Scalar fallback changes
only display/argv and cannot restore previously pruned sibling references.

Guidance keeps source failed-rule and warning-rule identities separate from
report identity. A failed report without failing-rule attribution remains
visible as a report-level failure; `enforce-touched` fails closed because its
location cannot be proven outside the checked scope. Attributed failures
outside touched scope remain nonblocking. A report ID is never a substitute
for an absent rule ID. Gradual adoption emits named failure rules. For
`enforce-touched` with `checkedScope=touched`, regenerate numbered source
failures and select the named rules, or use a full-scope review. The same
ordinal can name a different failure after a previous failure is fixed.
The positional rule check matches the current Proofkit source report kind.
Other producers retain their own identifier conventions.

The capability map input and output and the repository profile input use
semantic v2 with wire version 1. Preserve every byte of a path, including
the part before `::` in a structured selector. Remove decorative whitespace
from literal command tokens at their source. Recompute route identities
after correcting the spelling of a referenced file.

The registry consumer composer output uses semantic v2 with wire version 1.
The accepted rule requires successful evaluation by the consumer. Missing
preconditions and unavailable checks never supply that result.

For test inventory diagnostics, simple identifier tuples retain the original
colon separator. A tuple containing a colon uses `v2#` followed by the ordered
identifiers separated by `#`, which is outside the identifier grammar. Read
the diagnostic class from its prefix. Regenerate ambiguous legacy reports.

Structured coverage retains one row per scenario and witness pair for each
requirement. Its `scenarioCount` counts rows. Compact coverage uses the
surface-scoped scenario key. Test-surface coverage matches both owner and
path. A dead-zone key includes the kind of surface as well as its ID.

In a context catalog, a shared binding ID does not assert identical input
versions. Compare the role, path and digest for each source before combining
facts across projections. A context slice retains selected nodes and their
ancestors. Their sources share the requirement budget in source ID and
requirement ID order. To restrict matches further, use explicit requirement
or owner filters. Workspace descendant lookup has a separate scope.

Readiness sections match named headings at any level, including nested
sections, with the innermost matching ancestor taking precedence. A declared
workspace option accepts both a separate value and an equals-delimited one.
Empty workspace package and known-name lists are valid together. For each
selected profile witness, supply commands and environments directly or on
its binding. A different witness cannot supply them. Classes on selected
preconditioned surfaces must be known and allowed.

For `change plan --agent-envelope`, a repair step's `evidenceRefs` contains
the current checkpoint's finding IDs. Keep any other retained findings in
`contextRefs` available for inspection without expanding the repair scope.

For `impact`, include every binding declared for each changed witness path.
An independently changed source must match a generated artifact's source
patterns. The generated path itself cannot satisfy that condition. A
successful selective plan must retain the witness route for each proof-like
path. Resolve missing routes before collecting evidence.

Selective-evidence output uses semantic v2 with unchanged report wire headers.
Its envelope joins planned command tuples through generated local command IDs;
unplanned receipts remain diagnostics rather than planned retry commands.
When the plan is closed, restore its missing routes and replan before retrying
selective commands. Only an independently authorized full gate can replace
that route. Both missing and duplicate receipts are reported. An unexpected
duplicate keeps its full command tuple and is classified as unplanned.
`receipt_artifact.ref` resolves to a local path context whose `ref` preserves
the exact admitted locator. Required receipt classes remain distinct from
artifacts. Command and receipt losses are counted independently before
filtering; a locator that cannot survive wire admission withholds the whole
artifact record rather than publishing a diagnostic replacement as a path.

Receipt producer, selective planning, evidence, projection and obligation-decision
adapters preserve canonical path references through path-specific admission,
including significant whitespace. Prose privacy remains separate. These
corrections refresh contract digests without inventing a new wire shape.
Previously trimmed producer/selective/trust locators can now fail exact linkage;
align corresponding fields to the intended literal filename, not just a new
digest, and do not blindly trim significant spaces. Canonical references are
not evidence of file existence or native execution. Guidance owner-route path
lists likewise preserve the exact planned filenames in persisted payloads.

Agent-route output semantic v4 separates exact structural references from
redacted or truncated diagnostic text. Observed-report blockers reference local
contexts by ID. Adoption-doctor output semantic v2 likewise uses source-role-aware
contexts and top-level action `evidenceRefs`, rather than duplicated path-valued
selectors. These representations route inspection, not evidence authentication.

`contractId` and `schemaVersion` need not coincide. Adoption
materialization plan/apply input v3 retains payload `schemaVersion: 2`, while the
six adoption/integration lifecycle output contracts use semantic v2 with outer
`schemaVersion: 1`. Fresh transaction plans and journals use `schemaVersion: 3`
and Unicode 17 canonical caseless path matching. Standalone manifests require
consistent spelling of shared directory prefixes. Replan after correcting
conflicting spellings. A retry of a changing plan requires the matching
retained applied receipt, even when the target bytes already match. Fresh
unchanged plans still identify the currently satisfied state. Retained
transaction versions 1 and 2 keep their historical path rules and recovery
identities. Transaction receipt version 2 is independent.
The exact compatibility clauses and native-owner bindings are shipped in the
CLI contract, not inferred from the enclosing structural definition.

`workspace-shard-partition` input/output contract v2 retains wire
`schemaVersion: 1`. Native admission limits the shard count before nested node
admission and the aggregate expanded work and normalized UTF-8 text before
building any shard report. The installed input schema describes the exact
quotas and charges repeated occurrences; it does not implement the aggregate
calculation or claim exact memory, serialized-output size, or latency bounds.
Execution order within a successful shard is its dependency-ordered closure
restricted to owned roots, including dependencies through non-root packages.
Inputs beyond these operational quotas are rejected without a partial report.

Formal rule:

```text
Contract map routes humans and agents.
CLI/JSON records own cross-language behavior.
Go packages implement the shipped executable.
Consumer repositories own product truth, local policy, and native witnesses.
```

Scope-class rule:

```text
Most commands consume explicit caller-owned JSON/input refs.
Explicit filesystem scanners must be named in the CLI contract.
Scanner commands require caller-selected roots or scopes.
No command may infer ambient repository truth from the current directory.
```

## Capability Routes

Exact, non-overlapping CLI navigation membership is owned by
`proofkit/command-families.v1.json` and exposed through `help families` and
`help family <family-id>`. The table below is a cross-cutting capability map:
commands may appear in more than one row because a workflow can cross several
owner boundaries. It is not a second command-family inventory.

| Family | Main commands | Caller provides | Proofkit owns | Consumer owns | Output authority |
|---|---|---|---|---|---|
| Repository transaction maintenance | `transaction inspect-residue`, `transaction quarantine-residue` | explicit repository root; exact inspected SHA256 observation for quarantine; no JSON input or stdin | read-only absent/eligible observation, exclusive observation-bound whole-directory relocation, destination-first retry refusal, closed non-disclosing output and preserved terminal evidence | disposition authorization, unresolved unsafe state, archive retention/disposal, historical effect assessment | version-1 inspection or relocation observation only; no guessed transaction identity, transaction receipt, rollback, deletion or recovery claim |
| Agent integrations | `integration source`, `integration check`, `integration plan`, `integration apply`, `integration recover` | explicit tool for source/check/plan/apply; root for filesystem operations; operation and both reviewed identities for apply; transaction/action for recovery | one bounded renderer, read-only freshness, canonical cooperative baseline, and managed file lifecycle through the native transaction owner | launcher admission, instruction ownership, host discovery/activation, permissions and native verification | generated source, freshness classification, reviewed transaction plan or historical transaction receipt; none proves host activation |
| Project state navigation | `status`, `next` | explicit repository root | bounded transaction-first materialized-project inspection, normalized observation identity, deterministic project-state classification, and one non-executable next action; admitted in-bound records bind exact content digests, while unread out-of-bound records intentionally identify only their invalid class | repository policy, byte identity for unread out-of-bound records, witness execution, receipt trust/currentness/scope, merge, release, deployment, rollout, and production readiness | project-status report, next-action packet, or bounded text projection |
| Project browser entry | `view --repo-root <caller-selected-root>` | one complete materialized project at an explicit root; optional bounded browser session flags | one closure-admitted capture, context schema 4 with composite source identities, existing workspace and declared-relation graph, source-bound Unicode handoff and owned server cleanup | source editing, native witness execution, proof coverage, baseline comparison, freshness after capture, owner approval, merge or release authority | bounded JSON plan, loopback browse session or compact one-shot terminal packet |
| Agent workflow planning | `change plan`, `native-evidence-guidance` | explicit checkpoint, completed stage ids, bounded context refs, governing authority ref, and required context ref ids | optional built-in `proofkit.reviewed-change.v1` checkpoint relation, reference-closed next-stage context, deterministic agent prompts, bounded text/JSON/envelope projections, and repository-neutral native-evidence guidance with closed applicability classes | custom workflow topology, repository state discovery, stage execution, native witness semantics, evidence collection, review conclusions, merge, release, deployment, and rollout authority | next-action plan, terminal workflow report, bounded agent envelope, or guidance catalog |
| Adoption and scaffolding | `adopt plan`, `adopt materialize plan`, `adopt materialize apply`, `adopt materialize recover`, `repository-inventory`, `adoption-contract-envelope`, `adoption-workflow-plan`, `adoption-checklist`, `adoption-doctor`, `gradual-adoption`, `gradual-adoption-bootstrap`, `gradual-adoption-guidance`, `capability-map-admission`, `pilot-admission`, `scaffold-profile-plan`, `scaffold-project-structure`, `stack-preset` | explicit repository root, explicit fresh/code-baseline/audit-from-code intent, optional stack hint, owner-reviewed candidate packet, expected transaction and desired-state identities, recovery action, aggregate adoption contract envelope, checklist facts, target paths, owner routes, caller-extracted stale authority vocabulary facts, explicit pre-spec capability observations, and pilot records | bounded fixed-catalog root inventory, candidate-only front-door tasks, owner-closed read-only materialization plans, confined transactional apply and recovery receipts, aggregate contract-envelope admission, deterministic starter plans, checklist/report admission, bounded guidance envelopes, dry-run manifests, pre-spec trust-mode admission, adoption gap and stale-authority classification, and pilot shape admission | stack selection, arbitrary source inspection, candidate review, final requirement meaning, proof adequacy, rollout policy, text extraction, code observation extraction, and pilot truth | inventory, candidate-only plan, transaction-bound materialization plan or receipt, selected child output, report, seed packet, or agent envelope |
| Requirement source | `capability-map-admission`, `requirement-authoring-plan`, `requirement-source-admission`, `requirement-source-conversion`, `requirement-source-transition`, `spec-overview-claims`, `requirement-spec-tree`, `requirement-spec-tree-view`, `requirement-source-view`, `requirement-browser-server` | `requirements.v2.json`, a grouped source or flat conversion document with `--to flat|grouped` and the digest-named `--baseline` for import, caller-owned capability maps, caller-owned authoring facts, overview claim extraction, explicit spec hierarchy, view options | candidate seed admission, candidate-only authoring packets, source-shape admission, one-model flat/grouped conversion with ownership and staleness refusal, lifecycle checks, explicit tree topology/source-ref admission, shared safe renderer fragments, presentation-only views | requirement meaning, extraction completeness, Markdown extraction completeness, hierarchy ownership, proof adequacy, file materialization, flat documents as sources of record | capability map report, authoring packet, source report, conversion result, spec-tree report, rendered view, or browser presentation |
| Requirement proof binding | `requirement-bindings`, `binding-partition`, `proof-slice`, `evidence-graph`, `requirement-proof-resolver`, `requirement-proof-source-set`, `requirement-proof-view`, `spec-proof-bundle-admission` | requirement records, bindings, witness commands, source-set facts, receipt reports, partition policy | graph validation, binding partition projection, compact slices, declaration-only compact route projection with full binding identity and role-qualified witness routes, resolver projection, bundle linkage checks | selector resolution, oracle quality, witness execution, mutation adequacy, finding completeness, proof freshness, trust, assurance, merge policy | proof report, partition report, slice, declaration lookup graph, or view |
| Test inventory and coverage | `test-evidence-inventory`, `test-evidence-inventory --projection discovery-draft`, `test-evidence-inventory --normalized-inventory`, `requirement-coverage-input-compose`, `requirement-coverage-view`, `requirement-browser-server --view coverage` | caller-owned direct or source-set test inventory, caller-owned explicit test discovery facts, declared quality findings, requirement source, proof binding or compact proof contract, coverage universe, optional owner-invariant registry, aggregate coverage compose input | strict inventory/source-set admission, candidate-only discovery draft projection, fail-closed normalized inventory projection, deterministic coverage-view input composition from explicit facts, missing declared assertion-signal and declared-quality classification, bounded agent action guidance, requirement/test/command/owner-invariant joins, nonsemantic command-evidence classification, stable coverage failure/warning classifications, presentation-only coverage view | inventory completeness, oracle quality, test quality, test discovery extraction, native test execution, receipt freshness, producer trust, merge policy | candidate inventory guidance, inventory report, normalized inventory data product, coverage-view input, coverage view, or browser presentation |
| Selective planning | `changed-path-set`, `requirement-impact-input-compose`, `impact`, `selective-gate-plan`, `selective-gate-evidence`, `selective-gate-obligation-decision-input`, `proof-obligation-algebra`, `obligation-decision` | changed paths, base/current requirement sources, base/current declaration-only proof contracts with zero or more scenario bindings per requirement, generated-artifact policy, local environment policy, proof-like path policy, scan obligation ownership, planned receipts, obligation routes, obligation algebra records | fail-closed impact input composition, binding-aware fan-out, fail-closed planning, receipt comparison, obligation algebra admission, bounded agent packets | git diff truth, repository scanning, command execution, producer trust, final admission | composed impact input, plan, evidence report, obligation algebra report, or obligation input |
| Receipts and producers | `proof-receipt-admission`, `receipt-producer-admission`, `receipt-currentness-scope`, `receipt-trust-class`, `producer-policy-self-proof` | receipt sets, producer policy, scope/currentness facts, trust classes | receipt shape, producer/receipt compatibility, self-proof diagnostics | producer authentication, freshness policy, CI trust roots | receipt/provenance report |
| Release and deployment | `release-authority`, `external-consumer`, `registry-consumer-proof-input-compose`, `registry-consumer`, `deployment-evidence-admission`, `completion-criteria`, `branch-authority`, `readiness-closeout` | package facts, tarball/registry facts, explicit primitive registry/install/smoke facts, deployment evidence, criteria, branch facts | artifact/channel boundary checks, registry-consumer input composition, release diagnostics, falsifiable criteria shape | package publication, registry fetch, package-manager execution, deployment, rollback, approval | composed input, release/deployment/readiness report |
| Supply-chain and quality | `self-check`, release workflow, `npm run release:sbom`, `npm run self:coverage`, `npm run go:actionlint`, `npm run go:bench` | release artifacts, source workflows, specs, bindings, witness plans, command-oracle candidate inventory, independently authored counterfeit corpus, explicit benchmark invocation | deterministic self-check report shape, SBOM candidate evidence, exact-file materialized-snapshot package-scoped selected-test execution, production-owner counterfeit decisions, strict one-read and current-owner command-oracle diagnostic admission, execution-backed coverage metrics, workflow lint routing, benchmark entrypoints | assertion-branch execution, mutation adequacy, producer authentication, public-source provenance, vulnerability triage, license approval, CI run admission, release approval | self-check report, SBOM, command-oracle diagnostic, metrics report, CI signal, or benchmark output |
| Repository structure | `repo-profile-admission`, `workspace-manifest-facts`, `workspace-registry`, `workspace-changed-package-plan`, `workspace-shard-partition`, `typescript-public-api-surfaces`, `text-policy`, `secret-scan`, `package-runtime-dependency-admission` | explicit repo/profile facts, caller-owned manifest records, caller-owned roots, caller-owned text file inventories, explicit TypeScript package-manifest and per-condition source paths, optional `environmentClassPolicies` tuples | structural admission, manifest-to-workspace fact projection, workspace graph projections, bounded TypeScript package public API checks over referenced files, text policy admission, explicit-inventory secret-like text detection, shard plans | repository freshness, git/file discovery, compiler output provenance, command policy, package manager truth, provider secret scanning | structural, fact, policy, or planning report |
| Custom and generated artifacts | `custom-rule-boundary`, `document-lifecycle-boundary`, `rendered-artifact-freshness`, `conformance-profile`, `json-report-cli-adapter-source`, `witness-plan`, `witness-scheduler-plan` | custom rule metadata, document lifecycle records, artifact digests, profile manifests, command metadata, adapter language | boundary checks, generated-view freshness shape, deterministic adapter source generation, scheduler metadata checks | rule execution, document meaning, cache contents, CI scheduling, committed generated-source freshness | boundary report, generated source artifact, or scheduler report |
| CLI metadata | `help` | optional full public command route or help flag | built-in command catalog and help text routing | command selection, semantic proof, freshness, merge policy | text help only |

The `npm run release:sbom`, `npm run self:coverage`, `npm run go:actionlint`,
and `npm run go:bench` routes above are maintainer commands for a source
checkout. They are not installed-package APIs because their implementations
depend on repository-only `internal/` or workflow sources. Installed consumers
must use the public `agentic-proofkit` CLI routes declared in
`proofkit/cli-contract.v2.json`.

## Migrating Repository Route

For imperfect repositories, use Proofkit as a transition toolkit rather than a
semantic judge.

```text
inventory facts from caller
  -> adoption workflow or bootstrap guidance
  -> owner-selected boundary
  -> requirement source admission
  -> proof-binding validation
  -> native witnesses plus contract tests
  -> selective plan and admitted receipts
```

Route ambiguous modernization work through the smallest matching family:

| Question | First route | Why |
|---|---|---|
| No specs exist and current code should be frozen as the first baseline. | `capability-map-admission` with `trustMode: "code_baseline"` | It admits caller-owned capability observations and emits bounded candidate requirement/proof-binding seeds only when scenarios have candidate ids and executable anchors. |
| No specs exist and current code is not trusted. | `capability-map-admission` with `trustMode: "audit_from_code"` | It treats code observations as hypotheses, keeps missing anchors as owner actions, and prevents code from becoming stable requirement truth without owner review. |
| Where should adoption start? | `adopt plan --mode <mode> --repo-root <path>`, where mode is `fresh`, `code-baseline`, or `audit-from-code`; add `--stack <preset-id>` only when the caller already selected that hint. | It validates intent before a bounded fixed-catalog root scan and emits candidate-authoring tasks. It does not infer stack identity, inspect arbitrary source semantics, write files, or promote candidates. |
| Is a candidate module ready for gradual enforcement? | `gradual-adoption-guidance` | It reports missing source, binding, witness, blocked-precondition, and advisory candidate-boundary facts by adoption mode. |
| What still blocks an imperfect repository from enforcement? | `adoption-doctor` | It classifies caller-provided owner routes, candidate boundaries, child reports, blocked preconditions, and stale current authority vocabulary facts without scanning repository state or owning semantic boundary decisions. |
| Does current documentation still name a retired proof package or proof owner? | `adoption-doctor --agent-envelope` with caller-extracted `staleAuthority` facts | It fails current authority surfaces, admits only explicitly scoped historical vocabulary, and emits bounded repair actions without substring-scanning files itself. |
| Can old local proof infrastructure be retired? | `migration-parity-admission` then `migration-plan` | Parity evidence and post-retirement validation are required before retirement actions appear. |
| Did a requirement move, split, or retire correctly? | `requirement-source-transition` | Requirement lifecycle and replacement ids belong to source transition, not proof binding. |
| A grouped source must be edited as one record per requirement and brought back. | `requirement-source-conversion --to flat`, then `--to grouped --baseline <grouped source>` | The grouped source stays the source of record. The flat document carries the ownership coordinates and baseline digest, so import changes values only and refuses ownership changes, disagreement, staleness and retired flat v1 sources. Promotion of the result is an explicit caller step. |
| Should temporary external design or PR facts become candidate requirements? | `requirement-authoring-plan` | It packages caller-owned extracted facts into candidate-only updates and owner-review questions without writing source files, retaining design documents, or approving meaning. |
| Does a `REQ-*` have a route to execution? | `requirement-bindings` or `proof-slice` | Proof bindings own route closure, while tests own executable behavior. |
| Tests were discovered from an existing repository but are not yet admitted proof evidence. | `test-evidence-inventory --projection discovery-draft` | It accepts explicit caller-owned discovery facts and emits candidate-only inventory guidance with a non-strict candidate authority. Stop before treating candidates as semantic coverage; the consumer must materialize strict test inventory rows. |
| Which checks should run for a change? | `selective-gate-plan` then `selective-gate-evidence` | Planning and receipt comparison stay separate from command execution. |
| Does the selective plan need a text or secret scan? | Use `scanObligation` with `commandOwnership: "proofkit_text_policy"` for `text-policy`, `commandOwnership: "proofkit_secret_scan"` for `secret-scan`, or `commandOwnership: "caller_owned_external"` for an external scanner. | Stop before treating any inventory command as repository-wide discovery. Proofkit admits scan obligations but does not execute scanner commands or prove repository-wide credential absence. `secret-scan` suppressions must match exact finding class, path, and line; stale suppressions fail closed. |

## Agent Decision Procedure

Agents should use `agent-route` for the complete deterministic route report and
`agent-route --agent-envelope` for the default bounded brief packet. Explicit
`--agent-envelope-mode brief` is byte-identical to the bare envelope form;
`--agent-envelope-mode full` preserves the complete generic agent envelope for
debugging or demand-loaded detail. Every brief binds its source report ID and
stable digest and admitted launcher profile in one top-level `detailAccess`
record, so callers retain the original admitted input and launcher context and
recompute report or full detail instead of adding a detail reference to every
item. All three forms are derived from explicit caller-owned facts. This map
explains route families without becoming an
execution, freshness, or merge decision.
The exact route input vocabulary is machine-readable in
`proofkit/cli-contract.v2.json` under `agent-route.inputContract`; the Go
admission implementation still owns admission and nested semantic behavior,
while the shipped CLI contract owns the structural variants and their ABI
digest.

Formal rule:

```text
goal plus caller-owned state
  -> smallest matching command family
  -> explicit required input
  -> deterministic report, bounded brief, or explicit full envelope
  -> caller-owned execution, proof freshness, and merge decision
```

Decision tree:

Semantic context routes are `requirement-context-compose`,
`requirement-context-slice`, `requirement-semantic-diff`, and
`requirement-traceability-graph`.

| State or goal | Next Proofkit route | Stop or escalation condition |
|---|---|---|
| A repository owner requests a portable Proofkit bootstrap or its exact-byte freshness. | `integration source --tool <tool>` generates JSON or exact file bytes with `--format text`; `integration check --tool <tool> --repo-root <caller-selected-root>` checks only the selected fixed path. Select `claude` or `codex` explicitly. | Source writes nothing; neither route accepts `--output` or install. Source exits 0/1 for success/error; check exits 0 for current, 2 for missing/stale/invalid, and 1 for invocation or operation error. Current proves only generated-byte equality. Managed lifecycle is a separate explicit route; host activation remains an independent observation. |
| A repository owner approves managed bootstrap installation, update or removal. | `integration plan --tool <tool> --operation <operation> --repo-root <root>`; inspect both identities, then `integration apply` with the same tool/operation/root and `--expect-transaction` plus `--expect-desired-state`. | The native transaction changes only the selected bootstrap and cooperative baseline; unknown content, local edits, stale identities and invalid baselines block mutation. Ready/passed exits 0; classified conflicts or recovery states exit 1 with a report. Text/color are opt-in. |
| A managed file transaction was interrupted. | `integration recover --repo-root <root> --transaction <pending-id> --action <action>`; select resume or rollback explicitly. | Recovery does not generate the current source or infer a tool. Its result is historical; inspect current files separately. Finish recovery before downgrading; retained v2 and v3 evidence requires a binary that reads it. |
| The repository may already contain a materialized Proofkit project. | `status --repo-root <caller-selected-root>` for the full bounded classification or `next --repo-root <caller-selected-root>` for its single action projection. | Treat `verification_required` as a request to run repository-owned verification, never as completion or approval. Stop on blocked or recovery-required states; the packet does not execute its route or own policy. |
| The agent does not know where to start. | `adopt plan --mode <mode> --repo-root <caller-selected-root>`, where mode is `fresh`, `code-baseline`, or `audit-from-code` | Choose the trust intent explicitly. Treat the fixed-catalog inventory and tasks as a read-only candidate plan; stop before arbitrary source inspection, writing files, or making requirements authoritative. |
| An agent needs a bounded, deterministic stage transition for an engineering change. | `change plan` selects the optional built-in `proofkit.reviewed-change.v1` profile; use `--agent-envelope` for the compact work packet and `native-evidence-guidance` when the consuming repository has not yet materialized repository-specific evidence instructions. | Supply only explicit current checkpoint, completed stages, and admitted context references. Apply conditional guidance slots only when their applicability class matches a declared consumer mechanism. Stop before treating the profile, plan, or guidance as repository policy or as proof that a stage ran, evidence exists, review passed, or merge/release is authorized. |
| No admitted spec/profile exists and the caller has explicit capability observations. | `capability-map-admission`; use `trustMode: "code_baseline"` only when maintainers intentionally freeze current code, otherwise use `trustMode: "audit_from_code"`. | Stop before treating seeds as stable requirements. The consumer owns observation extraction, materialization, requirement meaning, and proof adequacy. |
| No admitted spec/profile exists and no capability observations exist. | Start with `adopt plan --mode fresh --repo-root <caller-selected-root>`; use `scaffold-project-structure`, `adoption-workflow-plan`, or `stack-preset` only as later specialist routes when an owner has selected them. | Treat front-door tasks as candidate-only. Stop before writing files; the consumer owns materialization, overwrite policy, and final requirement text. |
| Owner-reviewed candidate requirement sources, proof bindings, and test inventory are ready for repository materialization. | Use command ID `adopt-materialize-plan` through route `adopt materialize plan --input <candidate-packet> --repo-root <caller-selected-root>`, review the exact transaction and desired-state identities, then use command ID `adopt-materialize-apply` through route `adopt materialize apply` with both expected identities. Use `adopt materialize recover` only for the exact observed transaction and state-compatible `resume` or `rollback` action. | Stop on stale state, unknown ownership, path-role collision, pending transaction, identity mismatch, or recovery-required output. A plan or receipt does not prove requirement meaning, witness truth, proof adequacy, merge approval, rollout, or production readiness. |
| Candidate boundary is uncertain. | `adoption-doctor` or `gradual-adoption-guidance --agent-envelope` | Escalate to owner review when the boundary is advisory, ambiguous, or missing native witnesses. |
| Temporary external design, implementation-plan, PR, code, or test observations may contain durable requirements. | `requirement-authoring-plan` | Treat output as candidate-only; stop before writing `requirements.v2.json`, retaining temporary documents, or claiming requirement meaning. |
| Requirement records exist. | `requirement-source-admission`; use `requirement-source-transition` for lifecycle changes. | Escalate when blocking requirements lack proof routes or lifecycle replacement ids are incomplete. |
| Humans or agents need meta/module/submodule navigation. | `requirement-spec-tree`, then `requirement-spec-tree-view` or `requirement-browser-server --view spec-tree` from the same caller-owned tree input. | Stop before inferring hierarchy from paths. The consumer owns source hierarchy; CLI/browser outputs remain presentation only and are not committed by default. |
| An agent needs a bounded semantic subset instead of whole specification files. | `requirement-context-compose --repo-root <caller-selected-root>` over an explicit catalog, then `requirement-context-slice` over the materialized snapshot. | The snapshot and slice are content-bound derived projections. Stop before inferring hierarchy, scanning ambient paths, treating omissions as absence, or promoting the slice to requirement, proof, freshness, or merge authority. |
| Overview prose may contain durable claims. | `spec-overview-claims` | Escalate when normative claims are not tied to `REQ-*` records. |
| Requirements have no verified proof route. | `requirement-bindings`, `witness-plan` from either an explicit `witness_command_catalog` or a complete `binding_witness_plan_input`, `proof-slice`, or `requirement-proof-resolver` | Stop before claiming proof adequacy; native witness semantics stay with the consumer. A binding-derived witness plan still needs caller-owned vocabulary and conservative command policy. |
| Tests or proof evidence need inventory. | `test-evidence-inventory`; use `--projection discovery-draft` only for explicit discovered-test facts, then `requirement-coverage-input-compose` when an aggregate `coverage_compose_input` exists, then `requirement-coverage-view` when a `coverage_view_input` exists | Compose only from explicit caller-owned facts. Discovery drafts are candidate-only and cannot close coverage. Use `failureClassifications[]`, `warningClassifications[]`, and `agentActionPlan[]` for machine routing. Escalate when tests are route-only, lack a declared assertion signal, are unbound, or are outside the caller-owned coverage universe. Proofkit reports declared signals; the consumer owns oracle-quality and test-quality conclusions. |
| A change set is known. | `changed-path-set`, optionally `requirement-impact-input-compose`, `impact`, then `selective-gate-plan --agent-envelope` | Raw `knownChangedPaths` in `agent-route` are diagnostic only. Materialize a caller-owned `changed_path_set`, compose a caller-owned `impact_input` before `impact`, and compose a caller-owned `selective_gate_plan_input` before `selective-gate-plan`. Use `scanObligation` to name whether a `text-policy`, `secret-scan`, or caller-owned external scanner is required. Fail closed on unknown scope, dynamic edges, missing owner routes, unbound proof-like paths, or full-gate escalation. |
| Caller-owned file contents need secret-like text detection. | `secret-scan` | Provide explicit sorted file inventory with content. Stop before claiming repository-wide discovery, credential validity, provider ingestion, merge readiness, or replacement of GitHub secret scanning. |
| Does a TypeScript package public API match a caller-owned manifest? | `agent-route` with `goal: "verify_typescript_public_api"` and explicit `typescript_public_api_manifest` plus `typescript_public_api_repo_root`, then `typescript-public-api-surfaces --repo-root <caller-selected-root>` | The manifest must name each referenced `package.json`, sorted-unique export conditions, and a non-JSX `.ts`, `.mts`, or `.cts` `sourcePath` whose canonical target has the same admitted extension class. The Go-only lexical inventory owns export boundaries for compiler-valid sources in the profile declared by `proofkit/cli-contract.v2.json`, including semicolonless declarations; balanced groups and bodies are opaque. Mismatch diagnostics are redacted before sorting and JSON projection. This is not syntax or type validation: it does not parse unrestricted TypeScript or TSX, infer conventional layouts, or prove compiler output provenance, checkout freshness, package-manager truth, or merge readiness. |
| A native run or blocked/not-run attempt needs a receipt and bundle input. | `proof-receipt-admission --help` explains required observations and digest subjects; `spec-proof-bundle-admission --help` connects the exact receipt report and original input to already reviewed binding and scheduler inputs. | Required null operands deliberately reject. The guides do not execute witnesses or create scheduler policy. Structural receipt/bundle success does not imply native success, currentness, authentication, trust or merge approval. |
| Receipts are available for planned checks. | `selective-gate-evidence --agent-envelope`; then materialize a caller-owned `obligation_decision_input` from the evidence output plus command routes, currentness, and trust facts; then run `selective-gate-obligation-decision-input`; then materialize the resulting `obligation_decision` input and run `obligation-decision --agent-envelope` | Escalate on missing, stale, invalid, untrusted, blocked, unavailable, or unknown-scope evidence. |
| Human inspection, semantic comparison, or traceability navigation is needed. | `requirement-source-view`, `requirement-proof-view`, `requirement-coverage-view`, `requirement-spec-tree-view`, `requirement-semantic-diff`, `requirement-traceability-graph`, or `requirement-browser-server` | Semantic diff compares admitted requirement and scenario owner fields rather than lines; scenario entries name their source because scenario IDs are source-local. Traceability keeps specification, proof, code, and native execution evidence planes separate. Browser and rendered outputs remain presentation only unless the consumer admits a tracked artifact freshness gate. |
| Find a requirement in a large admitted workspace. | `requirement-browser-server --view workspace --serve --input <workspace-input>`; use Browse to select a descendant scope, owner, lifecycle, or literal search, then inspect the bounded result page. | Search covers the whole admitted cohort before paging, not just visible rows. Selection retains original source anchors; handoff adds context closure through its owner. Browse and Inspector become mutually exclusive native panels on smaller viewports. Retry preserves the failed operation, while stale snapshots require explicit reload. The browser does not execute agents or turn a lookup count into proof coverage. |
| Temporary external document lifecycle facts, generated views, or rendered views need authority classification. | `document-lifecycle-boundary` | Treat lifecycle records as caller-owned metadata. Temporary design docs and implementation plans are not retained repository authority unless rewritten into deterministic specs, proof bindings, tests, package-public docs, or backlog rows. |
| A JavaScript/TypeScript consumer needs less wrapper code. | `json-report-cli-adapter-source --language typescript --format json` | Generated adapter source is caller-owned after materialization. The consumer still owns package pin, binary path, repo paths, local policy, and freshness proof. It is a CLI runner adapter, not a separate SDK authority. |
| A Python consumer needs Proofkit from Python tooling. | Install the Python package when available and invoke the same CLI/JSON contract. | The Python package is a runner wrapper over the Go CLI, not a Python SDK or alternate schema owner. |
| Local proof infrastructure may be retired. | `migration-parity-admission`, then `migration-plan` | Stop before deleting local owners unless parity and post-retirement validation are caller-approved. |
| Release, package, or deploy evidence is in scope. | `release-authority`, `registry-consumer-proof-input-compose`, `registry-consumer`, `external-consumer`, `deployment-evidence-admission`, or `readiness-closeout` | Compose registry-consumer input from explicit primitive facts first when needed; final registry-consumer validation remains separate. Treat registry, release, CI, deployment, and readiness evidence as separate classes. |
| The agent does not know which route applies. | `agent-route` with a known goal, or this map when no route input exists yet. | Escalate to the consumer owner instead of guessing, scanning ambient state, or executing commands. |

## Routing Rules

For `readiness-closeout`, choose distinct open and closed statuses. The
classification counts describe submitted labels. Check the report state and
rule results before using them. Keep each denial with its subject and
predicate. A denial of one claim cannot qualify another claim in the same
sentence. The lexical checks do not establish the meaning of arbitrary prose.

For `requirement-spec-tree-view` and `requirement-source-conversion`, `--output`
publishes a repository-relative file without writing the report to stdout. Add
`--mirror-output` to receive exactly the published bytes on stdout after the
file is written. An error writing the mirror does not undo publication. The
operation does not coordinate external writers with access to the same files;
do not concurrently modify the publication directory or destination. The
generated TypeScript runner uses this flag to return the result without
reopening the output path. Use the generated adapter with the CLI version
that produced it; its subprocess buffer limit also applies to mirrored output.
The v4 `writeProofkitJsonReportOutput` helper serializes caller-owned values to
stdout only. It rejects a supplied file path before serializing the value;
command-specific file publication remains owned by the native CLI.
In-memory values have a 32 MiB canonical UTF-8 budget, including the trailing
newline and any selected indentation. Normalization alone uses compact layout
for this bound. Repeated references count by expanded value; small acyclic
sharing remains valid. Oversized values are refused before process spawn or
stdout publication.

1. Start from `proofkit/cli-contract.v2.json` when a machine needs the exact
   command, flags, input mode, output mode, scope class, or `agent-route` input
   contract.
2. Start from this map when a human or agent only needs the correct command
   family.
3. Use `agent-route` when a coding agent needs a deterministic next-command
   report from explicit current state. Use `agent-route --agent-envelope` when
   the agent needs exactly one next action or terminal state, bounded blockers,
   caller-owned context refs, exact omission counts, and uniquely resolvable
   shipped boundary-policy requirement refs instead of the full route report.
   Resolve further detail with the packet's exact output-argument suffixes and
   retained original input and launcher context only after checking the brief's source digest and launcher profile; request
   `--agent-envelope-mode full` only when the generic envelope is actually
   needed. Treat `blocked_*` states as stop signals, not as permission to guess
   missing inputs. `knownChangedPaths` are
   diagnostic-only until the caller supplies a `changed_path_set`; browser
   server startup requires explicit `browserMode: "serve_local_view"`.
4. Prefer the brief packet for agent context; do not expand full route reports,
   full envelopes, or proof graphs into chat without a specific detail need.
5. Treat generated views and rendered HTML as presentation only. They never
   replace the structured source record.
6. Escalate to the consuming repository's owner policy whenever Proofkit reports
   unknown scope, missing receipts, unavailable preconditions, or command
   execution requirements.
7. Treat candidate boundaries from imperfect repositories as advisory until the
   consuming repository commits stable requirement records and proof bindings.

## Contract Classification

Contract ceremony is determined by independent consumer-owned dimensions, not
by an inferred universal tier:

| Dimension | Cardinality | Typical values |
|---|---|---|
| `authorityClasses[]` | sorted set | `trust_boundary`, `public_contract`, `internal_behavior`, `derived_artifact` |
| `stabilityClass` | exactly one | `durable`, `evolutionary`, `local`, `generated` |
| `enforcementClass` | exactly one | `blocking`, `advisory`, `derived` |
| `evidenceClasses[]` | sorted set | `dedicated_binding`, `shared_native_test`, `rendered_freshness` |

Set-valued classes may coexist: a public API can also be a trust boundary, and
a generated view can also be a public contract. Proofkit admits explicit facts
and mechanics; it does not infer requirement meaning, a contract profile, or
ceremony from prose, `riskClass`, `claimLevel`, or code layout. A future
machine-readable classification field requires its own versioned caller-owned
contract and producer-to-consumer round-trip proof.

## Omitted Surfaces

This map intentionally omits exhaustive per-field schema documentation,
generated view instances, generated graph instances, receipt instances, and
language-specific wrapper APIs. Those surfaces are either generated on demand,
owned by the caller, or derived from the CLI/JSON contracts.
