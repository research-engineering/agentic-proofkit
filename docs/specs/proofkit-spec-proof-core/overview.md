# Proofkit Spec-Proof Core Spec

This spec owns Proofkit's reusable spec-to-proof primitives: requirement source
admission, requirement proof bindings, witness planning, selective proof
planning, selective evidence admission, rendered proof views, and bounded agent
envelopes.

It is intentionally infrastructure-only. Consumers provide requirement
sentences, proof bindings, changed-path facts, command policy, native witnesses,
execution receipts, and merge policy.

## Requirements

- `REQ-PROOFKIT-SPEC-001`: requirement source admission validates structured
  `REQ-*` records and source-package shape without owning requirement meaning
  or scanning overview prose as authority; one shipped, marker-bounded example
  is parsed as bounded expansion-free literal shell words and executed through
  the installed current product as a first valid input.
- `REQ-PROOFKIT-SPEC-002`: compact proof route declarations preserve the full
  requirement/surface/scenario binding identity and role-qualified witness-route
  identity, preserve each route's JSON-safe non-negative resolution order, admit
  declaration-only v2 contracts plus source-set v2 and fragment v3 inputs, retain
  distinct positive and falsification roles even for one shared selector, and
  reject legacy proof-state, synthetic evidence counts, collapsed roles, and
  identity-loss projections without claiming execution or assurance.
- `REQ-PROOFKIT-SPEC-003`: witness planning accepts caller-owned structured
  command metadata, scheduler constraints, environment classes, and
  binding-derived command projections only through admitted witness vocabulary
  and conservative safe argv policy. The scheduler checks canonical path and
  glob selectors for parallel conflicts before issuing command digests.
  Self-hosting bindings and witness plans preserve command ids, argv, and
  environment classes without executing commands or selecting repository policy.
- `REQ-PROOFKIT-SPEC-004`: selective planning and selective evidence reports
  keep canonical changed-path facts, resolvable agent references, planned
  commands, receipts, evidence class, producer-admission state, and obligation
  candidates explicit, keep merge approval consumer-owned, and fail closed for
  unknown or unmatched proof inputs. Path spelling, including leading and
  trailing spaces, survives plan re-admission and receipt matching. A changed
  generated output needs a distinct changed source. Each changed witness path
  must account for every catalog binding on that path.
- `REQ-PROOFKIT-SPEC-005`: rendered proof views and agent envelopes remain
  bounded, reference-closed derived presentations over structured source and
  never become canonical proof or requirement authority; agent envelopes also
  admit lossless safe local identities before display sanitization, omit unsafe
  identities without turning a redaction label into a lookup key, count each
  semantic omission once, and use unique, pairwise-disjoint local target-ID
  domains so each retained untyped local reference resolves to at most one
  target in their union.
- `REQ-PROOFKIT-SPEC-006`: test evidence inventory, explicit test-discovery
  draft projections, proof-binding-derived inventory projections, normalized
  inventory projections, coverage-view input composition, and requirement
  coverage views classify or assemble caller-owned test-to-requirement,
  command, witness, owner-invariant, quality-finding, and declared-surface
  routes, preserve source-set entry provenance, fail closed on structured
  selector/sourcePath drift, command-ref collisions, missing requirement
  owners, scope widening, fabricated normalized inventory, non-strict
  discovery candidate inventory, nonsemantic command evidence, and declared
  dead zones in selected-owner or full-repository scopes, and do not treat
  caller-authored route, falsifier, oracle-signal, or falsifier-supersession
  metadata as selector resolution, oracle review, execution, freshness, trust,
  sensitivity, dominance proof, verified coverage, or assurance closure;
  structured rows use a scenario and witness pair per requirement and
  `scenarioCount` counts those rows. Test surfaces match both owner and path.
  Diagnostic keys preserve distinct finding IDs and surface kinds.
  Discovery classifies only declared assertion-signal presence and coverage
  re-admission requires the versioned exact root and row shapes, canonical row
  order, exact row metadata, command-owned non-claims, exact missing-inventory
  diagnostics, owner-scoped compact scenario identities, and a coverage basis
  that commits to selected owners, full-repository out-of-scope source
  identities, and the complete retained inventory projection; it retains
  complete inventory entries without selected parents, replays owner-scope and
  inventory-owned failure semantics, and rejects missing projection fields,
  contradictory repeated projections, one-sided retained parent references,
  compact scenario-to-route drift, and unowned or inconsistent state/class
  vocabulary. The coverage basis proves internal projection consistency, not
  source authenticity or producer identity. Within each falsifier equivalence
  class, replacement edges form an acyclic graph with a single active owner.
- `REQ-PROOFKIT-SPEC-007`: caller-owned inputs are admitted into canonical
  immutable records before any proof, policy, route, rendering, or report
  decision consumes them.
- `REQ-PROOFKIT-SPEC-008`: requirement spec tree admission validates explicit
  caller-owned spec hierarchy, source-reference modes, digest facts, overlay
  refs, deterministic output, and tree topology without scanning repositories,
  reading sources, rendering views, or owning requirement/proof semantics.
  Source and overlay paths retain their spelling. All declared references
  participate in validation even on duplicate nodes. Only edges with two
  declared endpoints contribute to reachability and depth.
- `REQ-PROOFKIT-SPEC-009`: requirement spec tree views render admitted
  caller-owned hierarchy through shared safe browser document fragments,
  deterministic CLI JSON, Markdown, HTML, repository-confined same-parent
  atomic output replacement after final destination-parent plus
  temporary-object identity, mode, and content admission, refusal before any
  write of output paths that have a component equivalent to `.git` or
  `.agentic-proofkit` at any depth (canonical caseless and HFS+-ignorable
  equivalence), that are invalid UTF-8 or exceed 1024 bytes or 64 components,
  or that have a component which becomes `.` or `..` once HFS+-ignorable code
  points are removed, replacement that keeps read/write permission bits but
  never execute bits, and loopback browser
  serving with one exact supported-view vocabulary without accepting
  caller-owned raw HTML or making rendered output authoritative.
- `REQ-PROOFKIT-SPEC-010`: requirement impact input composition converts
  caller-owned base/current requirement sources, compact proof contracts with
  one or more current bindings per active blocking requirement, changed-path
  facts, generated-artifact policy, local environment policy, and proof-like
  path policy into a direct `impact` input. It fails closed when an active
  requirement loses both blocking status and its current bindings. It treats every referenced surface
  semantic change as a change to every referencing binding under the
  proof-binding source-path policy, without scanning repositories, executing
  witnesses, or becoming a second impact evaluator.
- `REQ-PROOFKIT-SPEC-011`: adoption contract envelope admission validates a
  complete caller-owned aggregate adoption envelope, selects one child route
  through orthogonal CLI flags, rejects repeated single-value mode or pilot
  selectors and an explicitly empty pilot value, binds its union output to the
  exact successful public-CLI root witness and native owner, and delegates to
  existing child command contracts without becoming a second adoption readiness
  policy.
- `REQ-PROOFKIT-SPEC-012`: requirement authoring plans package caller-provided
  design, implementation, PR, code, test, and clarification facts into
  candidate-only requirement updates, preserve complete canonically ordered
  admitted authoring references, consume requirement records only through
  canonical owner projections, delegate structural checks to requirement source
  admission and transition, and keep owner review/materialization outside Proofkit.
- `REQ-PROOFKIT-SPEC-013`: repeated cross-command proof vocabulary has one
  private owner for proof and selective-edge state while command-local and
  caller-owned vocabularies stay outside the shared owner.
- `REQ-PROOFKIT-SPEC-014`: document lifecycle boundary reports classify
  caller-owned document lifecycle metadata so temporary, historical, generated,
  rendered, router, work-ledger, and durable documents cannot silently retain
  the wrong authority role.
- `REQ-PROOFKIT-SPEC-015`: spec overview claim reports validate
  caller-provided overview claim extraction facts so durable overview claims
  cite known requirement records and non-durable claims remain non-normative.
- `REQ-PROOFKIT-SPEC-016`: requirement source transition reports validate
  caller-provided previous and next source snapshots so lifecycle changes are
  monotonic, evidence-backed, package-boundary-stable, and repository-neutral.
- `REQ-PROOFKIT-SPEC-017`: capability map admission validates caller-owned
  pre-spec observations under explicit code-baseline or audit-from-code trust modes
  and emits only bounded candidate requirements, bindings, or owner guidance.
- `REQ-PROOFKIT-SPEC-018`: an authored command-family catalog covers every
  public CLI command exactly once, deterministically generates the private
  runtime navigation projection, while one reusable bounded token grammar owns
  native routing, the public machine contract, generated adapters, and installed
  npm and wheel route admission. It adds root discovery and projects exact
  stack-preset IDs into help and diagnostics while preserving existing help
  invocation forms, process channels, no-input behavior, and leaf dispatch;
  descriptor and help truth remains owned by `REQ-PROOFKIT-QUALITY-004`.
- `REQ-PROOFKIT-SPEC-019`: explicit catalogs compose content-bound semantic
  schema-v4 context snapshots through existing source, tree, proof, and coverage
  owners. They preserve exact paths and expected-digest coverage. Inputs using
  retired context v1-v3 are rejected without ambient repository discovery.
- `REQ-PROOFKIT-SPEC-020`: bounded context queries select parent-before-child,
  role-aware, reference-closed semantic subsets by stable identity and report
  each active bound without treating bounded absence as source absence.
  Depth and node-count omissions are disjoint and exclude selected ancestors.
- `REQ-PROOFKIT-SPEC-021`: the loopback workspace progressively presents
  immutable context, semantic diff, traceability trust states, authority
  boundaries, one exact loopback root URL through one fixed platform launcher
  argv, visible loading and sanitized terminal failure states through native
  document semantics, and non-claims, then emits a bounded source-bound question
  packet from a visibly labelled region only after explicit user submission.
- `REQ-PROOFKIT-SPEC-022`: semantic diff compares admitted requirement fields
  by owner-declared scalar, set, map, lifecycle, and source-review dependency
  semantics and source-scoped scenario fields by owner-declared set, sequence,
  and opaque semantics, reads schema-v3 inputs and writes schema-v4 outputs,
  rejects retired v1/v2 inputs and v1-v3 outputs, covers entity additions and
  removals, and remains closed under output re-admission.
- `REQ-PROOFKIT-SPEC-023`: traceability graph input schema v3 preserves
  specification, proof, code traceability, and native execution as distinct
  evidence planes, consumes admitted context v4, and accepts
  code topology only as explicit caller-owned input with source-digest,
  parent-edge, abstraction-order, and pre-materialization budget closure.
  Multiple references from the same node to one requirement contribute one
  declaration edge to both the budget and the graph.
- `REQ-PROOFKIT-SPEC-024`: a private representation-neutral requirement-source
  v2 model separates immutable atomic, authoring-layout, and typed-reference
  projections, closes every metadata owner, group-member relation, and typed
  reference under independently observed input, instantiated-scenario, and
  expanded-output bounds with fixed budget-error precedence, and proves exact
  package, field, representation, variant, and positive/negative relation
  coverage without attributing correlated edits to independent field
  causality, selecting a codec, or changing a public source boundary.
- `REQ-PROOFKIT-SPEC-025`: a versioned disjoint-role experiment selects one
  admitted private v2 source-grammar owner record, grouped JSON with an
  entity-local hybrid layout;
  its strict bounded codec delegates meaning to the representation-neutral
  model, binds each collection to one model-limit owner, preserves every
  projection, metadata-presence state, and lexical source location, and emits
  deterministic nondisclosing diagnostics. A bounded single-member traversal-,
  symlink-, duplicate-, and trailing-data-closed archive byte-binds the exact
  V3 screen, while independent
  field, limit, selection, mutant, round-trip, fuzz-seed, package, and
  admitted grammar-owner-record and package-inventory witnesses close the
  selected owner boundary without migrating current sources, exposing a new
  public CLI, proving open-world absence of undeclared equivalent parsers, or
  claiming that no future owner-approved grammar can be added.
- `REQ-PROOFKIT-SPEC-026`: agent-route output contract v4 retains report v3
  and brief v1, emitting a deterministic 3072-byte
  brief packet by default with one canonical action or typed blockers, exact
  omission accounting, stable source-report identity, one top-level detail
  access record. Full envelopes preserve exact admitted command operands and
  observed-report references through local IDs, with explicit omission when
  their context is unavailable, without promoting route guidance to authority.
- `REQ-PROOFKIT-SPEC-027`: the read-only `adopt plan` front door validates its
  explicit trust intent, optional stack hint, repository root, and platform
  before access, then composes only owner-admitted inventory and plan records.
- `REQ-PROOFKIT-SPEC-028`: repository inventory confines a fixed root catalog,
  rejects unsafe file identities, enforces exact resource bounds, discards
  unknown names, and emits one deterministic owner-re-admissible record.
- `REQ-PROOFKIT-SPEC-029`: adoption planning keeps stack observations separate
  from trust, emits candidate-authoring tasks plus a digest-bound child guidance
  reference, and never promotes inferred requirements or proof bindings.
- `REQ-PROOFKIT-SPEC-030`: adoption JSON and bounded text are deterministic
  projections of one admitted plan, preserve authority non-claims, and apply
  terminal styling only through an explicit presentation capability.
- `REQ-PROOFKIT-SPEC-031`: the adoption version edge binds exact ABI, command,
  contract, generated-artifact, and release-change inventories while proving
  that the retired `init` route has no remaining public owner.
- `REQ-PROOFKIT-SPEC-032`: adoption materialization admits candidate artifacts
  through their existing owners, proves cross-record closure, and binds a
  read-only plan plus apply and recovery receipts to complete state identities.
  A declared test path must agree with the binding even without witness IDs.
  Manifest and target paths preserve exact spelling. Bounded text distinguishes
  pending and expected transactions and reports any operations omitted from
  the plan preview.
- `REQ-PROOFKIT-SPEC-033`: repository transactions confine bounded immutable
  plans, private journals, atomic target replacement, exact rollback, and
  action-stable replay recovery. Version 3 plans and journals charge each
  unchanged file once against the byte budget. Explicit read-only
  preparation-residue inspection and observation-bound quarantine preserve
  unknown evidence and old receipts, reject recognized journals and stale
  observations, refuse occupied destinations before new active state, and
  distinguish post-rename uncertainty from success without claiming rollback
  or repository-wide atomicity.
- `REQ-PROOFKIT-SPEC-034`: the pre-materialization-to-transactional-
  materialization public version edge binds all three transactional
  materialization routes and their exact public contracts to a compatible
  byte-frozen predecessor release record without coupling the historical edge
  to the live release record or reinterpreting the frozen prior edge.
- `REQ-PROOFKIT-SPEC-035`: the project-state public version edge binds the exact
  raw ABI identities, proves the complete semantic ABI difference after
  normalizing only native-source digests, and binds status, next, the
  change-plan route replacement, and omitted-route policy to one breaking
  release record without reinterpreting the frozen prior edge.

- `REQ-PROOFKIT-SPEC-036` governs full-cohort lookup before byte-bounded paging.
  Search matches within the requirement ID, owner, resolved invariant, or one
  shared premise at a time. Results intersect owner, lifecycle, and descendant
  scope. Anchors preserve the source digest and locate `/invariant` in the
  resolved requirement. A window of up to 256 navigation rows supports descent
  to depth 512 and return to ancestors.
- `REQ-PROOFKIT-SPEC-037`: generation-owned requests, exact explicit Retry,
  distinct error actions, and responsive native panels preserve keyboard
  focus, source selection, and drafts without promoting presentation authority.
  When the original opener cannot receive focus, closing a modal returns focus
  to its toolbar control. The workspace keeps session lock reasons visible
  across content and selection changes.

- `REQ-PROOFKIT-SPEC-038`: Coverage joins the complete lookup cohort to admitted
  coverage rows, preserves both proof modes and the shared fragment contract,
  and never interprets an absent row as a failed requirement.
- `REQ-PROOFKIT-SPEC-039`: graph inspection preserves primary and boundary sets,
  typed off-page references, evidence planes and accessible bounded navigation.
  Directed relation routes preserve endpoint identity and avoid unrelated cards;
  parallel routes remain distinguishable without claiming edge-disjointness.
- `REQ-PROOFKIT-SPEC-040`: handoff preview and explicit export preserve exact
  server bytes, source identity, drafts and independent generation/lock state.
- `REQ-PROOFKIT-SPEC-041`: diff summaries count only admitted page changes and
  retain distinct global counts, source identities and full disclosed values.
- `REQ-PROOFKIT-SPEC-042`: the explicit-root project browser retains one
  closure-admitted capture, replays a versioned role-preserving context and
  reuses the existing workspace and terminal lifecycle without manufacturing
  proof coverage, losing source restrictions or rereading live files.

- `REQ-PROOFKIT-SPEC-043`: CLI transaction scopes register signals only after
  input admission, pass cooperative cancellation to native owners, restore
  previous signal handling and join their waiter without replacing owner results.

- `REQ-PROOFKIT-SPEC-044`: `requirement-source-conversion` exports a grouped
  v2 source as a complete flat v1 document and imports it back against the
  baseline named by its digest through the single source model, preserving
  values, ownership and references, refusing ownership changes, disagreement,
  staleness and the retired flat v1 source, and publishing only new files
  outside `.git` and `.agentic-proofkit` at any depth.

## Source Conversion Boundary

Problem: agents and reviewers often edit one resolved record per requirement,
while the grouped source keeps shared statement stems, premises and
profile-owned metadata once. Without an owner, a flat copy either loses that
ownership or becomes a second source whose edits silently override the grouped
one.

Decision: the grouped source stays the only source of record. The flat document
is a complete derived interchange format: resolved records plus the explicit
profile, group and stem coordinates that own each value, bound by `basisDigest`
to the canonical grouped source it came from. Export succeeds on every admitted
source whose flat emission fits the CLI input bound. Import requires that
baseline, reconstructs ownership only from the coordinates, requires member
agreement for every shared value and admits value changes only. Both directions
run through the grouped codec and model and re-admit their emission, so no
second validator or loss acceptance exists.

Preservation: a successful conversion preserves the model's resolved values,
ownership layout and references. Canonical grouped input returns byte for byte
through the grouped codec; input formatting, key order and absent-versus-empty
spelling of defaulted wire members are not preserved. Ownership changes, new or
removed requirements, member disagreement, stale baselines, unsupported
identities and emissions beyond the CLI input bound are refused before output.

Legacy flat v1: refused with `legacy_source_unsupported`. Importing it would
need invented group identities and an unproved field mapping; no default-off v1
reader exists.

Rejected lower-cost alternatives: a resolved-only flat format with a loss flag
cannot reconstruct ownership; flat import without a baseline makes the flat
document a second editable source; consumer scripts duplicate the mapping
without the model's refusals.

Future adapter boundary: another representation, including a DSL, needs a
concrete unmet need, its own versioned identity, a bounded codec with source
coordinates, the same model, coordinate and re-admission obligations and
independent fixtures. A grammar, plugin loading or synchronization is not part
of this boundary.

Overturn condition: reopen the flat contract if the model admits profile
overrides, unused profiles or empty groups, and reopen the legacy decision only
with a supported consumer that holds v1 sources and a proved bounded mapping.

## Non-Claims

- This spec does not claim consumer repository adoption.
- This spec does not claim native witness execution.
- This spec does not authenticate receipt producers or compute proof freshness.
- This spec does not approve merge, release, registry publication, rollout, or
  production readiness.
- This spec does not approve document deletion or infer document meaning from
  Markdown prose.
- This spec does not prove overview-claim extractor completeness.
- This spec does not discover source diffs or approve requirement deletion.
- This spec does not migrate proof bindings or synchronize alternative source
  representations.
