# Release Process

This is the release how-to for `agentic-proofkit`. It owns the package release
procedure and evidence requirements. It does not own product semantics for
consuming repositories.

## Release Model

```text
reviewed source
  -> version tag
  -> release workflow
  -> candidate package evidence
  -> candidate SBOM, release manifest, and checksums
  -> native Intel macOS qualification of the original candidate archives
  -> publish readiness
  -> npm leg: publication or exact-byte match, registry identity,
     root-only registry install, signatures and JSON CLI ABI proof
  -> optional PyPI leg after npm: publication or exact-byte match and registry identity
  -> final registry-bound release manifest, release notes, and checksums
     (the candidate SBOM is retained, not regenerated)
  -> optional checksum-bound GitHub artifact attestations
  -> GitHub Release archive assets and release evidence
```

Public npm is the primary dependency authority. The npm package identity is
`@research-engineering/agentic-proofkit`; the installed executable name remains
`agentic-proofkit`. The Python package identity remains `agentic-proofkit`.
GitHub Release assets are archive and provenance lookup. Consumer repositories
still own whether a released version becomes an admitted dependency.

Release and adoption evidence uses canonical `authorityChannel` ids:
`tarball_pilot`, `registry_release`, `python_wheel_candidate`,
`pypi_registry_release`, and `github_release_archive`. Labels such as
`public-npm`, `pypi`, and `github-release` are display projections, not
authority ids.

The target distribution model is multi-channel but single-source:

```text
Go source
  -> npm package for JavaScript/TypeScript/Bun consumers
  -> PyPI wheels for Python/uv consumers
  -> GitHub Release assets with checksums and SBOM for provenance lookup
```

In a source checkout, the committed `release/change-record.v2.json` owns the
reviewed, version-bound declaration of the public-contract delta, migration
decision, platform requirements, known limitations, and rollback strategy. It
is not part of the installed npm or PyPI projection and does not infer change
completeness from the source diff.

Release-history migration support starts at the baseline named by the first
supporting release record. The exact baseline remains in that source-only,
immutable release evidence rather than this package-public document. The
repository does not backfill a machine release-history chain for earlier
pre-baseline development releases. Each later change record in its released
source commit owns exactly one edge from `previousVersion` to `version`. A
future cumulative migration plan may be derived only from a contiguous,
owner-admitted sequence of those immutable release records; it must not become
a second authored source of truth or infer migration semantics from a source
diff. No cumulative release-history planner is currently claimed.

The repository-owned
`release:manifest` tool admits that record and creates `release-manifest.json`,
`checksums.sha256`, `metadata-checksums.sha256`, `sbom-subjects.sha256`,
release notes, and deterministic SBOM candidate evidence from explicit package,
registry, and release evidence. `checksums.sha256` covers distributable archive
assets, including the SBOM file itself. `metadata-checksums.sha256` covers
public release metadata assets such as `release-manifest.json` and release
notes. The current attempt, `github-release.json`, and the attestation record
are retained under `retained-evidence-checksums.sha256`
instead of being treated as public release assets.
`sbom-subjects.sha256` covers only the package and wheel subjects described by
that SBOM, so SBOM attestations do not make the SBOM file describe itself.

Local SBOM, release-metadata and PyPI registry-evidence writers reject symlinks
and non-regular destinations and replace each admitted file atomically with owner-only
permissions. Use a dedicated workspace with one writer. A failed or
interrupted invocation is not a transaction over the output set; do not
publish its output. A forced termination can leave temporary files, so inspect
the workspace before retrying. Metadata checksums cover the exact manifest
and release-note bytes supplied to the writer.

Each required CLI binary must expose complete Go build info from the immutable
bytes used for its subject digest. Admission checks the unique ELF/Mach-O
build-info section against the supported toolchain's canonical inline encoding,
including module framing and every decoded record. Unreadable, unsupported or
noncanonical metadata rejects admission. Each admitted binary records the Go
standard library at its recorded Go version, even when it has no external
dependency modules. This does not authenticate the metadata or prove
dependency reachability. Package and wheel subjects do not require Go build
info.

Workflow-local scripts must not own a divergent release manifest or SBOM
algorithm. PyPI wheels may be built and archived as candidate artifacts before
PyPI publication. PyPI publication is enabled only when
`PROOFKIT_ENABLE_PYPI_PUBLISH=true` and the PyPI Trusted Publisher is admitted.
Wheels become PyPI dependency authority only after the dedicated PyPI job either
publishes them through Trusted Publisher or records an exact existing-byte
match, the repository-owned PyPI registry capture tool matches filenames,
Python tags, and SHA-256 digests against the candidate wheel set, and the
release manifest binds that registry identity to the retained publication-mode
sidecar. The capture tool records the URL reported by PyPI; it neither compares
that URL to a candidate value nor downloads it to verify the served bytes.

The source-checkout root-package verifier bounds its first archive read and tar
inventory, not only later member reads: compressed input is at most 128 MiB,
expanded traversal at most 512 MiB, and the logical entry count at most 4096.
Existing per-entry path, type, mode and size rules still apply before an entry's
body is consumed. Extension headers and padding count toward expanded traversal.
These are local verifier resource limits, not registry/provider guarantees;
revising them requires a qualified legitimate artifact and new boundary evidence.

When a registry channel records `published_by_workflow` or `mixed`, the release
manifest must also retain the Trusted Publisher identity tuple: provider,
registry, project name, repository, exact `refs/tags/v<version>` workflow ref,
publisher job, and
environment. That tuple is retained provenance evidence for this workflow path;
it does not prove provider UI configuration or provider-side OIDC acceptance by
itself. `existing_byte_match` channels must not invent Trusted Publisher
provenance for bytes that already existed in the registry.

## Preconditions

Before publishing a version:

1. The source tree is clean.
2. `package.json` contains the exact new version.
3. In the source checkout, `release/change-record.v2.json` contains the same
   version, names the exact previous version and compatible or breaking change
   class, and explicitly classifies breaking changes, additions, migration,
   platform requirements, known limitations, and rollback.
4. `package.json` repository, license, bin, exports, files, and publishConfig
   match the intended public package contract.
5. The npm account has verified email and write-protective 2FA, or the package
   uses an admitted Trusted Publisher configuration.
6. When `PROOFKIT_ENABLE_PYPI_PUBLISH=true`, the PyPI account has a normal or
   pending Trusted Publisher configured for project `agentic-proofkit`,
   repository `research-engineering/agentic-proofkit`, workflow `release.yml`, and
   environment `pypi`.
7. The release workflow is configured for the package, public npm registry, and
   release environments. PyPI release configuration is required only when the
   PyPI channel is explicitly enabled.
8. `npm run check` passes locally or the release candidate workflow provides
   equivalent current-head evidence.

## Candidate Proof

Run locally before tagging when practical:

```bash
npm run check
npm pack --dry-run --json
git diff --check
```

`npm run check` verifies text policy admission, Go formatting, tests, vet,
static analysis, workflow linting, vulnerability checks, npm package artifact
creation, package artifact verification, Python wheel artifact creation, Python
wheel verification, release SBOM, release manifest and checksum generation,
outside-consumer binary smoke proof, self-hosting receipt validation, and
coverage metrics generation. Coverage generation runs the exact owner-selected
Go tests through package-scoped argv vectors from an exact-file materialized
source snapshot, evaluates the independently authored counterfeit corpus
through production admission owners, and emits a command-oracle diagnostic
plus coverage metrics v2 only while the candidate, corpus, runtime, and source
identities remain current. Release closeout re-admits that diagnostic through
its sole strict owner, binds its digest to the same canonical byte read, and
revalidates current producer reachability. This local cooperative execution
does not prove assertion-branch execution, mutation adequacy, producer
authentication, or provider admission.

The dry-run package identity proves candidate tarball shape only. It does not
prove the bytes served by the registry after publish.

Before publish readiness, the release workflow's read-only `candidate-intel`
job requires native Intel macOS execution and downloads the original candidate
artifact. It builds source reference binaries without repacking either archive,
then the existing npm and Python verifiers compare the candidate binaries to
those references and execute each installed native consumer. Failure or absence
of this job prevents publication through the workflow. Its provider run is
separate from local advisory receipts and post-publish registry identity.
Intel macOS 15 execution does not establish execution on macOS 13 or 14, nor
does this gate retroactively qualify earlier releases.

Candidate preflight also admits the npm registry `latest` identity. For an
unpublished candidate, `latest` must equal the change record
`previousVersion`. For an already-published candidate, exact candidate-to-
registry byte equality must be proven first and `latest` must equal the change
record `version`. This separates a new release edge from an idempotent replay
and rejects skipped or stale predecessor chains.

All tag pushes and publish dispatches share the package concurrency group.
Candidate-only dispatches keep per-ref groups. The npm job repeats the
lineage check against a fresh online `latest` lookup after classifying the
exact version and before publishing or accepting an existing match. The
optional PyPI job depends on successful npm verification and rechecks that
`latest` still names this version before handling wheels. This ordering also
applies to retried publisher jobs. It makes no FIFO guarantee and does not
serialize changes made outside this workflow.

Both npm release legs admit absence only after `npm view --json` fails and
`releasepreflight npm-absent` admits its stdout: at most 64 KiB of strict JSON,
only an `error` object, exact string `code` equal to `E404`, and optional opaque
`summary`/`detail` fields. Invalid, ambiguous, unknown, or non-E404 reports stop
the leg without echoing diagnostics or arbitrary keys. Absence proves neither
byte identity nor publication, authentication, or release approval.

## Publish

### Source And Signing Policy

The default release path uses reviewed, check-qualified, GitHub-verified squash
commits on protected `main`. Keep required commit signatures, strict required
checks, and administrator enforcement enabled. Release tag rules must prohibit
updates and deletion of `refs/tags/v*` without bypass actors. Those rules do not
authorize tag creation; the release operator still selects the exact admitted
version and commit. The readiness gate requires that commit to be reachable
from `main` before any registry side effect.

Publish GitHub Releases as immutable: create a draft, attach the complete
admitted asset set, then publish. Apply the attestation requirements and
disabled-mode non-claims below; verify required attestations and the
registry/archive/installed-consumer identities independently. An immutable
release locks the tag and assets, not its editable title or release notes.
Configuration readback alone proves neither enforcement on a particular
operation nor a completed publication.

GitHub is the trusted signature and publication provider in this default path.
It does not establish an independently held maintainer tag signature or resist
compromise of every authorized provider administrator. Mandatory independently
signed annotated tags are not part of the default policy. Introduce that
stronger boundary only with an admitted signer allowlist, custody, backup,
recovery, revocation, and rotation policy; another key in the same publisher
trust domain does not by itself establish independent release authorization.
The optional verified annotated-tag gate below remains available.

Provider mechanisms: [commit signature verification](https://docs.github.com/en/authentication/managing-commit-signature-verification/about-commit-signature-verification),
[ruleset rules](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/available-rules-for-rulesets),
and [immutable releases](https://docs.github.com/en/code-security/concepts/supply-chain-security/immutable-releases).

Create and push an exact version tag:

```bash
git tag v<version>
git push origin v<version>
```

The `release` workflow must:

1. verify source package identity;
2. run the package gate;
3. build publish candidate evidence through either npm publish dry-run or
   exact existing-byte-match validation for an already published version, then
   bind the branch-specific candidate state and admitted change record to the
   exact npm `latest` package identity;
4. build Python wheel candidates for the same embedded Go CLI;
5. prove publish readiness before any registry side effect: the tag must equal
   `v<package.json version>`, target a commit reachable from `main`, and have
   npm publish candidate evidence plus PyPI wheel candidates;
6. recheck npm lineage and publish to public npm through the admitted trusted
   path, or record `existing_byte_match` when the same version already exists
   with exact candidate bytes.
7. capture post-publish npm registry identity with package name, version,
   filename, shasum and integrity. npm can accept a publish before its scan
   finishes. Capture polls for availability with about 20 minutes of backoff
   within a 30-minute publisher job. If this wait expires, verify the exact
   public version and candidate bytes before rerunning failed jobs. Do not
   republish while the accepted upload is still pending.
8. resolve the exact npm version by name, bind the root-only registry lock to
   the candidate version, tarball URL and integrity, then install from the
   verified lock with lifecycle scripts disabled. Audit signatures before
   running successful and failed JSON report commands with
   stdout/stderr/exit-code discipline.
9. when `PROOFKIT_ENABLE_PYPI_PUBLISH=true`, recheck the published npm version
   against `latest` and publish to PyPI through the admitted trusted path, or
   record `existing_byte_match` when the same wheel set already exists with
   exact candidate bytes.
10. when PyPI publication is enabled, capture post-publish PyPI registry
    identity with package name, version, filename, wheel tags, registry-reported
    URL, SHA-256 and retained publication mode.
11. install and verify the pinned Node/npm toolchain before final metadata
    generation, then run the repository-owned release manifest tool against the
    candidate SBOM plus candidate and registry evidence, retaining Trusted
    Publisher identity tuples for workflow-published registry channels;
12. when `PROOFKIT_ENABLE_GITHUB_ATTESTATIONS=true` and the repository is
    public, publish GitHub artifact provenance and SBOM attestations for the
    checksum-bound release artifacts;
13. create GitHub Release assets with checksums, metadata checksums, release
    notes, SBOM, and a release manifest;
14. retain normalized GitHub Release metadata as workflow release evidence at
    `artifacts/release/github-release.json` after byte-for-byte asset
    verification, and bind it, the current attempt and the attestation record with
    `artifacts/retained-evidence-checksums.sha256`. The checksum manifest lives
    at the retained artifact root and uses exact `release/...` and
    `attestations/...` paths, so standard checksum verification executes against
    the downloaded artifact layout without path rewriting. Each existing-release
    and newly-created-release branch immediately runs the repository-owned
    `retained-evidence-verify` preflight before reporting success. The release
    manifest records GitHub Release channel data as candidate/archive inventory;
    `github-release.json` owns post-create GitHub Release facts only inside
    retained workflow evidence, not as a public release asset.

When `PROOFKIT_REQUIRE_VERIFIED_RELEASE_TAG=true`, the readiness gate also
requires `GITHUB_REF_PROTECTED=true` and a GitHub-verified signed annotated tag.
That hardening mode is enabled only after the repository has an admitted tag
protection and signing-key policy; otherwise it would be an unreachable release
precondition rather than a proof.

### Archive creation and replay

Before either registry can change, `publish-readiness` resolves the tag
against the complete paginated GitHub Release inventory. A failed inventory
request or incomplete download stops readiness. Only a successful listing
without this tag selects creation. With no existing archive the public
manifest records the verified attempt. This includes a retry after registry
publication where the bytes already exist.

For a listed tag, readiness verifies the original manifest and metadata
checksums against the tag, commit, package, requested registry channels and
release notes. A replay must keep the original PyPI setting. Enabling or
disabling that channel requires a new release. Readiness passes the selection
and original metadata bytes to both publishers and the final metadata job
through a single workflow artifact. A replay requires existing byte matches.
A missing npm version or PyPI wheel set stops it without another upload.

For an existing archive, `releasemanifest --existing-archive` checks the
original metadata checksums against the downloaded manifest and current
notes. It reconstructs the original manifest from the current admitted
artifact snapshot, preserving the original trigger, channel publication modes
and signature-audit digest. It recomputes the original publisher identities
and registry-set digest and requires byte equality with the entire archived
encoding. The registry smoke uses a fixed consumer identity so that its
temporary directory does not affect the lock digest. The archive job still
downloads and compares every public asset byte for byte and refuses to create
a replacement from historical metadata.

Both paths retain `artifacts/release/attempt-manifest.json` with the run ID,
attempt number, archive mode, public manifest digest and the current manifest.
Use that attempt's registry and audit evidence with its own manifest. A new
signature audit does not reproduce the original audit log. Its original
digest is historical evidence under the archived checksum. The current
attempt file is excluded from public assets and covered by the retained
evidence checksum.

## Post-Publish Evidence

After publish, record the registry identity from npm:

```bash
npm view @research-engineering/agentic-proofkit@<version> version dist.tarball dist.integrity dist.shasum repository.url license --json
```

The release workflow records PyPI identity through:

```bash
npm run pypi:registry
```

Each expected wheel must explicitly report `yanked: false`. A missing or null
status is not evidence that the wheel is available for ordinary installation.

The evidence must distinguish:

- local candidate tarball facts;
- local candidate wheel facts;
- post-publish npm registry facts;
- optional post-publish PyPI registry facts;
- Trusted Publisher identity tuples for workflow-published npm/PyPI channels;
- GitHub Release archive publication facts from retained workflow evidence
  `github-release.json`;
- retained workflow evidence checksum closure from
  `retained-evidence-checksums.sha256`;
- GitHub Release candidate asset inventory from `release-manifest.json`;
- SBOM inventory facts;
- optional GitHub artifact attestation facts;
- planned but unpublished channel facts;
- consumer install facts.

These evidence classes are not interchangeable.

Historical GitHub Releases are immutable provider state. If an older release
metadata record names an asset that is absent from the provider release, the
repository records that as a historical archive-evidence exception. It does
not attempt backfill regardless of whether the provider would permit mutation.
Future releases must prevent recurrence by verifying the expected public asset
set, byte-for-byte Release asset content, `release-notes.md` presence, release
manifest and metadata checksum closure, and retained workflow evidence checksum
closure before reporting GitHub Release archive evidence as passed.

## Rollback

Published npm versions are immutable. Rollback means pinning consumers back to
the previous admitted version and recording that consumer migration evidence.
It does not delete the published package or mutate release assets.
PyPI is optional per version. Python consumers must verify availability of
their previously admitted wheel before restoring its exact pin. The npm
predecessor alone cannot establish that a corresponding PyPI wheel exists.

## Public Source Provenance

Public-source provenance may be claimed only when the source repository is
intentionally public and the release workflow publishes a later version from
that public source. A release from a private source repository may be a valid
package release, but it is not public-source provenance.

Artifact attestation workflow wiring is not the same as completed provenance.
In `.github/workflows/release.yml`, `release-attestations` runs only when
`vars.PROOFKIT_ENABLE_GITHUB_ATTESTATIONS == 'true'` and
`github.event.repository.private == false`, subject to its publish-mode and
upstream job conditions. With that flag and visibility, `release-assets`
requires `release-attestations` to succeed. Otherwise the attestation job is
skipped and does not block package or archive publication. Provider-side
attestation evidence becomes release evidence only after the job runs and
records the result. A private-source release is not public-source provenance.

## Non-Claims

This process does not:

- approve adoption in a consuming repository;
- execute consumer-native witnesses;
- prove consumer proof freshness;
- approve merge, rollout, deployment, or production readiness;
- make GitHub Release assets package-manager dependency authority;
- make SBOM inventory vulnerability absence or license approval;
- make optional attestation wiring public-source provenance before a qualifying
  public-source tag release exists.
