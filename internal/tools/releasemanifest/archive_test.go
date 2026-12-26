package main

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/research-engineering/agentic-proofkit/internal/kernel/releasechannel"
	"github.com/research-engineering/agentic-proofkit/internal/kernel/trustedpublisher"
)

const attemptPath = "artifacts/release/attempt-manifest.json"

func prepareArchiveFixture(t *testing.T, withPyPI bool) func(string) {
	t.Helper()
	_, records, wheels := writeReleaseManifestFixture(t, true)
	for _, dir := range []string{"artifacts/registry", "artifacts/original", "artifacts/pypi-registry"} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("GITHUB_REF_NAME", "v"+fixtureVersion)
	t.Setenv("GITHUB_SHA", strings.Repeat("a", 40))
	t.Setenv("GITHUB_RUN_ID", "42")
	t.Setenv("GITHUB_RUN_ATTEMPT", "1")
	t.Setenv("GITHUB_EVENT_NAME", "push")
	publishers := completeTrustedPublishers()
	publishers.NPM.ProjectName = fixtureNPMName
	for _, p := range []*trustedpublisher.Identity{publishers.NPM, publishers.PyPI} {
		prefix := "PROOFKIT_" + strings.ToUpper(p.Provider) + "_TRUSTED_PUBLISHER_"
		for field, value := range map[string]string{
			"ENVIRONMENT": p.Environment, "JOB": p.Job, "PROJECT": p.ProjectName,
			"PROVIDER": p.Provider, "REGISTRY": p.Registry, "REPOSITORY": "example/proofkit",
			"WORKFLOW_REF": "example/proofkit/.github/workflows/release.yml@refs/tags/v" + fixtureVersion,
		} {
			t.Setenv(prefix+field, value)
		}
	}
	if err := writeJSON("artifacts/registry/npm-pack.json", records); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"root-install-help.txt", "root-install-json-adapter-source.json", "root-install-json-failed.json", "root-install-json-success.json", "root-install-package-lock.json"} {
		writeFile(t, "artifacts/registry/"+name, name+"\n")
	}
	if withPyPI {
		registry := completePyPIRegistrySet()
		registry.Packages = wheels.Packages
		for i := range registry.Packages {
			wheel := &registry.Packages[i]
			wheel.PackageType = "bdist_wheel"
			wheel.URL = "https://example.invalid/" + wheel.Filename
		}
		if err := writeJSON("artifacts/pypi-registry/pypi-release.json", registry); err != nil {
			t.Fatal(err)
		}
	}
	return func(mode string) {
		t.Helper()
		registry := npmRegistrySet{
			ArtifactKind: "proofkit.published-registry-artifact-set.v1", SchemaVersion: 1,
			AuthorityChannel: string(releasechannel.RegistryRelease), AuthorityValidator: releasechannel.Must(releasechannel.RegistryRelease).AuthorityValidator,
			Registry: npmRegistry, PublicationMode: mode, Packages: records, Source: mustNPMRegistryEvidenceSource(t, mode),
			NonClaims: []string{"Registry evidence does not prove adoption."},
		}
		if err := writeJSON("artifacts/registry/published-registry-artifact-set.json", registry); err != nil {
			t.Fatal(err)
		}
		writeFile(t, "artifacts/registry/npm-publication-mode.txt", mode+"\n")
		writeFile(t, "artifacts/registry/audit-signatures.txt", "audit for "+mode+"\n")
		if withPyPI {
			writeFile(t, "artifacts/pypi-registry/pypi-publication-mode.txt", mode+"\n")
		}
	}
}

func TestArchiveReplayPreservesOriginalAndRecordsFreshAttempt(t *testing.T) {
	for _, test := range []struct {
		name, firstMode string
		withPyPI        bool
	}{
		{"initial publish", trustedpublisher.PublishedByWorkflow, false},
		{"two channels", trustedpublisher.PublishedByWorkflow, true},
		{"historical mixed", trustedpublisher.Mixed, true},
		{"resume after registry publication", trustedpublisher.ExistingByteMatch, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			setMode := prepareArchiveFixture(t, test.withPyPI)
			setMode(test.firstMode)
			if err := run("--new-archive"); err != nil {
				t.Fatal(err)
			}
			first, err := readAdmittedJSON[archiveAttempt](".", attemptPath)
			if err != nil || first.ArchiveMode != "new" {
				t.Fatalf("first attempt: %v", err)
			}
			original := retainReleaseOutputs(t)
			const manifest = "artifacts/release/release-manifest.json"
			for _, name := range []string{"release-manifest.json", "metadata-checksums.sha256"} {
				writeFile(t, "artifacts/original/"+name, string(original["artifacts/release/"+name].content))
			}
			t.Setenv("GITHUB_EVENT_NAME", "workflow_dispatch")
			t.Setenv("GITHUB_RUN_ID", "43")
			setMode(trustedpublisher.ExistingByteMatch)
			if err := run("--existing-archive"); err != nil {
				t.Fatal(err)
			}
			for path, expected := range original {
				got, err := os.ReadFile(path)
				if err != nil || !bytes.Equal(got, expected.content) {
					t.Fatalf("replay changed %s: %v", path, err)
				}
			}
			replay, err := readAdmittedJSON[archiveAttempt](".", attemptPath)
			if err != nil || replay.ArchiveMode != "existing" || replay.RunID != "43" || replay.Manifest.Workflow.EventName != "workflow_dispatch" ||
				replay.ArchiveManifestSHA256 != fmt.Sprintf("%x", sha256.Sum256(original[manifest].content)) {
				t.Fatalf("replay attempt: %v", err)
			}
			before := channelsByAuthority(t, first.Manifest.Channels)
			after := channelsByAuthority(t, replay.Manifest.Channels)
			for key, channel := range before {
				if channel.Status != "published" {
					continue
				}
				if channel.PublicationMode != test.firstMode || (channel.TrustedPublisher != nil) != (test.firstMode != trustedpublisher.ExistingByteMatch) ||
					after[key].PublicationMode != trustedpublisher.ExistingByteMatch || after[key].TrustedPublisher != nil {
					t.Fatalf("publisher evidence crossed attempts for %s", key)
				}
			}
		})
	}
}

func TestArchiveReplayRejectsNewPublicationForEachRegistry(t *testing.T) {
	const existing = trustedpublisher.ExistingByteMatch
	for _, mode := range []string{trustedpublisher.PublishedByWorkflow, trustedpublisher.Mixed} {
		t.Run(mode, func(t *testing.T) {
			setMode := prepareArchiveFixture(t, true)
			setMode(mode)
			if err := run("--new-archive"); err != nil {
				t.Fatal(err)
			}
			original := retainReleaseOutputs(t)
			for _, name := range []string{"release-manifest.json", "metadata-checksums.sha256"} {
				writeFile(t, "artifacts/original/"+name, string(original["artifacts/release/"+name].content))
			}
			writeFile(t, "artifacts/original/archive-mode", "--existing-archive\n")
			t.Setenv("GITHUB_RUN_ID", "43")
			t.Setenv("GITHUB_EVENT_NAME", "workflow_dispatch")
			if err := run("--check-archive", "true"); err != nil {
				t.Fatal(err)
			}
			first, err := os.ReadFile(attemptPath)
			if err != nil {
				t.Fatal(err)
			}
			for _, tc := range []struct{ name, npm, pypi string }{
				{"npm only", mode, existing}, {"PyPI only", existing, mode}, {"both", mode, mode},
			} {
				t.Run(tc.name, func(t *testing.T) {
					setMode(tc.npm)
					writeFile(t, "artifacts/pypi-registry/pypi-publication-mode.txt", tc.pypi+"\n")
					if err := run("--existing-archive"); err == nil || !strings.Contains(err.Error(), "existing_byte_match") {
						t.Fatalf("replay with new publication (%s, %s): %v", tc.npm, tc.pypi, err)
					}
					assertRetainedReleaseOutputs(t, original)
					if got, err := os.ReadFile(attemptPath); err != nil || !bytes.Equal(got, first) {
						t.Fatalf("rejected replay replaced the previous attempt: %v", err)
					}
				})
			}
		})
	}
}

func TestArchiveReplayRejectsMetadataDriftBeforeOutput(t *testing.T) {
	setMode := prepareArchiveFixture(t, false)
	setMode(trustedpublisher.PublishedByWorkflow)
	if err := run("--new-archive"); err != nil {
		t.Fatal(err)
	}
	original := retainReleaseOutputs(t)
	manifest := original["artifacts/release/release-manifest.json"].content
	notes := original["artifacts/release/release-notes.md"].content
	setMode(trustedpublisher.ExistingByteMatch)
	attempt, err := os.ReadFile(attemptPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, from, to string
		repairChecksum bool
	}{
		{"one byte", "example.test", "example.tesu", false},
		{"changed source", strings.Repeat("a", 40), strings.Repeat("b", 40), true},
		{"publisher identity", "npm-production", "npm-staging", true},
		{"package mismatch", "1.2.3", "1.2.4", true},
		{"surplus field", "{\n", "{\n  \"extra\": 1,\n", true},
		{"malformed digest", fmt.Sprintf("%x", sha256.Sum256([]byte("audit for published_by_workflow\n"))), "not-a-digest", true},
		{"invalid mode", "published_by_workflow", "unknown", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			modified := bytes.Replace(manifest, []byte(tc.from), []byte(tc.to), 1)
			if bytes.Equal(modified, manifest) {
				t.Fatal("mutation missed its target")
			}
			writeFile(t, "artifacts/original/release-manifest.json", string(modified))
			checksums := original["artifacts/release/metadata-checksums.sha256"].content
			if tc.repairChecksum {
				checksums = metadataChecksumFile(modified, notes)
			}
			writeFile(t, "artifacts/original/metadata-checksums.sha256", string(checksums))
			if err := run("--existing-archive"); err == nil {
				t.Fatal("archive drift admitted")
			}
			assertRetainedReleaseOutputs(t, original)
			got, err := os.ReadFile(attemptPath)
			if err != nil || !bytes.Equal(got, attempt) {
				t.Fatalf("invalid replay changed attempt: %v", err)
			}
		})
	}
}

func TestArchiveReadinessRejectsChannelChangesBeforePublication(t *testing.T) {
	for _, test := range []struct {
		name, enabled, changed string
		withPyPI               bool
	}{
		{"npm only", "false", "true", false},
		{"npm and PyPI", "true", "false", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			setMode := prepareArchiveFixture(t, test.withPyPI)
			setMode(trustedpublisher.PublishedByWorkflow)
			const mode = "artifacts/original/archive-mode"
			if err := run("--check-archive", test.enabled); err == nil {
				t.Fatal("missing archive selection was treated as absent")
			}
			writeFile(t, mode, "--new-archive\n")
			if err := run("--check-archive", test.enabled); err != nil {
				t.Fatal(err)
			}
			if err := run("--new-archive"); err != nil {
				t.Fatal(err)
			}
			writeFile(t, mode, "--existing-archive\n")
			if err := run("--check-archive", test.enabled); err == nil {
				t.Fatal("failed archive download was accepted")
			}
			original := retainReleaseOutputs(t)
			for _, name := range []string{"release-manifest.json", "metadata-checksums.sha256"} {
				writeFile(t, "artifacts/original/"+name, string(original["artifacts/release/"+name].content))
			}
			if err := run("--check-archive", test.enabled); err != nil {
				t.Fatal(err)
			}
			if err := run("--check-archive", test.changed); err == nil {
				t.Fatal("archive allowed a different set of registry channels")
			}
			// Even a matching note projection cannot substitute for checking each channel.
			const path = "artifacts/original/release-manifest.json"
			history, err := readAdmittedJSON[releaseManifest](".", path)
			if err != nil {
				t.Fatal(err)
			}
			for _, mutation := range []string{"changed status", "duplicate", "different commit"} {
				updated := history
				updated.Channels = append([]channelEvidence(nil), history.Channels...)
				switch mutation {
				case "changed status":
					for i, channel := range updated.Channels {
						if channel.AuthorityChannel == string(releasechannel.PyPIRegistryRelease) {
							if test.withPyPI {
								updated.Channels[i].Status = "planned"
							} else {
								updated.Channels[i].Status = "published"
							}
						}
					}
				case "duplicate":
					updated.Channels = append(updated.Channels, updated.Channels[0])
				case "different commit":
					updated.Source.GitCommit = strings.Repeat("b", 40)
				}
				data, err := metadataJSON(updated)
				if err != nil {
					t.Fatal(err)
				}
				writeFile(t, path, string(data))
				writeFile(t, "artifacts/original/metadata-checksums.sha256", string(metadataChecksumFile(data, original["artifacts/release/release-notes.md"].content)))
				if err := run("--check-archive", test.enabled); err == nil {
					t.Fatalf("accepted %s", mutation)
				}
			}
			assertRetainedReleaseOutputs(t, original)
		})
	}
}
