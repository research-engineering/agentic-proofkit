package main

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/research-engineering/agentic-proofkit/internal/kernel/admission"
	"github.com/research-engineering/agentic-proofkit/internal/kernel/diagnostic"
	"github.com/research-engineering/agentic-proofkit/internal/tools/releasechange"
)

func TestReleaseWorkflowAdmitsCurrentPackageLicense(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	manifestBytes, err := os.ReadFile(filepath.Join(root, "package.json"))
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := admission.DecodeTypedJSON[struct {
		License string `json:"license"`
	}](bytes.NewReader(manifestBytes), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	workflowBytes, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "release.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var workflow struct {
		Jobs map[string]struct {
			Steps []struct {
				Name string `yaml:"name"`
				Run  string `yaml:"run"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(workflowBytes, &workflow); err != nil {
		t.Fatal(err)
	}
	identitySteps := 0
	for _, step := range workflow.Jobs["candidate"].Steps {
		if step.Name != "Verify source package identity" {
			continue
		}
		identitySteps++
		expected := `test "$license" = "` + manifest.License + `"`
		if strings.Count(step.Run, expected) != 1 {
			t.Fatalf("release identity preflight must test exact package license %q", manifest.License)
		}
		if strings.Contains(step.Run, `test "$license" = "MIT"`) {
			t.Fatal("release identity preflight still admits stale MIT-only metadata")
		}
	}
	if identitySteps != 1 {
		t.Fatalf("release identity preflight step count=%d, want 1", identitySteps)
	}
}

func TestRetainedEvidenceCommandWritesArtifactRootManifest(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "release", "attempt-manifest.json"), "attempt\n")
	writeFile(t, filepath.Join(root, "release", "github-release.json"), "release\n")
	writeFile(t, filepath.Join(root, "attestations", "github-artifact-attestations.json"), "attestation\n")
	if err := run([]string{"retained-evidence", "--artifact-root", root}); err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(filepath.Join(root, "retained-evidence-checksums.sha256"))
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"attestations/github-artifact-attestations.json", "release/github-release.json", "release/attempt-manifest.json"} {
		if !strings.Contains(string(content), "  "+path+"\n") {
			t.Fatalf("retained evidence manifest missing %s:\n%s", path, content)
		}
	}
	if err := run([]string{"retained-evidence-verify", "--artifact-root", root}); err != nil {
		t.Fatalf("verify retained evidence: %v", err)
	}
	writeFile(t, filepath.Join(root, "retained-evidence-checksums.sha256"), strings.Repeat("a", 64)+"  release/github-release.json\n")
	if err := run([]string{"retained-evidence-verify", "--artifact-root", root}); err == nil {
		t.Fatal("retained-evidence-verify accepted a stale manifest")
	}
}

func TestRunNPMAbsenceAdmitsOnlyStructuredE404(t *testing.T) {
	const minimal = `{"error":{"code":"E404"}}`
	const invalid = "invalid npm view error report"
	const shape = "invalid npm view error report shape"
	const codeType = "npm view error report requires a string code"
	const notAbsent = "npm view error code is not E404"
	tests := []struct {
		name    string
		content string
		want    string
	}{
		{name: "minimal", content: minimal},
		// Sanitized shape from the admitted npm 12.0.2 loopback probe.
		{name: "native 404", content: `{"error":{"code":"E404","summary":"Not found","detail":"sanitized local probe"}}`},
		{name: "native 403", content: `{"error":{"code":"E403","summary":"Not found","detail":"sanitized local probe"}}`, want: notAbsent},
		{name: "native 500", content: `{"error":{"code":"E500","summary":"Not found","detail":"sanitized local probe"}}`, want: notAbsent},
		{name: "opaque diagnostics", content: `{"error":{"code":"E404","summary":null,"detail":{"untrusted-diagnostic-marker":[false,401]}}}`},
		{name: "diagnostic prose is not authority", content: `{"error":{"code":"E404","summary":"E403 forbidden","detail":500}}`},
		{name: "escaped code", content: `{"error":{"code":"\u0045404"}}`},
		{name: "exact byte limit", content: minimal + strings.Repeat(" ", maxNPMErrorJSONBytes-len(minimal))},
		{name: "over byte limit", content: minimal + strings.Repeat(" ", maxNPMErrorJSONBytes-len(minimal)+1), want: invalid},
		{name: "empty", want: invalid},
		{name: "whitespace", content: " \n\t", want: invalid},
		{name: "text diagnostic", content: "E404 Not found", want: invalid},
		{name: "truncated", content: `{"error":{"code":"E404"}`, want: invalid},
		{name: "trailing JSON", content: minimal + `{}`, want: invalid},
		{name: "trailing text", content: minimal + "untrusted-diagnostic-marker", want: invalid},
		{name: "invalid UTF8", content: `{"error":{"code":"E404","detail":"` + string([]byte{0xff}) + `"}}`, want: invalid},
		{name: "unpaired surrogate", content: `{"error":{"code":"E404","detail":"\ud800"}}`, want: invalid},
		{name: "excessive depth", content: `{"error":{"code":"E404","detail":` + strings.Repeat("[", 513) + "0" + strings.Repeat("]", 513) + `}}`, want: invalid},
		{name: "duplicate error", content: `{"error":{"code":"E403"},"error":{"code":"E404"}}`, want: invalid},
		{name: "duplicate code", content: `{"error":{"code":"E403","code":"E404"}}`, want: invalid},
		{name: "escaped duplicate code", content: `{"error":{"code":"E403","\u0063ode":"E404"}}`, want: invalid},
		{name: "duplicate diagnostic", content: `{"error":{"code":"E404","summary":"first","summary":"second"}}`, want: invalid},
		{name: "duplicate opaque key", content: `{"error":{"code":"E404","detail":{"untrusted-diagnostic-marker":1,"untrusted-diagnostic-marker":2}}}`, want: invalid},
		{name: "empty root", content: `{}`, want: shape},
		{name: "null root", content: `null`, want: shape},
		{name: "string root", content: `"E404"`, want: shape},
		{name: "array root", content: `[{"error":{"code":"E404"}}]`, want: shape},
		{name: "null error", content: `{"error":null}`, want: shape},
		{name: "string error", content: `{"error":"E404"}`, want: shape},
		{name: "array error", content: `{"error":[{"code":"E404"}]}`, want: shape},
		{name: "wrong error case", content: `{"Error":{"code":"E404"}}`, want: shape},
		{name: "unknown root key", content: `{"error":{"code":"E404"},"untrusted-diagnostic-marker":true}`, want: shape},
		{name: "unknown error key", content: `{"error":{"code":"E404","untrusted-diagnostic-marker":true}}`, want: shape},
		{name: "wrong code case", content: `{"error":{"Code":"E404"}}`, want: shape},
		{name: "case alias", content: `{"error":{"code":"E404","Code":"E403"}}`, want: shape},
		{name: "missing code", content: `{"error":{"summary":"E404 Not found"}}`, want: codeType},
		{name: "null code", content: `{"error":{"code":null}}`, want: codeType},
		{name: "numeric code", content: `{"error":{"code":404}}`, want: codeType},
		{name: "boolean code", content: `{"error":{"code":true}}`, want: codeType},
		{name: "array code", content: `{"error":{"code":["E404"]}}`, want: codeType},
		{name: "object code", content: `{"error":{"code":{"value":"E404"}}}`, want: codeType},
	}
	for _, code := range []string{"", "E401", "E403", "E429", "E500", "ETIMEDOUT", "ECONNRESET", "ENOTFOUND", "UNKNOWN", "e404", "404", " E404", "E404 ", "E404 Not found"} {
		tests = append(tests, struct {
			name    string
			content string
			want    string
		}{"non-absence " + code, fmt.Sprintf(`{"error":{"code":%q,"summary":"E404 404 Not Found Not found","detail":"untrusted-diagnostic-marker"}}`, code), notAbsent})
	}
	for _, item := range tests {
		t.Run(item.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "npm-error.json")
			writeFile(t, path, item.content)
			err := run([]string{"npm-absent", "--error-file", path})
			if item.want == "" {
				if err != nil {
					t.Fatalf("npm absence admission: %v", err)
				}
				return
			}
			if err == nil || err.Error() != item.want {
				t.Fatalf("error=%v, want exact safe cause %q", err, item.want)
			}
			var stderr bytes.Buffer
			diagnostic.WriteError(&stderr, err)
			if stderr.String() != item.want+"\n" {
				t.Fatalf("diagnostic=%q, want only fixed rejection cause", stderr.String())
			}
		})
	}
	t.Run("unreadable file", func(t *testing.T) {
		err := run([]string{"npm-absent", "--error-file", filepath.Join(t.TempDir(), "untrusted-path-marker")})
		if err == nil || err.Error() != "cannot read npm view error report" {
			t.Fatalf("error=%v, want fixed read failure without path", err)
		}
	})
	t.Run("invalid arguments", func(t *testing.T) {
		for _, args := range [][]string{
			{"npm-absent"},
			{"npm-absent", "--error-file"},
			{"npm-absent", "--untrusted-flag-marker", "untrusted-value-marker"},
			{"npm-absent", "--error-file", "first", "--error-file", "second"},
		} {
			if err := run(args); err == nil || err.Error() != "invalid npm absence arguments" {
				t.Fatalf("error=%v, want fixed argument failure", err)
			}
		}
	})
}

// This is a structural wiring check, not proof of Bash failure propagation.
func TestReleaseWorkflowAdmitsNPMAbsenceOnlyAfterFailedView(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", ".github", "workflows", "release.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var workflow struct {
		Jobs map[string]struct {
			Steps []struct {
				Name string `yaml:"name"`
				Run  string `yaml:"run"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(raw, &workflow); err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(raw), "go run ./internal/tools/releasepreflight npm-absent") != 2 {
		t.Fatal("workflow must have exactly two npm absence consumers")
	}
	for _, consumer := range []struct {
		job    string
		step   string
		path   string
		prefix string
		indent string
	}{
		{"candidate", "Build publish dry-run evidence", "/tmp/proofkit-candidate-view", "  else\n", "    "},
		{"publish", "Publish to npm", "/tmp/proofkit-npm-view", "  else\n", "    "},
	} {
		t.Run(consumer.job, func(t *testing.T) {
			var runs []string
			for _, step := range workflow.Jobs[consumer.job].Steps {
				if step.Name == consumer.step {
					runs = append(runs, step.Run)
				}
			}
			if len(runs) != 1 {
				t.Fatal("expected exactly one absence consumer step")
			}
			run := runs[0]
			capture := `if npm view "${package_name}@${package_version}" name version dist --json --registry="${REGISTRY_URL}" >` + consumer.path + ".json 2>" + consumer.path + ".err; then\n"
			branch := consumer.prefix + consumer.indent + "go run ./internal/tools/releasepreflight npm-absent \\\n" + consumer.indent + "  --error-file " + consumer.path + ".json\n"
			if consumer.job == "candidate" {
				branch += consumer.indent + "npm publish "
			} else {
				branch += "    test \"$(<artifacts/original/archive-mode)\" = \"--new-archive\"\n    lineage_state=\"unpublished\"\n  fi\n  npm view \"${package_name}@latest\""
			}
			if !strings.HasPrefix(run, "set -euo pipefail\n") || strings.Count(run, capture) != 1 || strings.Count(run, branch) != 1 {
				t.Fatal("absence consumer must admit failed-view stdout before publish under errexit")
			}
			if strings.Count(run, consumer.path+".err") != 1 || strings.Contains(run, "grep -Eq") {
				t.Fatal("absence consumer must not classify or echo stderr")
			}
		})
	}
}

func TestReleaseWorkflowExecutesNPMAbsenceBranches(t *testing.T) {
	testNPMAbsenceBranchExecution(t)
}

func TestCompareNPMExisting(t *testing.T) {
	expected := npmCandidate{Name: "agentic-proofkit", Version: "1.2.3", Shasum: "sha", Integrity: "integrity"}
	actual := npmView{Name: "agentic-proofkit", Version: "1.2.3"}
	actual.Dist.Shasum = "sha"
	actual.Dist.Integrity = "integrity"
	if err := compareNPMExisting(expected, actual); err != nil {
		t.Fatalf("compareNPMExisting() error = %v", err)
	}

	actual.Dist.Shasum = "other"
	if err := compareNPMExisting(expected, actual); err == nil || !strings.Contains(err.Error(), "shasum mismatch") {
		t.Fatalf("compareNPMExisting() error = %v, want shasum mismatch", err)
	}

	expected.Shasum = ""
	if err := compareNPMExisting(expected, actual); err == nil || !strings.Contains(err.Error(), "must include") {
		t.Fatalf("compareNPMExisting() error = %v, want missing candidate metadata", err)
	}
}

func TestValidateNPMReleaseLineage(t *testing.T) {
	record := releasechange.Record{PreviousVersion: "0.2.0", Version: "0.2.1"}
	accepted := []struct {
		name           string
		latestVersion  string
		candidateState string
	}{
		{name: "unpublished candidate", latestVersion: "0.2.0", candidateState: npmCandidateUnpublished},
		{name: "existing byte match", latestVersion: "0.2.1", candidateState: npmCandidateExistingByteMatch},
	}
	for _, item := range accepted {
		t.Run(item.name, func(t *testing.T) {
			latest := npmReleaseIdentity{Name: "@research-engineering/agentic-proofkit", Version: item.latestVersion}
			if err := validateNPMReleaseLineage(record, latest, "@research-engineering/agentic-proofkit", "0.2.1", item.candidateState); err != nil {
				t.Fatalf("validateNPMReleaseLineage() error = %v", err)
			}
		})
	}

	tests := []struct {
		name     string
		latest   npmReleaseIdentity
		expected string
		version  string
		state    string
		want     string
	}{
		{
			name:     "missing provider identity",
			latest:   npmReleaseIdentity{},
			expected: "@research-engineering/agentic-proofkit",
			version:  "0.2.1",
			state:    npmCandidateUnpublished,
			want:     "must include name and version",
		},
		{
			name:     "package mismatch",
			latest:   npmReleaseIdentity{Name: "other", Version: "0.2.0"},
			expected: "@research-engineering/agentic-proofkit",
			version:  "0.2.1",
			state:    npmCandidateUnpublished,
			want:     "package name",
		},
		{
			name:     "unpublished candidate skips predecessor",
			latest:   npmReleaseIdentity{Name: "@research-engineering/agentic-proofkit", Version: "0.2.1"},
			expected: "@research-engineering/agentic-proofkit",
			version:  "0.2.1",
			state:    npmCandidateUnpublished,
			want:     "expected 0.2.0",
		},
		{
			name:     "existing candidate lacks byte-match lineage",
			latest:   npmReleaseIdentity{Name: "@research-engineering/agentic-proofkit", Version: "0.2.0"},
			expected: "@research-engineering/agentic-proofkit",
			version:  "0.2.1",
			state:    npmCandidateExistingByteMatch,
			want:     "expected 0.2.1",
		},
		{
			name:     "empty expected package",
			latest:   npmReleaseIdentity{Name: "@research-engineering/agentic-proofkit", Version: "0.2.0"},
			expected: "",
			version:  "0.2.1",
			state:    npmCandidateUnpublished,
			want:     "must not be empty",
		},
		{
			name:     "unsupported candidate state",
			latest:   npmReleaseIdentity{Name: "@research-engineering/agentic-proofkit", Version: "0.2.0"},
			expected: "@research-engineering/agentic-proofkit",
			version:  "0.2.1",
			state:    "unknown",
			want:     "unsupported npm candidate state",
		},
		{
			name:     "empty candidate version",
			latest:   npmReleaseIdentity{Name: "@research-engineering/agentic-proofkit", Version: "0.2.0"},
			expected: "@research-engineering/agentic-proofkit",
			state:    npmCandidateUnpublished,
			want:     "version must not be empty",
		},
		{
			name:     "candidate version differs from release record",
			latest:   npmReleaseIdentity{Name: "@research-engineering/agentic-proofkit", Version: "0.2.0"},
			expected: "@research-engineering/agentic-proofkit",
			version:  "0.2.2",
			state:    npmCandidateUnpublished,
			want:     "candidate npm package version",
		},
	}
	for _, item := range tests {
		t.Run(item.name, func(t *testing.T) {
			err := validateNPMReleaseLineage(record, item.latest, item.expected, item.version, item.state)
			if err == nil || !strings.Contains(err.Error(), item.want) {
				t.Fatalf("validateNPMReleaseLineage() error = %v, want %q", err, item.want)
			}
		})
	}
}

func TestRunNPMLineageUsesAdmittedRecordAndProviderIdentity(t *testing.T) {
	root := t.TempDir()
	recordPath := filepath.Join(root, "change-record.json")
	latestPath := filepath.Join(root, "latest.json")
	writeFile(t, recordPath, `{
	  "schemaVersion": 2,
	  "previousVersion": "0.2.0",
	  "version": "0.2.1",
	  "changeClass": "compatible",
	  "breakingChanges": [],
	  "additions": [],
	  "migration": {"required": false, "steps": []},
	  "platformRequirements": [],
	  "knownLimitations": [],
	  "rollback": {"strategy": "previous_admitted_version"}
	}`)
	writeFile(t, latestPath, `[{"name":"@research-engineering/agentic-proofkit","version":"0.2.0"}]`)
	args := []string{
		"npm-lineage",
		"--change-record-file", recordPath,
		"--latest-file", latestPath,
		"--expected-name", "@research-engineering/agentic-proofkit",
		"--candidate-version", "0.2.1",
		"--candidate-state", npmCandidateUnpublished,
	}
	if err := run(args); err != nil {
		t.Fatalf("run(npm-lineage) error = %v", err)
	}

	writeFile(t, latestPath, `[{"name":"@research-engineering/agentic-proofkit","version":"0.1.160"}]`)
	if err := run(args); err == nil || !strings.Contains(err.Error(), "expected 0.2.0") {
		t.Fatalf("run(npm-lineage) error = %v, want lineage gap rejection", err)
	}
}

func TestCompareNPMCandidateArtifactsBindsDownloadedBytes(t *testing.T) {
	dir := t.TempDir()
	content := []byte("candidate npm artifact")
	filename := "agentic-proofkit-1.2.3.tgz"
	if err := os.WriteFile(filepath.Join(dir, filename), content, 0o600); err != nil {
		t.Fatalf("write candidate artifact: %v", err)
	}
	candidates := []npmCandidate{{
		Name:      "agentic-proofkit",
		Version:   "1.2.3",
		Filename:  filename,
		Shasum:    sha1Hex(content),
		Integrity: sha512Integrity(content),
	}}
	if err := compareNPMCandidateArtifacts(candidates, dir); err != nil {
		t.Fatalf("compareNPMCandidateArtifacts() error = %v", err)
	}

	candidates[0].Integrity = sha512Integrity([]byte("other"))
	if err := compareNPMCandidateArtifacts(candidates, dir); err == nil || !strings.Contains(err.Error(), "integrity mismatch") {
		t.Fatalf("compareNPMCandidateArtifacts() error = %v, want integrity mismatch", err)
	}
}

func TestRunNPMExistingRejectsAmbiguousExpectedJSON(t *testing.T) {
	actualFile := filepath.Join(t.TempDir(), "npm-view.json")
	if err := os.WriteFile(actualFile, []byte(`[{"name":"agentic-proofkit","version":"1.2.3","dist":{"shasum":"sha","integrity":"integrity"}}]`), 0o600); err != nil {
		t.Fatalf("write npm view: %v", err)
	}
	err := run([]string{
		"npm-existing",
		"--expected-json", `{"name":"agentic-proofkit","name":"other","version":"1.2.3","filename":"agentic-proofkit.tgz","shasum":"sha","integrity":"integrity"}`,
		"--actual-file", actualFile,
	})
	if err == nil || !strings.Contains(err.Error(), "duplicate object key") {
		t.Fatalf("run(npm-existing) error=%v, want duplicate-key rejection", err)
	}
}

func TestRunNPMExistingAdmitsExactlyOneNPM12ViewRecord(t *testing.T) {
	root := t.TempDir()
	actualFile := filepath.Join(root, "npm-view.json")
	expectedJSON := `{"name":"agentic-proofkit","version":"1.2.3","filename":"agentic-proofkit.tgz","shasum":"sha","integrity":"integrity"}`
	args := []string{"npm-existing", "--expected-json", expectedJSON, "--actual-file", actualFile}

	writeFile(t, actualFile, `[{"name":"agentic-proofkit","version":"1.2.3","dist":{"shasum":"sha","integrity":"integrity"}}]`)
	if err := run(args); err != nil {
		t.Fatalf("run(npm-existing) error=%v", err)
	}

	invalid := []struct {
		name    string
		content string
		want    string
	}{
		{name: "legacy object", content: `{"name":"agentic-proofkit","version":"1.2.3"}`, want: "npm 12 view output"},
		{name: "empty array", content: `[]`, want: "expected exactly one record, got 0"},
		{name: "multiple records", content: `[{"name":"agentic-proofkit"},{"name":"other"}]`, want: "expected exactly one record, got 2"},
		{name: "duplicate key", content: `[{"name":"agentic-proofkit","name":"other","version":"1.2.3"}]`, want: "duplicate object key"},
	}
	for _, item := range invalid {
		t.Run(item.name, func(t *testing.T) {
			writeFile(t, actualFile, item.content)
			err := run(args)
			if err == nil || !strings.Contains(err.Error(), item.want) {
				t.Fatalf("run(npm-existing) error=%v, want %q", err, item.want)
			}
		})
	}
}

func TestComparePyPIExisting(t *testing.T) {
	candidates := pythonPackageSet{Packages: []wheelRecord{{Filename: "agentic_proofkit-1.2.3-py3-none-any.whl", Sha256: "sha"}}}
	registry := pypiResponse{URLs: []pypiFile{{Filename: "agentic_proofkit-1.2.3-py3-none-any.whl"}}}
	registry.URLs[0].Digests.SHA256 = "sha"
	if err := comparePyPIExisting(candidates, registry); err != nil {
		t.Fatalf("comparePyPIExisting() error = %v", err)
	}

	t.Run("mismatch", func(t *testing.T) {
		mutated := registry
		mutated.URLs[0].Digests.SHA256 = "other"
		if err := comparePyPIExisting(candidates, mutated); err == nil || !strings.Contains(err.Error(), "sha256 mismatch") {
			t.Fatalf("comparePyPIExisting() error = %v, want sha256 mismatch", err)
		}
	})
	t.Run("extra file", func(t *testing.T) {
		mutated := registry
		mutated.URLs = append(mutated.URLs, pypiFile{Filename: "agentic_proofkit-1.2.3.tar.gz"})
		if err := comparePyPIExisting(candidates, mutated); err == nil || !strings.Contains(err.Error(), "file set mismatch") {
			t.Fatalf("comparePyPIExisting() error = %v, want file set mismatch", err)
		}
	})
	t.Run("duplicate candidate", func(t *testing.T) {
		mutated := candidates
		mutated.Packages = append(mutated.Packages, mutated.Packages[0])
		if err := comparePyPIExisting(mutated, registry); err == nil || !strings.Contains(err.Error(), "duplicate filename") {
			t.Fatalf("comparePyPIExisting() error = %v, want duplicate filename", err)
		}
	})
	t.Run("empty candidate", func(t *testing.T) {
		if err := comparePyPIExisting(pythonPackageSet{}, registry); err == nil || !strings.Contains(err.Error(), "must not be empty") {
			t.Fatalf("comparePyPIExisting() error = %v, want empty candidate rejection", err)
		}
	})
}

func TestComparePyPICandidateArtifactsBindsDownloadedBytes(t *testing.T) {
	dir := t.TempDir()
	content := []byte("candidate pypi wheel")
	filename := "agentic_proofkit-1.2.3-py3-none-any.whl"
	if err := os.WriteFile(filepath.Join(dir, filename), content, 0o600); err != nil {
		t.Fatalf("write candidate wheel: %v", err)
	}
	candidates := pythonPackageSet{Packages: []wheelRecord{{
		Filename: filename,
		Sha256:   sha256Hex(content),
	}}}
	if err := comparePyPICandidateArtifacts(candidates, dir); err != nil {
		t.Fatalf("comparePyPICandidateArtifacts() error = %v", err)
	}

	candidates.Packages[0].Sha256 = sha256Hex([]byte("other"))
	if err := comparePyPICandidateArtifacts(candidates, dir); err == nil || !strings.Contains(err.Error(), "sha256 mismatch") {
		t.Fatalf("comparePyPICandidateArtifacts() error = %v, want sha256 mismatch", err)
	}
}

func TestValidateGitHubReleaseMetadata(t *testing.T) {
	release := githubRelease{TagName: "v1.2.3", Name: "v1.2.3", Body: "notes\n", IsDraft: boolPtr(false), IsPrerelease: boolPtr(false)}
	if err := validateGitHubReleaseMetadata(release, "v1.2.3", "notes\n"); err != nil {
		t.Fatalf("validateGitHubReleaseMetadata() error = %v", err)
	}

	cases := []struct {
		name   string
		mutate func(*githubRelease)
		want   string
	}{
		{name: "tag drift", mutate: func(value *githubRelease) { value.TagName = "v1.2.4" }, want: "tagName"},
		{name: "title drift", mutate: func(value *githubRelease) { value.Name = "Release 1.2.3" }, want: "name"},
		{name: "missing draft evidence", mutate: func(value *githubRelease) { value.IsDraft = nil }, want: "isDraft"},
		{name: "missing prerelease evidence", mutate: func(value *githubRelease) { value.IsPrerelease = nil }, want: "isPrerelease"},
		{name: "draft", mutate: func(value *githubRelease) { value.IsDraft = boolPtr(true) }, want: "draft"},
		{name: "prerelease", mutate: func(value *githubRelease) { value.IsPrerelease = boolPtr(true) }, want: "prerelease"},
		{name: "body drift", mutate: func(value *githubRelease) { value.Body = "other\n" }, want: "body mismatch"},
	}
	for _, item := range cases {
		t.Run(item.name, func(t *testing.T) {
			mutated := release
			item.mutate(&mutated)
			if err := validateGitHubReleaseMetadata(mutated, "v1.2.3", "notes\n"); err == nil || !strings.Contains(err.Error(), item.want) {
				t.Fatalf("validateGitHubReleaseMetadata() error = %v, want %q", err, item.want)
			}
		})
	}
}

func sha1Hex(content []byte) string {
	sum := sha1.Sum(content)
	return hex.EncodeToString(sum[:])
}

func sha256Hex(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}

func TestCompareGitHubReleaseAssets(t *testing.T) {
	expected := []string{"checksums.sha256", "release-manifest.json"}
	assets := []githubAsset{{Name: "checksums.sha256"}, {Name: "release-manifest.json"}}
	if err := compareGitHubReleaseAssets(expected, assets); err != nil {
		t.Fatalf("compareGitHubReleaseAssets() error = %v", err)
	}

	cases := []struct {
		name   string
		want   []string
		assets []githubAsset
		error  string
	}{
		{name: "missing", assets: []githubAsset{{Name: "checksums.sha256"}}, error: "asset set mismatch"},
		{name: "extra", assets: []githubAsset{{Name: "checksums.sha256"}, {Name: "release-manifest.json"}, {Name: "unexpected.txt"}}, error: "asset set mismatch"},
		{name: "duplicate actual", assets: []githubAsset{{Name: "checksums.sha256"}, {Name: "checksums.sha256"}}, error: "duplicate asset"},
		{name: "duplicate expected", want: []string{"checksums.sha256", "checksums.sha256"}, assets: assets, error: "duplicate value"},
	}
	for _, item := range cases {
		t.Run(item.name, func(t *testing.T) {
			want := expected
			if item.want != nil {
				want = item.want
			}
			if err := compareGitHubReleaseAssets(want, item.assets); err == nil || !strings.Contains(err.Error(), item.error) {
				t.Fatalf("compareGitHubReleaseAssets() error = %v, want %q", err, item.error)
			}
		})
	}
}

func TestValidateGitHubSignedTag(t *testing.T) {
	ref := githubTagRef{
		Ref: "refs/tags/v1.2.3",
		Object: githubTagRefObject{
			SHA:  "tag-sha",
			Type: "tag",
		},
	}
	tag := githubTagObject{
		SHA: "tag-sha",
		Tag: "v1.2.3",
		Object: githubTagTarget{
			SHA:  "commit-sha",
			Type: "commit",
		},
		Verification: githubTagVerification{Verified: true},
	}
	if err := validateGitHubSignedTag(ref, tag, "v1.2.3", "commit-sha"); err != nil {
		t.Fatalf("validateGitHubSignedTag() error = %v", err)
	}

	cases := []struct {
		name      string
		mutateRef func(*githubTagRef)
		mutateTag func(*githubTagObject)
		want      string
	}{
		{
			name:      "wrong ref",
			mutateRef: func(value *githubTagRef) { value.Ref = "refs/tags/v1.2.4" },
			want:      "ref refs/tags/v1.2.4",
		},
		{
			name:      "lightweight tag",
			mutateRef: func(value *githubTagRef) { value.Object.Type = "commit" },
			want:      "annotated tag",
		},
		{
			name:      "tag object drift",
			mutateTag: func(value *githubTagObject) { value.SHA = "other-tag-sha" },
			want:      "tag object sha",
		},
		{
			name:      "missing tag object sha",
			mutateTag: func(value *githubTagObject) { value.SHA = "" },
			want:      "tag object sha is missing",
		},
		{
			name:      "tag name drift",
			mutateTag: func(value *githubTagObject) { value.Tag = "v1.2.4" },
			want:      "tag v1.2.4",
		},
		{
			name:      "commit drift",
			mutateTag: func(value *githubTagObject) { value.Object.SHA = "other-commit" },
			want:      "tag target commit",
		},
		{
			name:      "unsigned",
			mutateTag: func(value *githubTagObject) { value.Verification = githubTagVerification{Reason: "unsigned"} },
			want:      "verified signed tag",
		},
	}
	for _, item := range cases {
		t.Run(item.name, func(t *testing.T) {
			mutatedRef := ref
			mutatedTag := tag
			if item.mutateRef != nil {
				item.mutateRef(&mutatedRef)
			}
			if item.mutateTag != nil {
				item.mutateTag(&mutatedTag)
			}
			err := validateGitHubSignedTag(mutatedRef, mutatedTag, "v1.2.3", "commit-sha")
			if err == nil || !strings.Contains(err.Error(), item.want) {
				t.Fatalf("validateGitHubSignedTag() error = %v, want %q", err, item.want)
			}
		})
	}
}

func TestRunGitHubReleaseUsesFiles(t *testing.T) {
	dir := t.TempDir()
	releaseFile := filepath.Join(dir, "release.json")
	notesFile := filepath.Join(dir, "notes.md")
	assetsFile := filepath.Join(dir, "assets.txt")
	if err := os.WriteFile(releaseFile, []byte(`{"tagName":"v1.2.3","name":"v1.2.3","body":"notes\n","isDraft":false,"isPrerelease":false,"assets":[{"name":"checksums.sha256"}]}`), 0o600); err != nil {
		t.Fatalf("write release file: %v", err)
	}
	if err := os.WriteFile(notesFile, []byte("notes\n"), 0o600); err != nil {
		t.Fatalf("write notes file: %v", err)
	}
	if err := os.WriteFile(assetsFile, []byte("checksums.sha256\n"), 0o600); err != nil {
		t.Fatalf("write assets file: %v", err)
	}

	err := run([]string{"github-release", "--release-file", releaseFile, "--tag", "v1.2.3", "--notes-file", notesFile, "--asset-names-file", assetsFile})
	if err != nil {
		t.Fatalf("run(github-release) error = %v", err)
	}
}

func TestRunGitHubReleaseRejectsMissingReleaseStateEvidence(t *testing.T) {
	dir := t.TempDir()
	releaseFile := filepath.Join(dir, "release.json")
	notesFile := filepath.Join(dir, "notes.md")
	assetsFile := filepath.Join(dir, "assets.txt")
	if err := os.WriteFile(releaseFile, []byte(`{"tagName":"v1.2.3","name":"v1.2.3","body":"notes\n","assets":[{"name":"checksums.sha256"}]}`), 0o600); err != nil {
		t.Fatalf("write release file: %v", err)
	}
	if err := os.WriteFile(notesFile, []byte("notes\n"), 0o600); err != nil {
		t.Fatalf("write notes file: %v", err)
	}
	if err := os.WriteFile(assetsFile, []byte("checksums.sha256\n"), 0o600); err != nil {
		t.Fatalf("write assets file: %v", err)
	}

	err := run([]string{"github-release", "--release-file", releaseFile, "--tag", "v1.2.3", "--notes-file", notesFile, "--asset-names-file", assetsFile})
	if err == nil || !strings.Contains(err.Error(), "isDraft must be present") || !strings.Contains(err.Error(), "isPrerelease must be present") {
		t.Fatalf("run(github-release) error = %v, want missing release-state evidence rejection", err)
	}
}

func TestRunGitHubTagUsesFiles(t *testing.T) {
	dir := t.TempDir()
	refFile := filepath.Join(dir, "ref.json")
	tagFile := filepath.Join(dir, "tag.json")
	if err := os.WriteFile(refFile, []byte(`{"ref":"refs/tags/v1.2.3","object":{"sha":"tag-sha","type":"tag"}}`), 0o600); err != nil {
		t.Fatalf("write ref file: %v", err)
	}
	if err := os.WriteFile(tagFile, []byte(`{"sha":"tag-sha","tag":"v1.2.3","object":{"sha":"commit-sha","type":"commit"},"verification":{"verified":true}}`), 0o600); err != nil {
		t.Fatalf("write tag file: %v", err)
	}

	err := run([]string{"github-tag", "--ref-file", refFile, "--tag-file", tagFile, "--tag", "v1.2.3", "--commit", "commit-sha"})
	if err != nil {
		t.Fatalf("run(github-tag) error = %v", err)
	}
}

func TestRunGitHubTagRejectsAmbiguousJSON(t *testing.T) {
	dir := t.TempDir()
	refFile := filepath.Join(dir, "ref.json")
	tagFile := filepath.Join(dir, "tag.json")
	if err := os.WriteFile(refFile, []byte(`{"ref":"refs/tags/v1.2.3","object":{"sha":"tag-sha","type":"tag"}}`), 0o600); err != nil {
		t.Fatalf("write ref file: %v", err)
	}
	if err := os.WriteFile(tagFile, []byte(`{"sha":"tag-sha","tag":"v1.2.3","tag":"v1.2.4","object":{"sha":"commit-sha","type":"commit"},"verification":{"verified":true}}`), 0o600); err != nil {
		t.Fatalf("write tag file: %v", err)
	}

	err := run([]string{"github-tag", "--ref-file", refFile, "--tag-file", tagFile, "--tag", "v1.2.3", "--commit", "commit-sha"})
	if err == nil || !strings.Contains(err.Error(), "duplicate object key") {
		t.Fatalf("run(github-tag) error = %v, want duplicate-key rejection", err)
	}
}

func TestReadJSONRejectsDuplicateKeys(t *testing.T) {
	path := filepath.Join(t.TempDir(), "release.json")
	if err := os.WriteFile(path, []byte(`{"tagName":"v1.2.3","tagName":"v1.2.4"}`), 0o600); err != nil {
		t.Fatalf("write duplicate-key JSON: %v", err)
	}

	var release githubRelease
	err := readJSON(path, &release)
	if err == nil || !strings.Contains(err.Error(), "duplicate object key") {
		t.Fatalf("readJSON() error = %v, want duplicate-key rejection", err)
	}
}

func TestParseFlagsRejectsUnsupportedAndDuplicateFlags(t *testing.T) {
	if _, err := parseFlags([]string{"--release-file", "release.json", "--unexpected", "value"}, "release-file"); err == nil || !strings.Contains(err.Error(), "unsupported") {
		t.Fatalf("parseFlags() error = %v, want unsupported flag rejection", err)
	}
	if _, err := parseFlags([]string{"--release-file", "one.json", "--release-file", "two.json"}, "release-file"); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("parseFlags() error = %v, want duplicate flag rejection", err)
	}
}

func boolPtr(value bool) *bool {
	return &value
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}
