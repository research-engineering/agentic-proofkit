package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/research-engineering/agentic-proofkit/internal/kernel/releasechannel"
	"github.com/research-engineering/agentic-proofkit/internal/kernel/releaseplatform"
)

func TestDecodePyPIResponseEnforcesByteLimit(t *testing.T) {
	exact := strings.Repeat(" ", maxPyPIResponseBytes-2) + "{}"
	if _, err := decodePyPIResponse(strings.NewReader(exact)); err != nil {
		t.Fatalf("exact-limit response rejected: %v", err)
	}
	oversized := strings.Repeat(" ", maxPyPIResponseBytes+1)
	if _, err := decodePyPIResponse(strings.NewReader(oversized)); !errors.Is(err, errPyPIResponseTooLarge) {
		t.Fatalf("oversized response error=%v, want byte-limit classification", err)
	}
	if retryablePyPIFetchError(errPyPIResponseTooLarge) {
		t.Fatal("deterministically oversized response must not be retried")
	}
}

func TestCompareRegistryFilesAcceptsMatchingWheels(t *testing.T) {
	target, ok := releaseplatform.TargetByPlatformSuffix("linux-x64")
	if !ok {
		t.Fatal("missing linux-x64 release platform target")
	}
	candidate := wheelRecordForTarget(target, "1.2.3", "wheel")
	candidates := pythonPackageSet{
		PackageName:    "agentic-proofkit",
		PackageVersion: "1.2.3",
		Packages:       []wheelRecord{candidate},
	}
	registry := pypiResponse{}
	registry.Info.Name = "agentic-proofkit"
	registry.Info.Version = "1.2.3"
	registry.URLs = []pypiFile{
		{
			Filename:      candidate.Filename,
			PackageType:   "bdist_wheel",
			PythonVersion: "py3",
			URL:           "https://files.pythonhosted.org/packages/example.whl",
			Yanked:        new(false),
		},
	}
	registry.URLs[0].Digests.SHA256 = "wheel"

	evidence, err := compareRegistryFiles(candidates, registry)
	if err != nil {
		t.Fatalf("compareRegistryFiles() error = %v", err)
	}
	if len(evidence) != 1 {
		t.Fatalf("compareRegistryFiles() evidence count = %d", len(evidence))
	}
	if evidence[0].URL != registry.URLs[0].URL || evidence[0].Sha256 != "wheel" {
		t.Fatalf("compareRegistryFiles() evidence = %#v", evidence[0])
	}
}

func TestRegistryEvidenceRequiresExplicitUnyankedStatus(t *testing.T) {
	for _, tc := range []struct {
		name    string
		present bool
		value   any
		want    string
	}{
		{name: "available", present: true, value: false},
		{name: "missing", want: "must include boolean yanked status"},
		{name: "null", present: true, want: "must include boolean yanked status"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidates, registry := matchingCandidateAndRegistry()
			file := registry.URLs[0]
			wireFile := map[string]any{
				"digests":        file.Digests,
				"filename":       file.Filename,
				"packagetype":    file.PackageType,
				"python_version": file.PythonVersion,
				"url":            file.URL,
			}
			if tc.present {
				wireFile["yanked"] = tc.value
			}
			wire, err := json.Marshal(map[string]any{"info": registry.Info, "urls": []any{wireFile}})
			if err != nil {
				t.Fatal(err)
			}
			decoded, err := decodePyPIResponse(strings.NewReader(string(wire)))
			if err != nil {
				t.Fatal(err)
			}
			evidence, err := compareRegistryFiles(candidates, decoded)
			if tc.want == "" {
				if err != nil || len(evidence) != 1 {
					t.Fatalf("explicit non-yanked wheel refused: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) || evidence != nil {
				t.Fatalf("unknown yanked status: evidence=%v, err=%v; want %q", evidence, err, tc.want)
			}
		})
	}
}

func TestCompareRegistryFilesRejectsInvalidRegistryEvidence(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*pythonPackageSet, *pypiResponse)
		want   string
	}{
		{
			name: "missing wheel",
			mutate: func(_ *pythonPackageSet, registry *pypiResponse) {
				registry.URLs = nil
			},
			want: "missing wheel",
		},
		{
			name: "digest mismatch",
			mutate: func(_ *pythonPackageSet, registry *pypiResponse) {
				registry.URLs[0].Digests.SHA256 = "other"
			},
			want: "sha256 mismatch",
		},
		{
			name: "duplicate candidate filename",
			mutate: func(candidates *pythonPackageSet, _ *pypiResponse) {
				candidates.Packages = append(candidates.Packages, candidates.Packages[0])
			},
			want: "candidate package set contains duplicate filename",
		},
		{
			name: "incomplete candidate evidence",
			mutate: func(candidates *pythonPackageSet, _ *pypiResponse) {
				candidates.Packages[0].BinarySha256 = ""
			},
			want: "candidate package set contains incomplete wheel evidence",
		},
		{
			name: "duplicate registry filename",
			mutate: func(_ *pythonPackageSet, registry *pypiResponse) {
				registry.URLs = append(registry.URLs, registry.URLs[0])
			},
			want: "pypi response contains duplicate filename",
		},
		{
			name: "unexpected registry file",
			mutate: func(_ *pythonPackageSet, registry *pypiResponse) {
				registry.URLs = append(registry.URLs, pypiFile{
					Filename:      "agentic_proofkit-1.2.3.tar.gz",
					PackageType:   "sdist",
					PythonVersion: "source",
					URL:           "https://files.pythonhosted.org/packages/example.tar.gz",
				})
			},
			want: "unexpected file",
		},
		{
			name: "yanked wheel",
			mutate: func(_ *pythonPackageSet, registry *pypiResponse) {
				registry.URLs[0].Yanked = new(true)
			},
			want: "is yanked",
		},
	}
	for _, item := range cases {
		t.Run(item.name, func(t *testing.T) {
			candidates, registry := matchingCandidateAndRegistry()
			item.mutate(&candidates, &registry)

			_, err := compareRegistryFiles(candidates, registry)
			if err == nil || !strings.Contains(err.Error(), item.want) {
				t.Fatalf("compareRegistryFiles() error = %v, want %q", err, item.want)
			}
		})
	}
}

func TestFetchPyPIRegistryEvidenceRetriesUntilRegistryIsArtifactClosed(t *testing.T) {
	candidates, completeRegistry := matchingCandidateAndRegistry()
	incompleteRegistry := completeRegistry
	incompleteRegistry.URLs = nil
	calls := 0
	evidence, err := fetchPyPIRegistryEvidence(candidates, "agentic-proofkit", "1.2.3", 3, 0, func(string, string) (pypiResponse, error) {
		calls++
		if calls == 1 {
			return incompleteRegistry, nil
		}
		return completeRegistry, nil
	})

	if err != nil {
		t.Fatalf("fetchPyPIRegistryEvidence() error = %v", err)
	}
	if calls != 2 {
		t.Fatalf("fetchPyPIRegistryEvidence() calls = %d, want 2", calls)
	}
	if len(evidence) != 1 || evidence[0].Filename != candidates.Packages[0].Filename {
		t.Fatalf("fetchPyPIRegistryEvidence() evidence = %#v", evidence)
	}
}

func TestFetchPyPIRegistryEvidenceFailsAfterIncompleteRegistry(t *testing.T) {
	candidates, incompleteRegistry := matchingCandidateAndRegistry()
	incompleteRegistry.URLs = nil

	_, err := fetchPyPIRegistryEvidence(candidates, "agentic-proofkit", "1.2.3", 2, 0, func(string, string) (pypiResponse, error) {
		return incompleteRegistry, nil
	})

	if err == nil || !strings.Contains(err.Error(), "missing wheel") {
		t.Fatalf("fetchPyPIRegistryEvidence() error = %v, want missing wheel", err)
	}
}

func TestFetchPyPIRegistryEvidenceDoesNotRetryNonRecoverableMismatch(t *testing.T) {
	candidates, registry := matchingCandidateAndRegistry()
	registry.URLs[0].Digests.SHA256 = "other"
	calls := 0

	_, err := fetchPyPIRegistryEvidence(candidates, "agentic-proofkit", "1.2.3", 3, 0, func(string, string) (pypiResponse, error) {
		calls++
		return registry, nil
	})

	if err == nil || !strings.Contains(err.Error(), "sha256 mismatch") {
		t.Fatalf("fetchPyPIRegistryEvidence() error = %v, want sha256 mismatch", err)
	}
	if calls != 1 {
		t.Fatalf("fetchPyPIRegistryEvidence() calls = %d, want fail-fast", calls)
	}
}

func TestRegistryArtifactOutputCarriesPyPIAuthorityMetadata(t *testing.T) {
	manifest := packageJSON{Name: "@research-engineering/agentic-proofkit", Version: "1.2.3"}
	evidence := []registryWheelEvidence{{
		AbiTag:         "none",
		BinarySha256:   "binary",
		Filename:       "agentic_proofkit-1.2.3-py3-none-any.whl",
		Name:           "agentic-proofkit",
		PackageType:    "bdist_wheel",
		PlatformSuffix: "any",
		PlatformTag:    "any",
		PythonTag:      "py3",
		Sha256:         "wheel",
		URL:            "https://files.pythonhosted.org/packages/example.whl",
		Version:        "1.2.3",
		WheelTag:       "py3-none-any",
	}}

	output := registryArtifactOutput(manifest.Version, evidence)
	definition := releasechannel.Must(releasechannel.PyPIRegistryRelease)
	if output.AuthorityChannel != string(definition.ID) || output.AuthorityValidator != definition.AuthorityValidator {
		t.Fatalf("registryArtifactOutput() authority = %s/%s, want %s/%s", output.AuthorityChannel, output.AuthorityValidator, definition.ID, definition.AuthorityValidator)
	}
	if output.Registry != releasechannel.PyPIRegistryURL || len(output.Packages) != 1 {
		t.Fatalf("registryArtifactOutput() = %#v, want PyPI registry package evidence", output)
	}
	if output.PackageName != packageName || output.PackageVersion != manifest.Version {
		t.Fatalf("registryArtifactOutput() package identity = %s@%s, want %s@%s", output.PackageName, output.PackageVersion, packageName, manifest.Version)
	}
}

func TestRequireCandidatePlatformCompletenessUsesReleasePlatformOwner(t *testing.T) {
	check := func(rows []wheelRecord) error {
		t.Helper()
		root := t.TempDir()
		doc := pythonPackageSet{ArtifactKind: packageKind, SchemaVersion: schemaVersion, PackageName: packageName, PackageVersion: "1.2.3", Packages: rows}
		raw, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "python-packages.json"), raw, 0o600); err != nil {
			t.Fatal(err)
		}
		_, err = readPythonPackageSet(root, "python-packages.json")
		return err
	}
	cases := []struct {
		name   string
		mutate func([]wheelRecord) []wheelRecord
		want   string
	}{
		{
			name: "missing owner platform",
			mutate: func(records []wheelRecord) []wheelRecord {
				return records[:len(records)-1]
			},
			want: "missing wheel for release platform",
		},
		{
			name: "extra unmanaged platform",
			mutate: func(records []wheelRecord) []wheelRecord {
				return append(records, wheelRecord{
					AbiTag:         "none",
					BinarySha256:   "binary-extra",
					Filename:       "agentic_proofkit-1.2.3-py3-none-freebsd_13_0_x86_64.whl",
					Name:           "agentic-proofkit",
					PlatformSuffix: "freebsd-x64",
					PlatformTag:    "freebsd_13_0_x86_64",
					PythonTag:      "py3",
					Sha256:         "wheel-extra",
					Version:        "1.2.3",
					WheelTag:       "py3-none-freebsd_13_0_x86_64",
				})
			},
			want: "unmanaged release platform suffixes",
		},
		{
			name: "wrong platform tag",
			mutate: func(records []wheelRecord) []wheelRecord {
				records[0].PlatformTag = releaseplatform.Targets()[1].PlatformTag
				return records
			},
			want: "does not match release platform owner",
		},
	}
	for _, item := range cases {
		t.Run(item.name, func(t *testing.T) {
			records := item.mutate(completeReleasePlatformCandidates())

			err := check(records)
			if err == nil || !strings.Contains(err.Error(), item.want) {
				t.Fatalf("readPythonPackageSet() error=%v, want %q", err, item.want)
			}
		})
	}
	if err := check(completeReleasePlatformCandidates()); err != nil {
		t.Fatalf("readPythonPackageSet() error=%v, want complete release platform set", err)
	}
}

func TestPyPIRegistryReadersRejectAmbiguousJSON(t *testing.T) {
	cases := []struct {
		name    string
		content string
		read    func(string) error
		want    string
	}{
		{
			name:    "package manifest duplicate key",
			content: `{"name":"agentic-proofkit","name":"other","version":"1.2.3"}`,
			read: func(path string) error {
				_, err := readPackageJSON(filepath.Dir(path), filepath.Base(path))
				return err
			},
			want: "duplicate object key",
		},
		{
			name:    "python package set trailing value",
			content: `{"artifactKind":"proofkit.python-package-set.v1","schemaVersion":1,"packageName":"agentic-proofkit","packageVersion":"1.2.3","packages":[]} false`,
			read: func(path string) error {
				_, err := readPythonPackageSet(filepath.Dir(path), filepath.Base(path))
				return err
			},
			want: "multiple JSON values",
		},
	}
	for _, item := range cases {
		t.Run(item.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "input.json")
			if err := os.WriteFile(path, []byte(item.content), 0o600); err != nil {
				t.Fatalf("write input: %v", err)
			}
			err := item.read(path)
			if err == nil || !strings.Contains(err.Error(), item.want) {
				t.Fatalf("reader error = %v, want %q", err, item.want)
			}
		})
	}
}

func completeReleasePlatformCandidates() []wheelRecord {
	records := []wheelRecord{}
	for index, target := range releaseplatform.Targets() {
		records = append(records, wheelRecordForTarget(target, "1.2.3", "wheel-"+string(rune('a'+index))))
	}
	return records
}

func wheelRecordForTarget(target releaseplatform.Target, version string, sha string) wheelRecord {
	return wheelRecord{
		AbiTag:         "none",
		BinarySha256:   "binary",
		Filename:       "agentic_proofkit-" + version + "-" + target.WheelTag + ".whl",
		Name:           "agentic-proofkit",
		PlatformSuffix: target.PlatformSuffix,
		PlatformTag:    target.PlatformTag,
		PythonTag:      "py3",
		Sha256:         sha,
		Version:        version,
		WheelTag:       target.WheelTag,
	}
}

func matchingCandidateAndRegistry() (pythonPackageSet, pypiResponse) {
	candidates := pythonPackageSet{
		PackageName:    "agentic-proofkit",
		PackageVersion: "1.2.3",
		Packages: []wheelRecord{
			{
				AbiTag:         "none",
				BinarySha256:   "binary",
				Filename:       "agentic_proofkit-1.2.3-py3-none-manylinux_2_17_x86_64.whl",
				Name:           "agentic-proofkit",
				PlatformSuffix: "linux-x64",
				PlatformTag:    "manylinux_2_17_x86_64",
				PythonTag:      "py3",
				Sha256:         "wheel",
				Version:        "1.2.3",
				WheelTag:       "py3-none-manylinux_2_17_x86_64",
			},
		},
	}
	registry := pypiResponse{}
	registry.Info.Name = "agentic-proofkit"
	registry.Info.Version = "1.2.3"
	registry.URLs = []pypiFile{
		{
			Filename:      "agentic_proofkit-1.2.3-py3-none-manylinux_2_17_x86_64.whl",
			PackageType:   "bdist_wheel",
			PythonVersion: "py3",
			URL:           "https://files.pythonhosted.org/packages/example.whl",
			Yanked:        new(false),
		},
	}
	registry.URLs[0].Digests.SHA256 = "wheel"
	return candidates, registry
}
