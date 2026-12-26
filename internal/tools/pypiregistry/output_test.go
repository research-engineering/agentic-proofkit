package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/research-engineering/agentic-proofkit/internal/kernel/releaseplatform"
	"github.com/research-engineering/agentic-proofkit/internal/tools/releaseevidence"
)

type registryOutputTransport func(*http.Request) (*http.Response, error)

func (transport registryOutputTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return transport(request)
}

func prepareRegistryOutput(t *testing.T) (pythonPackageSet, pypiResponse) {
	t.Helper()
	t.Chdir(t.TempDir())
	candidates := pythonPackageSet{ArtifactKind: packageKind, SchemaVersion: schemaVersion, PackageName: packageName, PackageVersion: "1.2.3"}
	registry := pypiResponse{}
	registry.Info.Name = packageName
	registry.Info.Version = candidates.PackageVersion
	for _, target := range releaseplatform.Targets() {
		candidate := wheelRecordForTarget(target, candidates.PackageVersion, "wheel")
		candidates.Packages = append(candidates.Packages, candidate)
		file := pypiFile{Filename: candidate.Filename, PackageType: "bdist_wheel", PythonVersion: "py3", URL: "https://files.pythonhosted.org/packages/" + candidate.Filename, Yanked: new(false)}
		file.Digests.SHA256 = candidate.Sha256
		registry.URLs = append(registry.URLs, file)
	}
	writeFixture := func(path string, value any) {
		t.Helper()
		content, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeFixture("package.json", packageJSON{Name: "@research-engineering/agentic-proofkit", Version: candidates.PackageVersion})
	writeFixture("artifacts/pypi/python-packages.json", candidates)
	return candidates, registry
}

func mockRegistryOutput(t *testing.T, body any) *int {
	t.Helper()
	wire, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	priorTransport := http.DefaultTransport
	requests := 0
	http.DefaultTransport = registryOutputTransport(func(request *http.Request) (*http.Response, error) {
		if request.Method != http.MethodGet || request.URL.String() != "https://pypi.org/pypi/agentic-proofkit/1.2.3/json" {
			t.Fatalf("unexpected registry request: %s %s", request.Method, request.URL)
		}
		requests++
		return &http.Response{StatusCode: http.StatusOK, Status: "200 OK", Body: io.NopCloser(bytes.NewReader(wire)), Header: make(http.Header)}, nil
	})
	t.Cleanup(func() { http.DefaultTransport = priorTransport })
	return &requests
}

func TestCaptureRequiresWheelURLBeforeManifestAdmission(t *testing.T) {
	for _, kind := range []string{"valid", "absent", "null", "empty", "blank"} {
		t.Run(kind, func(t *testing.T) {
			candidates, registry := prepareRegistryOutput(t)
			files := make([]map[string]any, len(registry.URLs))
			for i, file := range registry.URLs {
				files[i] = map[string]any{"filename": file.Filename, "digests": file.Digests, "packagetype": file.PackageType,
					"python_version": file.PythonVersion, "url": file.URL, "yanked": false}
			}
			switch kind {
			case "absent":
				delete(files[0], "url")
			case "null":
				files[0]["url"] = nil
			case "empty":
				files[0]["url"] = ""
			case "blank":
				files[0]["url"] = " \t "
			}
			requests := mockRegistryOutput(t, map[string]any{"info": registry.Info, "urls": files})
			const path = "artifacts/pypi-registry/pypi-release.json"
			err := run()
			if *requests != 1 {
				t.Fatalf("capture made %d requests", *requests)
			}
			if kind != "valid" {
				if err == nil || !strings.Contains(err.Error(), "URL") {
					t.Fatalf("expected a missing URL error, got %v", err)
				}
				if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("invalid capture wrote evidence: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			// Feed the actual saved bytes to the release manifest's registry reader.
			set, err := releaseevidence.ReadPyPI(".", path)
			if err != nil || set == nil || len(set.Packages) != len(candidates.Packages) {
				t.Fatalf("manifest rejected capture: %v", err)
			}
			for _, wheel := range set.Packages {
				if wheel.URL != "https://files.pythonhosted.org/packages/"+wheel.Filename {
					t.Fatalf("registry URL changed for %s", wheel.Filename)
				}
			}
		})
	}
}

func TestCaptureAndReadRejectContradictoryWheelIdentity(t *testing.T) {
	for _, edit := range []string{"name", "version", "ABI", "swapped platforms"} {
		t.Run(edit, func(t *testing.T) {
			candidates, registry := prepareRegistryOutput(t)
			for i := range candidates.Packages {
				wheel := &candidates.Packages[i]
				wheel.Sha256 = strings.Repeat(string(rune('a'+i)), 64)
				wheel.BinarySha256 = strings.Repeat(string(rune('1'+i)), 64)
				registry.URLs[i].Digests.SHA256 = wheel.Sha256
			}
			requests := mockRegistryOutput(t, registry)
			const local = "artifacts/pypi/python-packages.json"
			const output = "artifacts/pypi-registry/pypi-release.json"
			if err := writeJSON(local, candidates); err != nil {
				t.Fatal(err)
			}
			if err := run(); err != nil {
				t.Fatal(err)
			}
			set, err := releaseevidence.ReadPyPI(".", output)
			if err != nil || set == nil || len(set.Packages) != len(candidates.Packages) {
				t.Fatalf("valid capture unreadable: %v", err)
			}
			change := func(rows []releaseevidence.Wheel) {
				first, second := &rows[0], &rows[1]
				switch edit {
				case "name":
					first.Name = "different"
				case "version":
					first.Version = "1.2.2"
				case "ABI":
					first.AbiTag = "cp312"
				case "swapped platforms":
					first.PlatformSuffix, second.PlatformSuffix = second.PlatformSuffix, first.PlatformSuffix
					first.PlatformTag, second.PlatformTag = second.PlatformTag, first.PlatformTag
					first.WheelTag, second.WheelTag = second.WheelTag, first.WheelTag
				}
			}
			change(candidates.Packages)
			if err := writeJSON(local, candidates); err != nil {
				t.Fatal(err)
			}
			if err := run(); err == nil || *requests != 1 {
				t.Fatalf("invalid input reached registry lookup: requests=%d error=%v", *requests, err)
			}
			retained, err := releaseevidence.ReadPyPI(".", output)
			if err != nil || retained == nil || !slices.Equal(retained.Packages, set.Packages) {
				t.Fatalf("failed capture changed registry evidence: %v", err)
			}
			change(set.Packages)
			if err := writeJSON(output, set); err != nil {
				t.Fatal(err)
			}
			if _, err := releaseevidence.ReadPyPI(".", output); err == nil {
				t.Fatal("inconsistent retained registry evidence admitted")
			}
		})
	}
}

func TestRunConfinesRegistryOutput(t *testing.T) {
	candidates, registry := prepareRegistryOutput(t)
	requests := mockRegistryOutput(t, registry)
	if err := run(); err != nil {
		t.Fatalf("ordinary registry output: %v", err)
	}
	const output = "artifacts/pypi-registry/pypi-release.json"
	expectedEvidence, err := compareRegistryFiles(candidates, registry)
	if err != nil {
		t.Fatal(err)
	}
	expected, err := json.MarshalIndent(registryArtifactOutput(candidates.PackageVersion, expectedEvidence), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	expected = append(expected, '\n')
	readOutput := func() {
		t.Helper()
		content, err := os.ReadFile(output)
		if err != nil || !bytes.Equal(content, expected) {
			t.Fatalf("registry output bytes differ: %v", err)
		}
		info, err := os.Lstat(output)
		if err != nil || info.Mode() != 0o600 {
			t.Fatalf("registry output must be regular owner-only file: %v, %v", info, err)
		}
	}
	readOutput()
	sentinel := filepath.Join(t.TempDir(), "outside-sentinel")
	original := []byte("unchanged outside sentinel\n")
	if err := os.WriteFile(sentinel, original, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(output); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(sentinel, output); err != nil {
		t.Fatal(err)
	}
	if err := run(); err == nil {
		t.Fatal("registry writer accepted symlink output")
	}
	actual, err := os.ReadFile(sentinel)
	if err != nil || !bytes.Equal(actual, original) {
		t.Fatalf("outside sentinel changed: %v", err)
	}
	if err := os.Remove(output); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(sentinel, output); err != nil {
		t.Fatal(err)
	}
	if err := run(); err != nil {
		t.Fatalf("replace hardlinked registry output: %v", err)
	}
	actual, err = os.ReadFile(sentinel)
	if err != nil || !bytes.Equal(actual, original) {
		t.Fatalf("hardlink peer changed: %v", err)
	}
	readOutput()
	if *requests != 3 {
		t.Fatalf("registry request count = %d, want 3", *requests)
	}
}
