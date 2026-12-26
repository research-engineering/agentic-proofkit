package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/research-engineering/agentic-proofkit/internal/kernel/admission"
	"github.com/research-engineering/agentic-proofkit/internal/kernel/diagnostic"
	"github.com/research-engineering/agentic-proofkit/internal/kernel/releasechannel"
	"github.com/research-engineering/agentic-proofkit/internal/tools/artifactfile"
	"github.com/research-engineering/agentic-proofkit/internal/tools/releaseevidence"
)

const (
	artifactKind  = "proofkit.pypi-registry-artifact-set.v1"
	packageName   = "agentic-proofkit"
	packageKind   = "proofkit.python-package-set.v1"
	pypiRegistry  = releasechannel.PyPIRegistryURL
	schemaVersion = 1

	pypiRegistryAttemptLimit = 24
	pypiRegistryRetryDelay   = 10 * time.Second
	maxPyPIResponseBytes     = 8 << 20
)

var errPyPIResponseTooLarge = errors.New("pypi response exceeds byte limit")

type packageJSON struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type pythonPackageSet = releaseevidence.CandidateSet
type wheelRecord = releaseevidence.Wheel

type pypiResponse struct {
	Info struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"info"`
	URLs []pypiFile `json:"urls"`
}

type pypiFile struct {
	Digests struct {
		SHA256 string `json:"sha256"`
	} `json:"digests"`
	Filename      string `json:"filename"`
	PackageType   string `json:"packagetype"`
	PythonVersion string `json:"python_version"`
	URL           string `json:"url"`
	Yanked        *bool  `json:"yanked"`
}

type pypiHTTPStatusError struct {
	StatusCode int
	Status     string
}

func (err pypiHTTPStatusError) Error() string {
	return fmt.Sprintf("pypi returned %s", err.Status)
}

type pypiMissingWheelError struct {
	Filename string
}

func (err pypiMissingWheelError) Error() string {
	return fmt.Sprintf("pypi release is missing wheel %s", err.Filename)
}

type registryArtifactSet struct {
	ArtifactKind       string                  `json:"artifactKind"`
	AuthorityChannel   string                  `json:"authorityChannel"`
	AuthorityValidator string                  `json:"authorityValidator"`
	SchemaVersion      int                     `json:"schemaVersion"`
	Registry           string                  `json:"registry"`
	Source             string                  `json:"source"`
	PackageName        string                  `json:"packageName"`
	PackageVersion     string                  `json:"packageVersion"`
	Packages           []registryWheelEvidence `json:"packages"`
	NonClaims          []string                `json:"nonClaims"`
}

type registryWheelEvidence = releaseevidence.Wheel

func main() {
	if err := run(); err != nil {
		diagnostic.WriteError(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	manifest, err := readPackageJSON(".", "package.json")
	if err != nil {
		return err
	}
	candidates, err := readPythonPackageSet(".", "artifacts/pypi/python-packages.json")
	if err != nil {
		return err
	}
	if candidates.PackageName != packageName || candidates.PackageVersion != manifest.Version {
		return fmt.Errorf("python package candidates do not match package.json identity")
	}
	evidence, err := fetchPyPIRegistryEvidence(candidates, packageName, manifest.Version, pypiRegistryAttemptLimit, pypiRegistryRetryDelay, fetchPyPIRelease)
	if err != nil {
		return err
	}
	output := registryArtifactOutput(manifest.Version, evidence)
	return writeJSON(filepath.Join("artifacts", "pypi-registry", "pypi-release.json"), output)
}

func registryArtifactOutput(version string, evidence []registryWheelEvidence) registryArtifactSet {
	channel := releasechannel.Must(releasechannel.PyPIRegistryRelease)
	return registryArtifactSet{
		ArtifactKind:       artifactKind,
		AuthorityChannel:   string(channel.ID),
		AuthorityValidator: channel.AuthorityValidator,
		SchemaVersion:      schemaVersion,
		Registry:           pypiRegistry,
		Source:             releasechannel.PyPIRegistryEvidenceSource,
		PackageName:        packageName,
		PackageVersion:     version,
		Packages:           evidence,
		NonClaims: []string{
			"pypi registry identity does not prove consumer installation, consumer rollout, or native execution in every consumer environment.",
			"pypi registry identity does not replace the candidate wheel RECORD and local install smoke proof.",
		},
	}
}

func readPackageJSON(root, path string) (packageJSON, error) {
	out, err := readAdmittedJSON[packageJSON](root, path)
	if err != nil {
		return packageJSON{}, err
	}
	if out.Name == "" || out.Version == "" {
		return packageJSON{}, fmt.Errorf("%s must include package name and version", path)
	}
	return out, nil
}

func readPythonPackageSet(root, path string) (pythonPackageSet, error) {
	return releaseevidence.ReadCandidateSet(root, path)
}

func fetchPyPIRegistryEvidence(candidates pythonPackageSet, name string, version string, attempts int, delay time.Duration, fetch func(string, string) (pypiResponse, error)) ([]registryWheelEvidence, error) {
	if attempts < 1 {
		return nil, fmt.Errorf("pypi registry evidence fetch requires at least one attempt")
	}
	var lastErr error
	for attempt := 1; attempt <= attempts; attempt++ {
		registry, err := fetch(name, version)
		if err == nil {
			evidence, err := compareRegistryFiles(candidates, registry)
			if err == nil {
				return evidence, nil
			}
			if !retryableRegistryEvidenceError(err) {
				return nil, err
			}
			lastErr = err
		} else {
			if !retryablePyPIFetchError(err) {
				return nil, err
			}
			lastErr = err
		}
		if attempt < attempts {
			time.Sleep(delay)
		}
	}
	return nil, fmt.Errorf("fetch complete pypi registry evidence %s@%s: %w", name, version, lastErr)
}

func fetchPyPIRelease(name string, version string) (pypiResponse, error) {
	url := fmt.Sprintf("%s/pypi/%s/%s/json", pypiRegistry, name, version)
	client := http.Client{Timeout: 30 * time.Second}
	response, err := client.Get(url)
	if err != nil {
		return pypiResponse{}, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		return pypiResponse{}, pypiHTTPStatusError{
			StatusCode: response.StatusCode,
			Status:     response.Status,
		}
	}
	out, err := decodePyPIResponse(response.Body)
	if err != nil {
		return pypiResponse{}, err
	}
	return out, nil
}

func decodePyPIResponse(reader io.Reader) (pypiResponse, error) {
	body, err := io.ReadAll(io.LimitReader(reader, maxPyPIResponseBytes+1))
	if err != nil {
		return pypiResponse{}, err
	}
	if len(body) > maxPyPIResponseBytes {
		return pypiResponse{}, errPyPIResponseTooLarge
	}
	return admission.DecodeTypedJSON[pypiResponse](bytes.NewReader(body), maxPyPIResponseBytes)
}

func retryablePyPIFetchError(err error) bool {
	if errors.Is(err, errPyPIResponseTooLarge) {
		return false
	}
	var statusErr pypiHTTPStatusError
	if errors.As(err, &statusErr) {
		return statusErr.StatusCode == http.StatusNotFound || statusErr.StatusCode >= http.StatusInternalServerError
	}
	return true
}

func retryableRegistryEvidenceError(err error) bool {
	var missing pypiMissingWheelError
	return errors.As(err, &missing)
}

func readAdmittedJSON[T any](root, path string) (T, error) {
	var out T
	content, err := artifactfile.ReadBounded(root, path, 16<<20)
	if err != nil {
		return out, err
	}
	value, err := admission.DecodeTypedJSON[T](bytes.NewReader(content), 16<<20)
	if err != nil {
		return out, fmt.Errorf("decode %s: %w", path, err)
	}
	return value, nil
}

func compareRegistryFiles(candidates pythonPackageSet, registry pypiResponse) ([]registryWheelEvidence, error) {
	if registry.Info.Name == "" || registry.Info.Version == "" {
		return nil, fmt.Errorf("pypi response must include release identity")
	}
	if !strings.EqualFold(registry.Info.Name, candidates.PackageName) || registry.Info.Version != candidates.PackageVersion {
		return nil, fmt.Errorf("pypi release identity mismatch")
	}
	filesByName := make(map[string]pypiFile, len(registry.URLs))
	for _, file := range registry.URLs {
		if _, exists := filesByName[file.Filename]; exists {
			return nil, fmt.Errorf("pypi response contains duplicate filename %s", file.Filename)
		}
		filesByName[file.Filename] = file
	}
	expectedFiles := make(map[string]struct{}, len(candidates.Packages))
	for _, candidate := range candidates.Packages {
		if err := releaseevidence.ValidateWheelIdentity(candidate, candidates.PackageName, candidates.PackageVersion); err != nil {
			return nil, fmt.Errorf("candidate package set %w", err)
		}
		if _, exists := expectedFiles[candidate.Filename]; exists {
			return nil, fmt.Errorf("candidate package set contains duplicate filename %s", candidate.Filename)
		}
		expectedFiles[candidate.Filename] = struct{}{}
	}
	for filename := range filesByName {
		if _, ok := expectedFiles[filename]; !ok {
			return nil, fmt.Errorf("pypi release contains unexpected file %s", filename)
		}
	}
	out := make([]registryWheelEvidence, 0, len(candidates.Packages))
	for _, candidate := range candidates.Packages {
		file, ok := filesByName[candidate.Filename]
		if !ok {
			return nil, pypiMissingWheelError{Filename: candidate.Filename}
		}
		if file.PackageType != "bdist_wheel" {
			return nil, fmt.Errorf("pypi file %s has package type %s", file.Filename, file.PackageType)
		}
		if file.Yanked == nil {
			return nil, fmt.Errorf("pypi file %s must include boolean yanked status", file.Filename)
		}
		if *file.Yanked {
			return nil, fmt.Errorf("pypi file %s is yanked", file.Filename)
		}
		if file.PythonVersion != candidate.PythonTag {
			return nil, fmt.Errorf("pypi file %s python tag mismatch: %s", file.Filename, file.PythonVersion)
		}
		if file.Digests.SHA256 != candidate.Sha256 {
			return nil, fmt.Errorf("pypi file %s sha256 mismatch", file.Filename)
		}
		wheel := candidate
		wheel.PackageType, wheel.URL = file.PackageType, file.URL
		if err := releaseevidence.ValidatePyPIWheel("PyPI response", wheel, candidates.PackageName, candidates.PackageVersion); err != nil {
			return nil, err
		}
		out = append(out, wheel)
	}
	sort.Slice(out, func(left int, right int) bool {
		return out[left].Filename < out[right].Filename
	})
	return out, nil
}

func writeJSON(path string, value any) error {
	content, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	return artifactfile.WriteAtomic(".", path, append(content, '\n'), 0o600)
}
