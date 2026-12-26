// Package releaseevidence owns archive coordinates and wheel records shared
// by capture, manifest generation and independent local closeout.
package releaseevidence

import (
	"bytes"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/research-engineering/agentic-proofkit/internal/kernel/admission"
	"github.com/research-engineering/agentic-proofkit/internal/kernel/releasechannel"
	"github.com/research-engineering/agentic-proofkit/internal/tools/artifactfile"
)

type PyPISet struct {
	ArtifactKind       string   `json:"artifactKind"`
	AuthorityChannel   string   `json:"authorityChannel"`
	AuthorityValidator string   `json:"authorityValidator"`
	NonClaims          []string `json:"nonClaims"`
	PackageName        string   `json:"packageName"`
	PackageVersion     string   `json:"packageVersion"`
	Packages           []Wheel  `json:"packages"`
	Registry           string   `json:"registry"`
	SchemaVersion      int      `json:"schemaVersion"`
	Source             string   `json:"source"`
}

type Wheel struct {
	AbiTag         string `json:"abiTag"`
	BinarySha256   string `json:"binarySha256"`
	Filename       string `json:"filename"`
	Name           string `json:"name"`
	PackageType    string `json:"packageType,omitempty"`
	PlatformSuffix string `json:"platformSuffix"`
	PlatformTag    string `json:"platformTag"`
	PythonTag      string `json:"pythonTag"`
	Sha256         string `json:"sha256"`
	URL            string `json:"url,omitempty"`
	Version        string `json:"version"`
	WheelTag       string `json:"wheelTag"`
}

// ReadPyPI returns nil only for an absent document. The caller binds the
// admitted registry rows to its own independently verified wheel bytes.
func ReadPyPI(root, path string) (*PyPISet, error) {
	const limit = 16 << 20
	content, err := artifactfile.ReadBounded(root, path, limit)
	if err != nil {
		if errors.Is(err, artifactfile.ErrMissing) {
			return nil, nil
		}
		return nil, err
	}
	out, err := admission.DecodeTypedJSON[PyPISet](bytes.NewReader(content), limit)
	if err != nil {
		return nil, fmt.Errorf("decode %s: %w", path, err)
	}
	if out.ArtifactKind != "proofkit.pypi-registry-artifact-set.v1" || out.SchemaVersion != 1 {
		return nil, fmt.Errorf("%s has unexpected artifact kind or schema version", path)
	}
	if out.Registry == "" || out.PackageName == "" || out.PackageVersion == "" || len(out.Packages) == 0 {
		return nil, fmt.Errorf("%s must include registry, package identity, and packages", path)
	}
	definition := releasechannel.Must(releasechannel.PyPIRegistryRelease)
	if out.AuthorityChannel != string(definition.ID) || out.AuthorityValidator != definition.AuthorityValidator {
		return nil, fmt.Errorf("%s must carry canonical %s authority metadata", path, definition.ID)
	}
	if out.Registry != definition.RegistryURL {
		return nil, fmt.Errorf("%s must carry canonical %s registry URL", path, definition.ID)
	}
	if out.Source != releasechannel.PyPIRegistryEvidenceSource {
		return nil, fmt.Errorf("%s must carry %s source", path, releasechannel.PyPIRegistryEvidenceSource)
	}
	for _, record := range out.Packages {
		if err := ValidatePyPIWheel(path, record, out.PackageName, out.PackageVersion); err != nil {
			return nil, err
		}
	}
	sort.Slice(out.Packages, func(left int, right int) bool {
		return out.Packages[left].Filename < out.Packages[right].Filename
	})
	// Equal counts plus per-record lookup prove set closure only when registry
	// filenames are unique; a repeated wheel must not stand in for a missing one.
	for index := 1; index < len(out.Packages); index++ {
		if out.Packages[index].Filename == out.Packages[index-1].Filename {
			return nil, fmt.Errorf("%s contains duplicate wheel filename %s", path, out.Packages[index].Filename)
		}
	}
	return &out, nil
}

// ValidatePyPIWheel checks the required registry fields both before capture
// commits output and when a manifest consumes that output. The URL is the
// provider's reported value; this check does not fetch or normalize it.
func ValidatePyPIWheel(path string, record Wheel, name, version string) error {
	if strings.TrimSpace(record.URL) == "" {
		return fmt.Errorf("%s must include a non-empty PyPI wheel URL", path)
	}
	if err := ValidateWheelIdentity(record, name, version); err != nil {
		return fmt.Errorf("%s %w", path, err)
	}
	if record.PackageType != "bdist_wheel" {
		return fmt.Errorf("%s package %s must be a PyPI wheel", path, record.Filename)
	}
	return nil
}
