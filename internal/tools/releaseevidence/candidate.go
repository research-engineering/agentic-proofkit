package releaseevidence

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/research-engineering/agentic-proofkit/internal/kernel/admission"
	"github.com/research-engineering/agentic-proofkit/internal/kernel/releaseplatform"
	"github.com/research-engineering/agentic-proofkit/internal/tools/artifactfile"
)

// NPMTarballName binds a local archive basename to its package coordinates.
func NPMTarballName(name, version string) (string, bool) {
	filename := strings.Replace(strings.TrimPrefix(name, "@"), "/", "-", 1) + "-" + version + ".tgz"
	if name == "" || version == "" || filepath.Base(filename) != filename || filepath.Clean(filename) != filename || !filepath.IsLocal(filename) {
		return "", false
	}
	return filename, true
}

type CandidateSet struct {
	ArtifactKind   string  `json:"artifactKind"`
	PackageName    string  `json:"packageName"`
	PackageVersion string  `json:"packageVersion"`
	Packages       []Wheel `json:"packages"`
	SchemaVersion  int     `json:"schemaVersion"`
}

// ReadCandidateSet admits the local release matrix before manifest generation,
// registry lookup and closeout. Archive bytes are checked by the respective owners.
func ReadCandidateSet(root, path string) (CandidateSet, error) {
	const limit = 16 << 20
	content, err := artifactfile.ReadBounded(root, path, limit)
	if err != nil {
		return CandidateSet{}, err
	}
	// Capture presence before decoding as strings can collapse null or ""
	// into an absent registry-only field.
	type localRow struct {
		Wheel
		PackageType json.RawMessage `json:"packageType"`
		URL         json.RawMessage `json:"url"`
	}
	type wire struct {
		CandidateSet
		Packages []localRow `json:"packages"`
	}
	raw, err := admission.DecodeTypedJSON[wire](bytes.NewReader(content), limit)
	if err != nil {
		return CandidateSet{}, fmt.Errorf("decode %s: %w", path, err)
	}
	out := raw.CandidateSet
	if out.ArtifactKind != "proofkit.python-package-set.v1" || out.SchemaVersion != 1 {
		return CandidateSet{}, fmt.Errorf("%s has unexpected artifact kind or schema version", path)
	}
	if out.PackageName == "" || out.PackageVersion == "" || len(raw.Packages) == 0 {
		return CandidateSet{}, fmt.Errorf("%s must include package identity and wheels", path)
	}
	remaining := releaseplatform.PlatformSuffixSet()
	for _, row := range raw.Packages {
		if row.URL != nil || row.PackageType != nil {
			return CandidateSet{}, fmt.Errorf("%s local wheel must omit registry-only url and packageType", path)
		}
		if err := ValidateWheelIdentity(row.Wheel, out.PackageName, out.PackageVersion); err != nil {
			return CandidateSet{}, fmt.Errorf("candidate package set %w", err)
		}
		if _, ok := remaining[row.PlatformSuffix]; !ok {
			return CandidateSet{}, fmt.Errorf("candidate package set contains duplicate platform suffix %s", row.PlatformSuffix)
		}
		delete(remaining, row.PlatformSuffix)
		out.Packages = append(out.Packages, row.Wheel)
	}
	for _, suffix := range releaseplatform.PlatformSuffixes() {
		if _, missing := remaining[suffix]; missing {
			return CandidateSet{}, fmt.Errorf("candidate package set is missing wheel for release platform %s", suffix)
		}
	}
	return out, nil
}

// ValidateWheelIdentity checks the coordinates common to local and registry
// rows. Only the release-platform owner defines the tag for each suffix.
func ValidateWheelIdentity(record Wheel, name, version string) error {
	if record.Name == "" || record.Version == "" || record.Sha256 == "" || record.BinarySha256 == "" {
		return fmt.Errorf("contains incomplete wheel evidence")
	}
	if record.Name != name || record.Version != version {
		return fmt.Errorf("wheel does not match package identity")
	}
	target, ok := releaseplatform.TargetByPlatformSuffix(record.PlatformSuffix)
	if !ok {
		return fmt.Errorf("contains unmanaged release platform suffixes")
	}
	filename := strings.ReplaceAll(name, "-", "_") + "-" + version + "-" + target.WheelTag + ".whl"
	if record.PlatformTag != target.PlatformTag || record.WheelTag != target.WheelTag ||
		record.PythonTag+"-"+record.AbiTag+"-"+record.PlatformTag != target.WheelTag || record.Filename != filename {
		return fmt.Errorf("wheel metadata for %s does not match release platform owner", target.PlatformSuffix)
	}
	return nil
}
