package releaseevidence

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/research-engineering/agentic-proofkit/internal/tools/artifactfile"
)

type NPMInstall struct {
	Kind                       string `json:"kind"`
	AuditSignaturesSha256      string `json:"auditSignaturesSha256,omitempty"`
	AdapterSourceReportSha256  string `json:"adapterSourceReportSha256,omitempty"`
	FailedReportSha256         string `json:"failedReportSha256,omitempty"`
	HelpOutputSha256           string `json:"helpOutputSha256,omitempty"`
	PackageLockSha256          string `json:"packageLockSha256,omitempty"`
	PublishedArtifactSetSha256 string `json:"publishedArtifactSetSha256,omitempty"`
	SuccessReportSha256        string `json:"successReportSha256,omitempty"`
}

type installDocument struct {
	name   string
	digest *string
}

func (r *NPMInstall) documents() []installDocument {
	return []installDocument{
		{"audit-signatures.txt", &r.AuditSignaturesSha256},
		{"root-install-help.txt", &r.HelpOutputSha256},
		{"root-install-json-adapter-source.json", &r.AdapterSourceReportSha256},
		{"root-install-json-failed.json", &r.FailedReportSha256},
		{"root-install-json-success.json", &r.SuccessReportSha256},
		{"root-install-package-lock.json", &r.PackageLockSha256},
	}
}

func NPMInstallPaths(dir string) []string {
	var paths []string
	for _, item := range new(NPMInstall).documents() {
		paths = append(paths, filepath.ToSlash(filepath.Join(dir, item.name)))
	}
	return paths
}

// ReadNPMInstall binds exactly one complete installation to the registry set
// already admitted by the caller. A candidate has neither the set nor any of
// the six files. Digests do not establish that the recorded commands ran.
func ReadNPMInstall(root, dir, artifactSetDigest string) (*NPMInstall, error) {
	result := NPMInstall{Kind: "root-only-npm-install", PublishedArtifactSetSha256: artifactSetDigest}
	var missing []string
	files := result.documents()
	if artifactSetDigest == "" {
		missing = append(missing, "published-registry-artifact-set.json")
	}
	for _, item := range files {
		content, err := artifactfile.ReadBounded(root, filepath.Join(dir, item.name), 16<<20)
		if errors.Is(err, artifactfile.ErrMissing) {
			missing = append(missing, item.name)
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("read registry install evidence %s: %w", item.name, err)
		}
		*item.digest = fmt.Sprintf("%x", sha256.Sum256(content))
	}
	if len(missing) == len(files)+1 {
		return nil, nil
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("registry install evidence is partial; missing file(s): %s", strings.Join(missing, ", "))
	}
	return &result, nil
}
