package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"github.com/research-engineering/agentic-proofkit/internal/kernel/admission"
	"github.com/research-engineering/agentic-proofkit/internal/kernel/releasechannel"
	"github.com/research-engineering/agentic-proofkit/internal/kernel/trustedpublisher"
	"github.com/research-engineering/agentic-proofkit/internal/tools/artifactfile"
	"github.com/research-engineering/agentic-proofkit/internal/tools/releasechange"
	"github.com/research-engineering/agentic-proofkit/internal/tools/releaseevidence"
)

type releaseManifestEvidence struct {
	record  releaseManifest
	content []byte
	sha256  string
}

func readReleaseJSON[T any](root, path string) (T, []byte, error) {
	content, err := artifactfile.ReadBounded(root, path, maxRetainedRecordBytes)
	if err != nil {
		var zero T
		return zero, nil, err
	}
	record, err := admission.DecodeTypedJSON[T](bytes.NewReader(content), maxRetainedRecordBytes)
	return record, content, err
}

func readReleaseManifest(root string) releaseManifestEvidence {
	record, content, err := readReleaseJSON[releaseManifest](root, "artifacts/release/release-manifest.json")
	if err != nil {
		return releaseManifestEvidence{}
	}
	return releaseManifestEvidence{record: record, content: content, sha256: fmt.Sprintf("%x", sha256.Sum256(content))}
}

// A retained attempt owns the registry and signature audit for that run.
// The public manifest continues to own the archive and metadata checksums.
func (evidence releaseManifestEvidence) currentAttempt(root string, pkg packageJSON) (releaseManifest, bool) {
	type attemptRecord struct {
		ArtifactKind  string          `json:"artifactKind"`
		SchemaVersion int             `json:"schemaVersion"`
		ArchiveMode   string          `json:"archiveMode"`
		ArchiveDigest string          `json:"archiveManifestSha256"`
		RunID         string          `json:"runId"`
		RunAttempt    string          `json:"runAttempt"`
		Manifest      json.RawMessage `json:"manifest"`
	}
	attempt, _, err := readReleaseJSON[attemptRecord](root, "artifacts/release/attempt-manifest.json")
	if errors.Is(err, artifactfile.ErrMissing) {
		return evidence.record, true
	}
	if err != nil || attempt.ArtifactKind != "proofkit.release-attempt.v1" || attempt.SchemaVersion != 1 ||
		attempt.ArchiveDigest != evidence.sha256 || strings.TrimSpace(attempt.RunID) == "" || strings.TrimSpace(attempt.RunAttempt) == "" ||
		(attempt.ArchiveMode != "new" && attempt.ArchiveMode != "existing") || !releaseChannelsValid(evidence.record.Channels, pkg) {
		return releaseManifest{}, false
	}
	current, err := admission.DecodeTypedJSON[releaseManifest](bytes.NewReader(attempt.Manifest), maxRetainedRecordBytes)
	if err != nil || current.RegistryInstallEvidence == nil || evidence.record.RegistryInstallEvidence == nil ||
		!isSHA256(evidence.record.RegistryInstallEvidence.AuditSignaturesSha256) {
		return releaseManifest{}, false
	}
	replay := attempt.ArchiveMode == "existing"
	archive, ok := archiveProjection(evidence.content, pkg.Version, replay, false)
	if !ok {
		return releaseManifest{}, false
	}
	observed, ok := archiveProjection(attempt.Manifest, pkg.Version, replay, true)
	return current, ok && reflect.DeepEqual(archive, observed)
}

// Compare complete records, allowing precisely the per-attempt differences
// from archive replay. Both publisher tuples are checked by releaseChannelsValid.
func archiveProjection(content []byte, version string, replay, current bool) (map[string]any, bool) {
	doc, err := admission.DecodeTypedJSON[map[string]any](bytes.NewReader(content), maxRetainedRecordBytes)
	if err != nil {
		return nil, false
	}
	source, _ := doc["source"].(map[string]any)
	workflow, _ := doc["workflow"].(map[string]any)
	commit, _ := source["gitCommit"].(string)
	if commit == "" || source["gitRef"] != "v"+version || (workflow["eventName"] != "push" && workflow["eventName"] != "workflow_dispatch") {
		return nil, false
	}
	if !replay {
		return doc, true
	}
	delete(workflow, "eventName")
	install, _ := doc["registryInstallEvidence"].(map[string]any)
	delete(install, "auditSignaturesSha256")
	delete(install, "publishedArtifactSetSha256")
	rows, _ := doc["channels"].([]any)
	for _, raw := range rows {
		row, _ := raw.(map[string]any)
		if row["status"] != "published" {
			continue
		}
		if current && row["publicationMode"] != trustedpublisher.ExistingByteMatch {
			return nil, false
		}
		if row["publicationMode"] == trustedpublisher.ExistingByteMatch {
			claims, _ := row["nonClaims"].([]any)
			label := "npm"
			if row["authorityChannel"] == string(releasechannel.PyPIRegistryRelease) {
				label = "PyPI"
			}
			if len(claims) < 2 || claims[len(claims)-1] != label+" registry identity proves byte availability, not publisher provenance for this workflow run." {
				return nil, false
			}
			row["nonClaims"] = claims[:len(claims)-1]
		}
		delete(row, "publicationMode")
		delete(row, "trustedPublisher")
		delete(row, "publisherEnvironment")
	}
	return doc, true
}

// Compare the claims backed by this local snapshot. Workflow and toolchain
// descriptions are outside closeout's package and archive byte identity.
func (evidence releaseManifestEvidence) matches(root string, manifest packageJSON, npm npmEvidence, wheels []pythonWheel) (pypiPublished, ok bool) {
	record, ok := evidence.currentAttempt(root, manifest)
	if !ok || evidence.sha256 == "" || record.ArtifactKind != "proofkit.release-manifest.v1" || record.SchemaVersion != 1 ||
		record.Package.Name != manifest.Name || record.Package.Version != manifest.Version ||
		len(record.NonClaims) == 0 || len(record.LocalPackEvidence) != 1 || record.LocalPackEvidence[0] != npm.pack ||
		npm.pack.SHA256 == "" || len(wheels) == 0 || !releaseChannelsValid(record.Channels, manifest) {
		return false, false
	}
	for _, channel := range record.Channels {
		switch channel.AuthorityChannel {
		case releasechannel.RegistryRelease:
			if !record.npmMatches(root, channel, npm.pack, evidence.record) {
				return false, false
			}
		case releasechannel.PythonWheelCandidate:
			if !wheelRowsMatch(channel.Packages, wheels) {
				return false, false
			}
		case releasechannel.PyPIRegistryRelease:
			pypiPublished = channel.Status == "published"
			if !pypiMatches(root, channel, manifest.Version, wheels) {
				return false, false
			}
		case releasechannel.GitHubReleaseArchive:
			if channel.Packages != nil {
				return false, false
			}
		}
	}
	return pypiPublished, true
}

func manifestAssetsMatch(channels []releaseChannel, expected map[string]string) bool {
	for _, channel := range channels {
		if channel.AuthorityChannel != releasechannel.GitHubReleaseArchive && channel.Assets != nil {
			return false
		}
		for _, asset := range channel.Assets {
			if digest, ok := expected[asset.Filename]; !ok || asset.SHA256 != digest {
				return false
			}
			delete(expected, asset.Filename)
		}
	}
	return len(expected) == 0
}

const (
	npmModePath         = "artifacts/registry/npm-publication-mode.txt"
	npmSetPath          = "artifacts/registry/published-registry-artifact-set.json"
	npmRegistryPackPath = "artifacts/registry/npm-pack.json"
	pypiModePath        = "artifacts/pypi-registry/pypi-publication-mode.txt"
	pypiSetPath         = "artifacts/pypi-registry/pypi-release.json"
)

func publicationModeMatches(root, path string, channel releaseChannel) bool {
	data, err := artifactfile.ReadBounded(root, path, 64)
	if channel.Status != "published" {
		return errors.Is(err, artifactfile.ErrMissing)
	}
	return err == nil && matchesChannelString(channel.PublicationMode, strings.TrimSpace(string(data)))
}

func (record releaseManifest) npmMatches(root string, channel releaseChannel, pack manifestPack, archive releaseManifest) bool {
	if !publicationModeMatches(root, npmModePath, channel) {
		return false
	}
	// A registry pack reports SHA-1 and SRI. SHA-256 belongs to the local
	// archive and is always checked there, including after publication.
	if channel.Status == "published" {
		pack.SHA256 = ""
	}
	rows, err := admission.DecodeTypedJSON[[]manifestPack](bytes.NewReader(channel.Packages), maxRetainedRecordBytes)
	if err != nil || len(rows) != 1 || rows[0] != pack {
		return false
	}
	// Retain the canonical npm registry wire order for historical digests.
	type registrySet struct {
		ArtifactKind       string            `json:"artifactKind"`
		AuthorityChannel   releasechannel.ID `json:"authorityChannel"`
		AuthorityValidator string            `json:"authorityValidator"`
		NonClaims          []string          `json:"nonClaims"`
		Packages           []packRecord      `json:"packages"`
		PublicationMode    string            `json:"publicationMode"`
		Registry           string            `json:"registry"`
		SchemaVersion      int               `json:"schemaVersion"`
		Source             string            `json:"source"`
	}
	registry, data, setErr := readReleaseJSON[registrySet](root, npmSetPath)
	packs, _, packErr := readReleaseJSON[[]packRecord](root, npmRegistryPackPath)
	install := record.RegistryInstallEvidence
	var digest string
	if setErr == nil {
		digest = fmt.Sprintf("%x", sha256.Sum256(data))
	}
	observed, err := releaseevidence.ReadNPMInstall(root, "artifacts/registry", digest)
	if err != nil {
		return false
	}
	if channel.Status == "candidate" {
		return install == nil && observed == nil && errors.Is(setErr, artifactfile.ErrMissing) && errors.Is(packErr, artifactfile.ErrMissing)
	}
	if install == nil || observed == nil || *install != *observed {
		return false
	}
	// The archive's publication mode changes the canonical registry-set
	// digest even when the packages themselves are identical.
	for _, original := range archive.Channels {
		if original.AuthorityChannel != releasechannel.RegistryRelease {
			continue
		}
		if archive.RegistryInstallEvidence == nil {
			return false
		}
		if matchesChannelString(original.PublicationMode, registry.PublicationMode) {
			if archive.RegistryInstallEvidence.PublishedArtifactSetSha256 != install.PublishedArtifactSetSha256 {
				return false
			}
			continue
		}
		prior := registry
		if json.Unmarshal(original.PublicationMode, &prior.PublicationMode) != nil {
			return false
		}
		prior.Source, _ = releasechannel.NPMRegistryEvidenceSource(prior.PublicationMode)
		raw, err := json.MarshalIndent(prior, "", "  ")
		if err != nil || archive.RegistryInstallEvidence.PublishedArtifactSetSha256 != fmt.Sprintf("%x", sha256.Sum256(append(raw, '\n'))) {
			return false
		}
	}
	source, known := releasechannel.NPMRegistryEvidenceSource(registry.PublicationMode)
	return setErr == nil && packErr == nil && known &&
		registry.ArtifactKind == "proofkit.published-registry-artifact-set.v1" && registry.SchemaVersion == 1 &&
		registry.AuthorityChannel == channel.AuthorityChannel && registry.AuthorityValidator == channel.AuthorityValidator &&
		registry.Registry == releasechannel.NPMRegistryURL && registry.Source == source && matchesChannelString(channel.PublicationMode, registry.PublicationMode) &&
		len(packs) == 1 && packs[0] == pack.packRecord && slices.Equal(registry.Packages, packs)
}

func pypiMatches(root string, channel releaseChannel, version string, wheels []pythonWheel) bool {
	if !publicationModeMatches(root, pypiModePath, channel) {
		return false
	}
	registry, err := releaseevidence.ReadPyPI(root, pypiSetPath)
	if err != nil {
		return false
	}
	if channel.Status == "planned" {
		return registry == nil && channel.Packages == nil
	}
	if registry == nil || registry.PackageName != pythonPackageName || registry.PackageVersion != version ||
		!wheelRowsMatch(channel.Packages, registry.Packages) {
		return false
	}
	// Registry-only values have been checked against the retained document.
	// Compare all remaining identity fields with the locally verified wheels.
	localRows := slices.Clone(registry.Packages)
	for i := range localRows {
		localRows[i].PackageType = ""
		localRows[i].URL = ""
	}
	return sameWheels(localRows, wheels)
}

func wheelRowsMatch(raw json.RawMessage, wheels []pythonWheel) bool {
	rows, err := admission.DecodeTypedJSON[[]pythonWheel](bytes.NewReader(raw), maxRetainedRecordBytes)
	return err == nil && sameWheels(rows, wheels)
}

func sameWheels(actual, expected []pythonWheel) bool {
	if len(actual) != len(expected) {
		return false
	}
	byName := make(map[string]pythonWheel, len(expected))
	for _, wheel := range expected {
		byName[wheel.Filename] = wheel
	}
	for _, wheel := range actual {
		if want, ok := byName[wheel.Filename]; !ok || want != wheel {
			return false
		}
		delete(byName, wheel.Filename)
	}
	return len(byName) == 0
}

func releaseNotesDigest(root string, manifest packageJSON, pypiPublished bool) string {
	record, err := releasechange.ReadFrom(root, releasechange.RecordPath)
	if err != nil || releasechange.RequireVersion(record, manifest.Version) != nil {
		return ""
	}
	expected := []byte(releasechange.RenderMarkdown(record, manifest.Name, pythonPackageName, pypiPublished))
	content, err := artifactfile.ReadBounded(root, "artifacts/release/release-notes.md", int64(len(expected)))
	if err != nil || !bytes.Equal(content, expected) {
		return ""
	}
	return fmt.Sprintf("%x", sha256.Sum256(content))
}
