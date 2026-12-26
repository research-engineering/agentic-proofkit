package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/research-engineering/agentic-proofkit/internal/kernel/releasechannel"
	"github.com/research-engineering/agentic-proofkit/internal/kernel/trustedpublisher"
	"github.com/research-engineering/agentic-proofkit/internal/tools/artifactfile"
	"github.com/research-engineering/agentic-proofkit/internal/tools/releasechange"
)

type archiveAttempt struct {
	ArtifactKind          string          `json:"artifactKind"`
	SchemaVersion         int             `json:"schemaVersion"`
	ArchiveMode           string          `json:"archiveMode"`
	ArchiveManifestSHA256 string          `json:"archiveManifestSha256"`
	RunID                 string          `json:"runId"`
	RunAttempt            string          `json:"runAttempt"`
	Manifest              releaseManifest `json:"manifest"`
}

func metadataJSON(record any) ([]byte, error) {
	content, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(content, '\n'), nil
}

func metadataChecksumFile(manifest, notes []byte) []byte {
	return fmt.Appendf(nil, "%x  release-manifest.json\n%x  release-notes.md\n", sha256.Sum256(manifest), sha256.Sum256(notes))
}

type projectChannels func(string, string) ([]channelEvidence, error)

// Archive selection applies only to final workflow metadata. Never treat a
// downloaded release as registry evidence for the current attempt.
func recordArchiveAttempt(root, mode string, current releaseManifest, notes []byte, registry *npmRegistrySet, channelsFor projectChannels) (releaseManifest, error) {
	attempt := archiveAttempt{
		ArtifactKind: "proofkit.release-attempt.v1", SchemaVersion: 1,
		ArchiveMode: mode, RunID: os.Getenv("GITHUB_RUN_ID"), RunAttempt: os.Getenv("GITHUB_RUN_ATTEMPT"),
		Manifest: current,
	}
	if registry == nil || current.RegistryInstallEvidence == nil ||
		current.Source.GitCommit == "" || current.Source.GitRef != "v"+current.Package.Version ||
		attempt.RunID == "" || attempt.RunAttempt == "" ||
		(current.Workflow.EventName != "push" && current.Workflow.EventName != "workflow_dispatch") {
		return releaseManifest{}, fmt.Errorf("final release metadata requires tag, commit, run, and npm registry install evidence")
	}
	archive := current
	if mode == "existing" {
		var err error
		archive, err = admitOriginalManifest(root, current, notes, *registry, channelsFor)
		if err != nil {
			return releaseManifest{}, err
		}
	}
	manifest, err := metadataJSON(archive)
	if err != nil {
		return releaseManifest{}, err
	}
	attempt.ArchiveManifestSHA256 = fmt.Sprintf("%x", sha256.Sum256(manifest))
	data, err := metadataJSON(attempt)
	if err != nil {
		return releaseManifest{}, err
	}
	if err := artifactfile.WriteAtomic(root, "artifacts/release/attempt-manifest.json", data, 0o600); err != nil {
		return releaseManifest{}, fmt.Errorf("write release attempt: %w", err)
	}
	return archive, nil
}

// A published archive freezes the registry set. Check the original manifest
// and its notes projection before either publisher may change a registry.
func checkArchiveChannels(root string, pypiEnabled bool) error {
	mode, err := artifactfile.ReadBounded(root, "artifacts/original/archive-mode", 64)
	if err != nil {
		return err
	}
	switch string(mode) {
	case "--new-archive\n":
		return nil
	case "--existing-archive\n":
	default:
		return fmt.Errorf("unknown release archive selection")
	}
	pkg, err := readPackageJSON(root, "package.json")
	if err != nil {
		return err
	}
	change, err := releasechange.ReadFrom(root, releasechange.RecordPath)
	if err != nil {
		return err
	}
	if err := releasechange.RequireVersion(change, pkg.Version); err != nil {
		return err
	}
	notes := releasechange.RenderMarkdown(change, pkg.Name, pythonPackageName, pypiEnabled)
	_, original, err := readCheckedArchive(root, []byte(notes))
	if err != nil {
		return err
	}
	if original.ArtifactKind != artifactKind || original.SchemaVersion != schemaVersion ||
		original.Package.Name != pkg.Name || original.Package.Version != pkg.Version ||
		original.Source.GitCommit == "" || original.Source.GitCommit != os.Getenv("GITHUB_SHA") ||
		original.Source.GitRef != "v"+pkg.Version || original.Source.GitRef != os.Getenv("GITHUB_REF_NAME") {
		return fmt.Errorf("original release does not match the candidate tag, commit and package")
	}
	expected := map[string]string{
		string(releasechannel.RegistryRelease):      "published",
		string(releasechannel.PyPIRegistryRelease):  "planned",
		string(releasechannel.PythonWheelCandidate): "candidate",
		string(releasechannel.GitHubReleaseArchive): "candidate",
	}
	if pypiEnabled {
		expected[string(releasechannel.PyPIRegistryRelease)] = "published"
	}
	for _, channel := range original.Channels {
		if status, ok := expected[channel.AuthorityChannel]; !ok || channel.Status != status {
			return fmt.Errorf("original release channel set does not match the requested publication")
		}
		delete(expected, channel.AuthorityChannel)
	}
	if len(expected) != 0 {
		return fmt.Errorf("original release channel set is incomplete")
	}
	return nil
}

func readCheckedArchive(root string, notes []byte) ([]byte, releaseManifest, error) {
	const path = "artifacts/original/release-manifest.json"
	original, err := artifactfile.ReadBounded(root, path, maxEvidenceBytes)
	if err != nil {
		return nil, releaseManifest{}, err
	}
	want := metadataChecksumFile(original, notes)
	sums, err := artifactfile.ReadBounded(root, "artifacts/original/metadata-checksums.sha256", int64(len(want)))
	if err != nil || !bytes.Equal(sums, want) {
		return nil, releaseManifest{}, fmt.Errorf("original release metadata checksums do not match manifest and current notes")
	}
	history, err := decodeAdmittedJSON[releaseManifest](original, path)
	if err != nil {
		return nil, releaseManifest{}, err
	}
	return original, history, nil
}

// Rebuild the original projection from the current admitted artifact snapshot.
// Only the trigger, publication modes and the original signature-audit receipt
// belong to the historical attempt. Recompute mode-dependent fields including
// the exact publisher tuple and registry-set digest. Compare the entire original
// encoding so even an extra member or a different channel order is rejected.
func admitOriginalManifest(root string, current releaseManifest, notes []byte, registry npmRegistrySet, channelsFor projectChannels) (releaseManifest, error) {
	original, history, err := readCheckedArchive(root, notes)
	if err != nil {
		return releaseManifest{}, err
	}
	if (history.Workflow.EventName != "push" && history.Workflow.EventName != "workflow_dispatch") || history.RegistryInstallEvidence == nil {
		return releaseManifest{}, fmt.Errorf("original release lacks a publish trigger or install evidence")
	}
	var npmMode, pypiMode string
	for _, channel := range history.Channels {
		switch channel.AuthorityChannel {
		case string(releasechannel.RegistryRelease):
			npmMode = channel.PublicationMode
		case string(releasechannel.PyPIRegistryRelease):
			pypiMode = channel.PublicationMode
		}
	}
	for _, channel := range current.Channels {
		if channel.Status != "published" {
			continue
		}
		originalMode := npmMode
		if channel.AuthorityChannel == string(releasechannel.PyPIRegistryRelease) {
			originalMode = pypiMode
		}
		// Historical publisher attribution is reconstructed below. The replay
		// itself can only verify bytes that already exist in every registry.
		if originalMode == "" || channel.PublicationMode != trustedpublisher.ExistingByteMatch {
			return releaseManifest{}, fmt.Errorf("archive replay requires an original channel and current existing_byte_match")
		}
	}
	expected := current
	expected.Workflow.EventName = history.Workflow.EventName
	expected.Channels, err = channelsFor(npmMode, pypiMode)
	if err != nil {
		return releaseManifest{}, err
	}
	registry.PublicationMode = npmMode
	source, ok := releasechannel.NPMRegistryEvidenceSource(npmMode)
	if !ok {
		return releaseManifest{}, fmt.Errorf("original release has invalid npm publication mode")
	}
	registry.Source = source
	encodedRegistry, err := metadataJSON(registry)
	if err != nil {
		return releaseManifest{}, err
	}
	install := *current.RegistryInstallEvidence
	install.PublishedArtifactSetSha256 = fmt.Sprintf("%x", sha256.Sum256(encodedRegistry))
	audit := history.RegistryInstallEvidence.AuditSignaturesSha256
	if decoded, err := hex.DecodeString(audit); err != nil || len(decoded) != sha256.Size || audit != strings.ToLower(audit) {
		return releaseManifest{}, fmt.Errorf("original release has invalid signature audit digest")
	}
	install.AuditSignaturesSha256 = audit
	expected.RegistryInstallEvidence = &install
	encoded, err := metadataJSON(expected)
	if err != nil {
		return releaseManifest{}, err
	}
	if !bytes.Equal(original, encoded) {
		return releaseManifest{}, fmt.Errorf("original release manifest does not match the admitted archive projection")
	}
	return expected, nil
}
