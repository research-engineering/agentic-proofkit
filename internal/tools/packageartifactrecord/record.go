package packageartifactrecord

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/research-engineering/agentic-proofkit/internal/kernel/admission"
	"github.com/research-engineering/agentic-proofkit/internal/kernel/admit"
	"github.com/research-engineering/agentic-proofkit/internal/kernel/rootpath"
	"github.com/research-engineering/agentic-proofkit/internal/kernel/stablejson"
	"github.com/research-engineering/agentic-proofkit/internal/tools/artifactfile"
	"github.com/research-engineering/agentic-proofkit/internal/tools/repositorysnapshot"
)

const (
	CommandID               = "proofkit.package-artifact"
	RecordPath              = "artifacts/proofkit/package-artifact-execution.json"
	SchemaVersion           = 2
	maxRecordBytes          = 1 << 20
	maxReleaseManifestBytes = 8 << 20
)

var (
	commandArgv   = []string{"npm", "run", "package:artifact"}
	executionArgv = []string{"npm", "run", "package:artifact:steps"}
)

var executionEnvironmentKeys = []string{
	"CGO_ENABLED",
	"CI",
	"GITHUB_ACTIONS",
	"GITHUB_REF_PROTECTED",
	"GOARCH",
	"GOFLAGS",
	"GOOS",
	"GOTOOLCHAIN",
	"LANG",
	"LC_ALL",
	"NPM_CONFIG_IGNORE_SCRIPTS",
	"PYTHONDONTWRITEBYTECODE",
	"PYTHONHASHSEED",
	"PYTHONOPTIMIZE",
	"SOURCE_DATE_EPOCH",
	"TZ",
	"npm_config_ignore_scripts",
}

var artifactEvidenceRoots = []string{
	"artifacts/package",
	"artifacts/pypi",
	"artifacts/release",
}

var candidateArtifactResetRoots = []string{
	"artifacts/package",
	"artifacts/pypi",
}

var candidateReleaseOutputPaths = []string{
	"artifacts/release/checksums.sha256",
	"artifacts/release/metadata-checksums.sha256",
	"artifacts/release/release-manifest.json",
	"artifacts/release/release-notes.md",
	"artifacts/release/sbom-subjects.sha256",
	"artifacts/release/sbom.cdx.json",
}

var providerEvidencePaths = []string{
	"artifacts/attestations",
	"artifacts/pypi-registry",
	"artifacts/registry",
	"artifacts/retained-evidence-checksums.sha256",
	"artifacts/release/attempt-manifest.json",
	"artifacts/release/github-release.json",
}

func CanonicalCommandArgv() []string {
	return append([]string(nil), commandArgv...)
}

func CanonicalExecutionArgv() []string {
	return append([]string(nil), executionArgv...)
}

type Record struct {
	Argv                   []string `json:"argv"`
	ArtifactSnapshotDigest string   `json:"artifactSnapshotDigest"`
	CommandID              string   `json:"commandId"`
	EnvironmentDigest      string   `json:"environmentDigest"`
	ExecutionArgv          []string `json:"executionArgv"`
	ExitCode               int      `json:"exitCode"`
	FinishedAt             string   `json:"finishedAt"`
	SchemaVersion          int      `json:"schemaVersion"`
	SourceRevision         string   `json:"sourceRevision"`
	SourceSnapshotDigest   string   `json:"sourceSnapshotDigest"`
	StartedAt              string   `json:"startedAt"`
	Status                 string   `json:"status"`
	ToolchainDigest        string   `json:"toolchainDigest"`
}

type ArtifactEvidence struct {
	FileCount      int
	SnapshotDigest string
}

type ReceiptArtifact struct {
	Kind   string `json:"kind"`
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

func Read(root string) (Record, error) {
	content, err := artifactfile.ReadBounded(root, RecordPath, maxRecordBytes)
	if err != nil {
		return Record{}, err
	}
	raw, err := admission.DecodeJSON(bytes.NewReader(content), maxRecordBytes)
	if err != nil {
		return Record{}, err
	}
	object, ok := raw.(map[string]any)
	if !ok {
		return Record{}, fmt.Errorf("package artifact execution record must be an object")
	}
	fields := []string{"argv", "artifactSnapshotDigest", "commandId", "environmentDigest", "executionArgv", "exitCode", "finishedAt", "schemaVersion", "sourceRevision", "sourceSnapshotDigest", "startedAt", "status", "toolchainDigest"}
	if err := admit.KnownKeys(object, fields, "package artifact execution record"); err != nil {
		return Record{}, err
	}
	// Unmarshal otherwise projects both absent and null scalar fields to their
	// zero values, including the exit code that would admit a successful run.
	for _, field := range fields {
		if object[field] == nil {
			return Record{}, fmt.Errorf("package artifact execution record requires a non-null %s", field)
		}
	}
	for _, field := range []string{"exitCode", "schemaVersion"} {
		if _, err := admit.CanonicalInteger(object[field], "package artifact execution record "+field); err != nil {
			return Record{}, err
		}
	}
	for _, field := range []string{"argv", "executionArgv"} {
		arguments, ok := object[field].([]any)
		if !ok {
			return Record{}, fmt.Errorf("package artifact execution record %s must be an array", field)
		}
		for _, argument := range arguments {
			if _, ok := argument.(string); !ok {
				return Record{}, fmt.Errorf("package artifact execution record %s requires string arguments", field)
			}
		}
	}
	encoded, err := json.Marshal(raw)
	if err != nil {
		return Record{}, err
	}
	var record Record
	if err := json.Unmarshal(encoded, &record); err != nil {
		return Record{}, err
	}
	return record, nil
}

func Write(root string, record Record) error {
	value := map[string]any{
		"argv":                   admit.StringSliceToAny(record.Argv),
		"artifactSnapshotDigest": record.ArtifactSnapshotDigest,
		"commandId":              record.CommandID,
		"environmentDigest":      record.EnvironmentDigest,
		"executionArgv":          admit.StringSliceToAny(record.ExecutionArgv),
		"exitCode":               record.ExitCode,
		"finishedAt":             record.FinishedAt,
		"schemaVersion":          record.SchemaVersion,
		"sourceRevision":         record.SourceRevision,
		"sourceSnapshotDigest":   record.SourceSnapshotDigest,
		"startedAt":              record.StartedAt,
		"status":                 record.Status,
		"toolchainDigest":        record.ToolchainDigest,
	}
	content, err := stablejson.Marshal(value)
	if err != nil {
		return err
	}
	rootFS, err := os.OpenRoot(root)
	if err != nil {
		return fmt.Errorf("open package artifact execution root: %w", err)
	}
	defer rootFS.Close()
	path := filepath.FromSlash(RecordPath)
	directory := filepath.Dir(path)
	if err := rootFS.MkdirAll(directory, 0o755); err != nil {
		return err
	}
	temporary, temporaryPath, err := createRootedTemporary(rootFS, directory)
	if err != nil {
		return err
	}
	defer rootFS.Remove(temporaryPath)
	if _, err := temporary.Write(content); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return rootFS.Rename(temporaryPath, path)
}

func Invalidate(root string) error {
	rootFS, err := os.OpenRoot(root)
	if err != nil {
		return fmt.Errorf("open package artifact execution root: %w", err)
	}
	defer rootFS.Close()
	err = rootFS.Remove(filepath.FromSlash(RecordPath))
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("invalidate package artifact execution record: %w", err)
	}
	return nil
}

func createRootedTemporary(rootFS *os.Root, directory string) (*os.File, string, error) {
	for attempt := 0; attempt < 16; attempt++ {
		var nonce [16]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			return nil, "", fmt.Errorf("create package artifact execution nonce: %w", err)
		}
		path := filepath.Join(directory, ".package-artifact-execution-"+hex.EncodeToString(nonce[:])+".tmp")
		file, err := rootFS.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return nil, "", err
		}
		return file, path, nil
	}
	return nil, "", fmt.Errorf("create package artifact execution temporary file: exhausted collision budget")
}

func PrepareCandidateArtifactOutputs(root string) error {
	rootFS, err := os.OpenRoot(root)
	if err != nil {
		return fmt.Errorf("open artifact repository root: %w", err)
	}
	defer rootFS.Close()

	for _, relativePath := range providerEvidencePaths {
		_, exists, err := artifactPathState(rootFS, relativePath)
		if err != nil {
			return err
		}
		if exists {
			return fmt.Errorf("candidate package artifact execution rejects ambient provider evidence at %s", relativePath)
		}
	}
	if err := admitCandidateReleaseManifest(rootFS); err != nil {
		return err
	}
	if err := admitCandidateReleaseOutputs(rootFS); err != nil {
		return err
	}

	for _, relativeRoot := range candidateArtifactResetRoots {
		path, exists, err := artifactPathState(rootFS, relativeRoot)
		if err != nil {
			return err
		}
		if exists {
			if err := rootFS.RemoveAll(path); err != nil {
				return fmt.Errorf("reset candidate artifact root %s: %w", relativeRoot, err)
			}
		}
	}
	for _, relativePath := range candidateReleaseOutputPaths {
		path, exists, err := artifactPathState(rootFS, relativePath)
		if err != nil {
			return err
		}
		if exists {
			if err := rootFS.Remove(path); err != nil {
				return fmt.Errorf("reset candidate release output %s: %w", relativePath, err)
			}
		}
	}
	releaseRoot := "artifacts/release"
	releasePath, exists, err := artifactPathState(rootFS, releaseRoot)
	if err != nil {
		return err
	}
	if !exists {
		return nil
	}
	return rootFS.Remove(releasePath)
}

func admitCandidateReleaseManifest(rootFS *os.Root) error {
	const relativePath = "artifacts/release/release-manifest.json"
	path, exists, err := artifactPathState(rootFS, relativePath)
	if err != nil || !exists {
		return err
	}
	file, err := rootpath.OpenRegularFile(rootFS, filepath.ToSlash(path))
	if err != nil {
		return err
	}
	defer file.Close()
	raw, err := admission.DecodeJSON(file, maxReleaseManifestBytes)
	if err != nil {
		return fmt.Errorf("candidate package artifact execution cannot classify existing release manifest: %w", err)
	}
	object, ok := raw.(map[string]any)
	if !ok {
		return fmt.Errorf("candidate package artifact execution cannot classify existing release manifest")
	}
	if err := admit.KnownKeys(object, []string{"artifactKind", "channels", "localPackEvidence", "nonClaims", "package", "registryInstallEvidence", "schemaVersion", "source", "toolchain", "workflow"}, "candidate release manifest"); err != nil {
		return fmt.Errorf("candidate package artifact execution cannot classify existing release manifest: %w", err)
	}
	artifactKind, kindOK := object["artifactKind"].(string)
	schemaVersion, versionOK := object["schemaVersion"].(json.Number)
	if !kindOK || artifactKind != "proofkit.release-manifest.v1" || !versionOK || schemaVersion.String() != "1" {
		return fmt.Errorf("candidate package artifact execution cannot classify existing release manifest")
	}
	channels, ok := object["channels"].([]any)
	if !ok || len(channels) == 0 {
		return fmt.Errorf("candidate package artifact execution cannot classify existing release manifest")
	}
	if _, present := object["registryInstallEvidence"]; present {
		return fmt.Errorf("candidate package artifact execution rejects provider-derived release manifest at %s", relativePath)
	}
	for _, value := range channels {
		channel, ok := value.(map[string]any)
		if !ok {
			return fmt.Errorf("candidate package artifact execution cannot classify existing release manifest")
		}
		if err := admit.KnownKeys(channel, []string{"assets", "authorityChannel", "authorityValidator", "kind", "nonClaims", "packages", "publicationMode", "publisherEnvironment", "registry", "role", "status", "trustedPublisher"}, "candidate release manifest channel"); err != nil {
			return fmt.Errorf("candidate package artifact execution cannot classify existing release manifest: %w", err)
		}
		status, ok := channel["status"].(string)
		if !ok || (status != "candidate" && status != "planned" && status != "not_applicable") {
			return fmt.Errorf("candidate package artifact execution rejects provider-derived release manifest at %s", relativePath)
		}
		if _, present := channel["publicationMode"]; present {
			return fmt.Errorf("candidate package artifact execution rejects provider-derived release manifest at %s", relativePath)
		}
		if _, present := channel["trustedPublisher"]; present {
			return fmt.Errorf("candidate package artifact execution rejects provider-derived release manifest at %s", relativePath)
		}
	}
	return nil
}

func admitCandidateReleaseOutputs(rootFS *os.Root) error {
	releaseRoot, exists, err := artifactPathState(rootFS, "artifacts/release")
	if err != nil {
		return err
	}
	if !exists {
		return nil
	}
	directory, err := rootFS.Open(releaseRoot)
	if err != nil {
		return err
	}
	entries, readErr := directory.ReadDir(-1)
	closeErr := directory.Close()
	if readErr != nil {
		return readErr
	}
	if closeErr != nil {
		return closeErr
	}
	allowed := map[string]struct{}{}
	for _, relativePath := range candidateReleaseOutputPaths {
		allowed[filepath.Base(filepath.FromSlash(relativePath))] = struct{}{}
	}
	for _, entry := range entries {
		if _, ok := allowed[entry.Name()]; !ok {
			return fmt.Errorf("candidate package artifact execution rejects unowned release state at artifacts/release")
		}
		if entry.Type()&os.ModeSymlink != 0 || !entry.Type().IsRegular() {
			return fmt.Errorf("candidate release output artifacts/release/%s must be a regular file", entry.Name())
		}
	}
	return nil
}

func artifactPathState(rootFS *os.Root, relativePath string) (string, bool, error) {
	cleanPath := filepath.Clean(filepath.FromSlash(relativePath))
	if cleanPath == "." || !filepath.IsLocal(cleanPath) {
		return "", false, fmt.Errorf("artifact path must stay repository-relative: %s", relativePath)
	}
	parts := strings.Split(cleanPath, string(filepath.Separator))
	current := ""
	for index, part := range parts {
		current = filepath.Join(current, part)
		info, err := rootFS.Lstat(current)
		if os.IsNotExist(err) {
			return filepath.Join(append([]string{current}, parts[index+1:]...)...), false, nil
		}
		if err != nil {
			return "", false, err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "", false, fmt.Errorf("artifact path %s traverses a symlink; symlinks are not admitted", relativePath)
		}
		if index < len(parts)-1 && !info.IsDir() {
			return "", false, fmt.Errorf("artifact path %s traverses a non-directory", relativePath)
		}
	}
	return current, true, nil
}

func ValidateCurrent(root string, record Record) error {
	return ValidateCurrentContext(context.Background(), root, record)
}

func ValidateCurrentContext(ctx context.Context, root string, record Record) error {
	return validateCurrent(ctx, root, record, nil)
}

// CurrentReceiptArtifacts derives the ordered package receipt projection from
// the same bytes as the execution snapshot. Release files belong only to the
// aggregate digest. No partial projection survives a stale or failed run.
func CurrentReceiptArtifacts(ctx context.Context, root string, record Record) ([]ReceiptArtifact, error) {
	var refs []ReceiptArtifact
	var npmReport, pythonReport []byte
	collect := func(path string, content []byte) {
		kind := "artifact"
		switch path {
		case "artifacts/package/npm-pack.json":
			kind, npmReport = "report", content
		case "artifacts/pypi/python-packages.json":
			kind, pythonReport = "report", content
		default:
			if !(filepath.Dir(path) == "artifacts/package" && filepath.Ext(path) == ".tgz" ||
				filepath.Dir(path) == "artifacts/pypi" && filepath.Ext(path) == ".whl") {
				return
			}
		}
		refs = append(refs, ReceiptArtifact{Kind: kind, Path: path, SHA256: fmt.Sprintf("sha256:%x", sha256.Sum256(content))})
	}
	if err := validateCurrent(ctx, root, record, collect); err != nil {
		return nil, err
	}
	if !matchesPackReports(refs, npmReport, pythonReport) {
		return nil, fmt.Errorf("package artifact execution lacks an exact package receipt inventory")
	}
	return refs, nil
}

// Pack reports select the subjects. A file with an archive extension alone
// cannot introduce a subject or substitute for a missing declared archive.
func matchesPackReports(refs []ReceiptArtifact, npmReport, pythonReport []byte) bool {
	type tarball struct {
		Filename string `json:"filename"`
	}
	type wheelSet struct {
		Packages []struct {
			Filename string `json:"filename"`
			SHA256   string `json:"sha256"`
		} `json:"packages"`
	}
	packs, err := admission.DecodeTypedJSON[[]tarball](bytes.NewReader(npmReport), maxReleaseManifestBytes)
	if err != nil || len(packs) != 1 {
		return false
	}
	wheels, err := admission.DecodeTypedJSON[wheelSet](bytes.NewReader(pythonReport), maxReleaseManifestBytes)
	if err != nil || len(wheels.Packages) == 0 {
		return false
	}
	archives := make(map[string]string)
	for _, ref := range refs {
		if ref.Kind == "artifact" {
			archives[ref.Path] = ref.SHA256
		}
	}
	npmPath := "artifacts/package/" + packs[0].Filename
	if _, ok := archives[npmPath]; !ok {
		return false
	}
	delete(archives, npmPath)
	for _, wheel := range wheels.Packages {
		path := "artifacts/pypi/" + wheel.Filename
		if archives[path] != "sha256:"+wheel.SHA256 {
			return false
		}
		delete(archives, path)
	}
	return len(archives) == 0
}

func validateCurrent(ctx context.Context, root string, record Record, collect func(string, []byte)) error {
	if record.SchemaVersion != SchemaVersion || record.CommandID != CommandID || !equalStrings(record.Argv, commandArgv) || !equalStrings(record.ExecutionArgv, executionArgv) {
		return fmt.Errorf("package artifact execution record identity is invalid")
	}
	if record.Status != "passed" || record.ExitCode != 0 || record.StartedAt == "" || record.FinishedAt == "" {
		return fmt.Errorf("package artifact execution record is not a successful execution")
	}
	startedAt, err := time.Parse(time.RFC3339Nano, record.StartedAt)
	if err != nil {
		return fmt.Errorf("package artifact execution record startedAt must be RFC3339")
	}
	finishedAt, err := time.Parse(time.RFC3339Nano, record.FinishedAt)
	if err != nil || finishedAt.Before(startedAt) {
		return fmt.Errorf("package artifact execution record finishedAt must be RFC3339 and not precede startedAt")
	}
	if !isSHA256(record.SourceSnapshotDigest) ||
		!isSHA256(record.ArtifactSnapshotDigest) ||
		!isSHA256(record.EnvironmentDigest) ||
		!isSHA256(record.ToolchainDigest) {
		return fmt.Errorf("package artifact execution record snapshot digests must be lowercase sha256")
	}
	revision, sourceDigest, err := SourceSnapshotContext(ctx, root)
	if err != nil {
		return err
	}
	if revision != record.SourceRevision || sourceDigest != record.SourceSnapshotDigest {
		return fmt.Errorf("package artifact execution record source snapshot is stale")
	}
	artifactEvidence, err := artifactEvidenceSnapshot(root, collect)
	if err != nil {
		return err
	}
	if artifactEvidence.SnapshotDigest != record.ArtifactSnapshotDigest {
		return fmt.Errorf("package artifact execution record artifact snapshot is stale: recorded %s current %s", record.ArtifactSnapshotDigest, artifactEvidence.SnapshotDigest)
	}
	return nil
}

func isSHA256(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, character := range value {
		if (character < '0' || character > '9') && (character < 'a' || character > 'f') {
			return false
		}
	}
	return true
}

func SourceSnapshot(root string) (string, string, error) {
	return SourceSnapshotContext(context.Background(), root)
}

func SourceSnapshotContext(ctx context.Context, root string) (string, string, error) {
	snapshot, err := repositorysnapshot.CaptureContext(ctx, root)
	if err != nil {
		return "", "", err
	}
	return snapshot.Revision, snapshot.Digest, nil
}

func ArtifactSnapshot(root string) (string, error) {
	evidence, err := ArtifactEvidenceSnapshot(root)
	if err != nil {
		return "", err
	}
	return evidence.SnapshotDigest, nil
}

func ArtifactEvidenceSnapshot(root string) (ArtifactEvidence, error) {
	return artifactEvidenceSnapshot(root, nil)
}

func artifactEvidenceSnapshot(root string, collect func(string, []byte)) (ArtifactEvidence, error) {
	rootFS, err := os.OpenRoot(root)
	if err != nil {
		return ArtifactEvidence{}, fmt.Errorf("open artifact snapshot root: %w", err)
	}
	defer rootFS.Close()
	paths := []string{}
	for _, relativeRoot := range artifactEvidenceRoots {
		artifactRoot := filepath.ToSlash(filepath.Clean(filepath.FromSlash(relativeRoot)))
		err := fs.WalkDir(rootFS.FS(), artifactRoot, func(path string, entry fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if !entry.IsDir() {
				paths = append(paths, path)
			}
			return nil
		})
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return ArtifactEvidence{}, err
		}
	}
	if len(paths) == 0 {
		return ArtifactEvidence{}, fmt.Errorf("package artifact execution produced no artifacts")
	}
	snapshotDigest, err := digestPathsAtRoot(rootFS, paths, collect)
	if err != nil {
		return ArtifactEvidence{}, err
	}
	return ArtifactEvidence{FileCount: len(paths), SnapshotDigest: snapshotDigest}, nil
}

func EnvironmentDigest(environment []string) string {
	byName := map[string]string{}
	for _, value := range environment {
		name, fieldValue, found := strings.Cut(value, "=")
		if found {
			byName[name] = fieldValue
		}
	}
	hash := sha256.New()
	for _, name := range executionEnvironmentKeys {
		writeDigestField(hash, []byte(name))
		writeDigestField(hash, []byte(byName[name]))
	}
	return hex.EncodeToString(hash.Sum(nil))
}

func ToolchainDigest() (string, error) {
	hash := sha256.New()
	writeDigestField(hash, []byte(runtime.GOOS))
	writeDigestField(hash, []byte(runtime.GOARCH))
	writeDigestField(hash, []byte(runtime.Version()))
	for _, name := range []string{"go", "node", "npm", "python3"} {
		path, err := exec.LookPath(name)
		if err != nil {
			return "", fmt.Errorf("resolve toolchain executable %s: %w", name, err)
		}
		resolvedPath, err := filepath.EvalSymlinks(path)
		if err != nil {
			return "", fmt.Errorf("resolve toolchain executable target %s: %w", name, err)
		}
		absolutePath, err := filepath.Abs(resolvedPath)
		if err != nil {
			return "", err
		}
		info, content, err := readRegularFile(absolutePath)
		if err != nil {
			return "", fmt.Errorf("snapshot toolchain executable %s: %w", name, err)
		}
		writeDigestField(hash, []byte(name))
		writeDigestField(hash, []byte(filepath.ToSlash(filepath.Clean(absolutePath))))
		writeDigestField(hash, []byte(normalizedFileMode(info)))
		writeDigestField(hash, content)
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func digestPaths(root string, paths []string) (string, error) {
	rootFS, err := os.OpenRoot(root)
	if err != nil {
		return "", fmt.Errorf("open snapshot root: %w", err)
	}
	defer rootFS.Close()
	return digestPathsAtRoot(rootFS, paths, nil)
}

func digestPathsAtRoot(rootFS *os.Root, paths []string, collect func(string, []byte)) (string, error) {
	orderedPaths := append([]string(nil), paths...)
	sort.Strings(orderedPaths)
	hash := sha256.New()
	for _, path := range orderedPaths {
		normalizedPath, err := normalizedSnapshotPath(path)
		if err != nil {
			return "", err
		}
		_, exists, err := artifactPathState(rootFS, normalizedPath)
		if err != nil {
			return "", err
		}
		if !exists {
			return "", fmt.Errorf("snapshot %s: file does not exist", normalizedPath)
		}
		info, err := rootFS.Lstat(filepath.FromSlash(normalizedPath))
		if err != nil {
			return "", fmt.Errorf("snapshot %s: %w", normalizedPath, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("snapshot %s: symlinks are not admitted", normalizedPath)
		}
		if !info.Mode().IsRegular() {
			return "", fmt.Errorf("snapshot %s: non-regular files are not admitted: mode %s", normalizedPath, info.Mode())
		}
		content, err := rootFS.ReadFile(filepath.FromSlash(normalizedPath))
		if err != nil {
			return "", fmt.Errorf("snapshot %s: %w", normalizedPath, err)
		}
		writeDigestField(hash, []byte(normalizedPath))
		writeDigestField(hash, []byte("regular"))
		writeDigestField(hash, []byte(normalizedFileMode(info)))
		writeDigestField(hash, content)
		if collect != nil {
			collect(normalizedPath, content)
		}
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func normalizedSnapshotPath(path string) (string, error) {
	normalizedPath := filepath.ToSlash(filepath.Clean(filepath.FromSlash(path)))
	if normalizedPath == "." || filepath.IsAbs(filepath.FromSlash(path)) || normalizedPath == ".." || strings.HasPrefix(normalizedPath, "../") {
		return "", fmt.Errorf("snapshot path %q must be a normalized relative path", path)
	}
	if path != normalizedPath {
		return "", fmt.Errorf("snapshot path %q is not normalized as %q", path, normalizedPath)
	}
	return normalizedPath, nil
}

func readRegularFile(path string) (fs.FileInfo, []byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, nil, fmt.Errorf("symlinks are not admitted")
	}
	if !info.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("non-regular files are not admitted: mode %s", info.Mode())
	}
	content, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	return info, content, nil
}

func normalizedFileMode(info fs.FileInfo) string {
	return fmt.Sprintf("%04o", info.Mode().Perm())
}

func writeDigestField(hash interface{ Write([]byte) (int, error) }, value []byte) {
	var size [8]byte
	binary.BigEndian.PutUint64(size[:], uint64(len(value)))
	_, _ = hash.Write(size[:])
	_, _ = hash.Write(value)
}

func equalStrings(left []string, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}
