package main

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/research-engineering/agentic-proofkit/internal/kernel/releaseplatform"
	"github.com/research-engineering/agentic-proofkit/internal/tools/artifactfile"
)

type wheelEntry struct {
	Content []byte
	Mode    os.FileMode
	Path    string
}

const maxZip32Size = uint64(^uint32(0))

const (
	sourceCLIContractPath   = "proofkit/cli-contract.v2.json"
	embeddedCLIContractPath = "agentic_proofkit/proofkit/cli-contract.v2.json"
)

func buildPythonPackages() error {
	return buildPythonPackagesForTargets(releaseTargets())
}

func buildCurrentPythonPackage() error {
	current, err := currentTarget()
	if err != nil {
		return err
	}
	return buildPythonPackagesForTargets([]target{current})
}

func buildPythonPackagesForTargets(selectedTargets []target) error {
	manifest, err := readPackageJSON()
	if err != nil {
		return err
	}
	outputDir := filepath.Join("artifacts", "pypi")
	if err := artifactfile.ResetDirectory(".", filepath.ToSlash(outputDir)); err != nil {
		return err
	}
	work, err := os.MkdirTemp("", "proofkit-wheel-reference-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	records := make([]wheelRecord, 0, len(selectedTargets))
	for _, target := range selectedTargets {
		reference, err := buildCLIReference(context.Background(), ".", work, target, manifest.Version)
		if err != nil {
			return err
		}
		record, err := buildWheel(outputDir, manifest, target, reference)
		if err != nil {
			return err
		}
		records = append(records, record)
	}
	sort.Slice(records, func(left int, right int) bool {
		return records[left].Filename < records[right].Filename
	})
	packageSet := packageSet{
		ArtifactKind:   artifactKind,
		SchemaVersion:  schemaVersion,
		PackageName:    packageName,
		PackageVersion: manifest.Version,
		Packages:       records,
		NonClaims: []string{
			"These wheels are local candidate artifacts until a PyPI release workflow publishes them through an admitted channel.",
			"The Python package is a package-manager wrapper over the same Go CLI; it does not create a Python SDK contract.",
			"Consumer adoption, proof freshness, merge policy, and rollout policy remain consumer-owned.",
		},
	}
	content, err := json.MarshalIndent(packageSet, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(outputDir, "python-packages.json"), append(content, '\n'), 0o644)
}

// A trimpath build omits its linker flags from Go's build settings. Rebuild
// with the versioned release recipe to check even foreign binaries without
// executing them or replacing the candidate in dist.
func buildCLIReference(ctx context.Context, root, work string, platform target, version string) ([]byte, error) {
	environment, err := minimumBuildEnvironment(platform, os.Environ())
	if err != nil {
		return nil, err
	}
	args, err := releaseplatform.BinaryBuildArgs(version, filepath.Join(work, "build-output"))
	if err != nil {
		return nil, err
	}
	if _, err := minimumCommand(ctx, root, environment, "go", append([]string{"build", "-p=1"}, args...)...); err != nil {
		return nil, fmt.Errorf("build CLI reference for %s: %w", platform.PlatformSuffix, err)
	}
	return artifactfile.ReadBounded(work, "build-output", maximumWheelBinaryBytes)
}

func buildWheel(outputDir string, manifest packageJSON, target target, reference []byte) (wheelRecord, error) {
	binary, err := readPlatformBinary(target.BinaryPath)
	if err != nil {
		return wheelRecord{}, fmt.Errorf("read platform binary %s: %w", target.BinaryPath, err)
	}
	if !bytes.Equal(binary, reference) {
		return wheelRecord{}, fmt.Errorf("platform binary %s differs from the current versioned source build", target.PlatformSuffix)
	}
	entries, err := wheelEntries(manifest, target, binary)
	if err != nil {
		return wheelRecord{}, err
	}
	filename := wheelFilename(manifest.Version, target)
	path := filepath.Join(outputDir, filename)
	if err := writeWheel(path, entries); err != nil {
		return wheelRecord{}, err
	}
	sha, err := fileSHA256(path)
	if err != nil {
		return wheelRecord{}, err
	}
	binarySha := sha256.Sum256(binary)
	return wheelRecord{
		AbiTag:         abiTag,
		BinarySha256:   hex.EncodeToString(binarySha[:]),
		Filename:       filename,
		Name:           packageName,
		PlatformSuffix: target.PlatformSuffix,
		PlatformTag:    target.PlatformTag,
		PythonTag:      pythonTag,
		Sha256:         sha,
		Version:        manifest.Version,
		WheelTag:       target.WheelTag,
	}, nil
}

func wheelEntries(manifest packageJSON, target target, binary []byte) ([]wheelEntry, error) {
	distInfo := distInfoDir(manifest.Version)
	sourceFiles := []struct {
		path      string
		wheelPath string
	}{
		{path: "python/agentic_proofkit/__init__.py", wheelPath: "agentic_proofkit/__init__.py"},
		{path: "python/agentic_proofkit/__main__.py", wheelPath: "agentic_proofkit/__main__.py"},
		{path: "python/agentic_proofkit/cli.py", wheelPath: "agentic_proofkit/cli.py"},
		{path: sourceCLIContractPath, wheelPath: embeddedCLIContractPath},
	}
	entries := make([]wheelEntry, 0, len(sourceFiles)+6)
	for _, source := range sourceFiles {
		content, err := artifactfile.ReadBounded(".", source.path, maximumWheelEntryBytes(source.wheelPath))
		if err != nil {
			return nil, fmt.Errorf("read wheel source %s: %w", source.path, err)
		}
		entries = append(entries, wheelEntry{
			Content: content,
			Mode:    0o644,
			Path:    source.wheelPath,
		})
	}
	license, err := readLicenseFile()
	if err != nil {
		return nil, err
	}
	entries = append(entries,
		wheelEntry{
			Content: binary,
			Mode:    0o755,
			Path:    "agentic_proofkit/bin/agentic-proofkit",
		},
		wheelEntry{
			Content: []byte(metadata(manifest)),
			Mode:    0o644,
			Path:    distInfo + "/METADATA",
		},
		wheelEntry{
			Content: []byte(wheelMetadata(target)),
			Mode:    0o644,
			Path:    distInfo + "/WHEEL",
		},
		wheelEntry{
			Content: []byte(entryPoints()),
			Mode:    0o644,
			Path:    distInfo + "/entry_points.txt",
		},
		wheelEntry{
			Content: license,
			Mode:    0o644,
			Path:    distInfo + "/licenses/" + licenseFilename,
		},
	)
	sort.Slice(entries, func(left int, right int) bool {
		return entries[left].Path < entries[right].Path
	})
	entries = append(entries, wheelEntry{
		Content: recordContent(entries, distInfo+"/RECORD"),
		Mode:    0o644,
		Path:    distInfo + "/RECORD",
	})
	for _, entry := range entries {
		if int64(len(entry.Content)) > maximumWheelEntryBytes(entry.Path) {
			return nil, fmt.Errorf("wheel entry %s exceeds resource limit", entry.Path)
		}
	}
	return entries, nil
}

func metadata(manifest packageJSON) string {
	return strings.Join([]string{
		"Metadata-Version: 2.4",
		"Name: " + packageName,
		"Version: " + manifest.Version,
		"Summary: " + manifest.Description,
		"License-Expression: " + licenseExpression,
		"License-File: " + licenseFilename,
		"Requires-Python: >=3.11",
		"Project-URL: Source, " + strings.TrimPrefix(manifest.Repository.URL, "git+"),
		"",
		"Package-manager wrapper for the agentic-proofkit Go CLI.",
		"",
	}, "\n")
}

func wheelMetadata(target target) string {
	return strings.Join([]string{
		"Wheel-Version: 1.0",
		"Generator: agentic-proofkit",
		"Root-Is-Purelib: false",
		"Tag: " + target.WheelTag,
		"",
	}, "\n")
}

func entryPoints() string {
	return "[console_scripts]\nagentic-proofkit = agentic_proofkit.cli:main\n"
}

func recordContent(entries []wheelEntry, recordPath string) []byte {
	var buffer bytes.Buffer
	writer := csv.NewWriter(&buffer)
	for _, entry := range entries {
		sum := sha256.Sum256(entry.Content)
		hash := base64.RawURLEncoding.EncodeToString(sum[:])
		_ = writer.Write([]string{
			entry.Path,
			"sha256=" + hash,
			strconv.Itoa(len(entry.Content)),
		})
	}
	_ = writer.Write([]string{recordPath, "", ""})
	writer.Flush()
	return buffer.Bytes()
}

func writeWheel(path string, entries []wheelEntry) (err error) {
	existing, err := os.Stat(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	mode := os.FileMode(0o666)
	if existing != nil && existing.Mode().IsRegular() {
		mode = existing.Mode().Perm()
	}
	temporaryPath := filepath.Join(filepath.Dir(path), ".wheel-"+rand.Text())
	file, err := os.OpenFile(temporaryPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, os.Remove(temporaryPath))
		}
	}()
	if existing != nil && existing.Mode().IsRegular() {
		if err := file.Chmod(existing.Mode().Perm()); err != nil {
			return errors.Join(err, file.Close())
		}
	}
	if err := writeWheelTo(file, entries); err != nil {
		return err
	}
	return os.Rename(temporaryPath, path)
}

func writeWheelTo(file io.WriteCloser, entries []wheelEntry) (err error) {
	writer := zip.NewWriter(file)
	defer func() {
		zipErr := writer.Close()
		fileErr := file.Close()
		err = errors.Join(err, zipErr, fileErr)
	}()
	for _, entry := range entries {
		if uint64(len(entry.Content)) > maxZip32Size {
			return fmt.Errorf("wheel entry %s exceeds ZIP32 size limit", entry.Path)
		}
		compressed, err := deflateContent(entry.Content)
		if err != nil {
			return err
		}
		if uint64(len(compressed)) > maxZip32Size {
			return fmt.Errorf("compressed wheel entry %s exceeds ZIP32 size limit", entry.Path)
		}
		header := &zip.FileHeader{
			Name:               entry.Path,
			Method:             zip.Deflate,
			ReaderVersion:      zipDeflateReaderVersion,
			CRC32:              crc32.ChecksumIEEE(entry.Content),
			CompressedSize64:   uint64(len(compressed)),
			UncompressedSize64: uint64(len(entry.Content)),
		}
		header.SetMode(entry.Mode)
		//lint:ignore SA1019 CreateRaw copies the DOS fields verbatim and never converts Modified. Midnight is the zero time field.
		header.ModifiedDate = wheelDOSDate
		entryWriter, err := writer.CreateRaw(header)
		if err != nil {
			return err
		}
		if _, err := entryWriter.Write(compressed); err != nil {
			return err
		}
	}
	return nil
}

func deflateContent(content []byte) ([]byte, error) {
	var buffer bytes.Buffer
	writer, err := flate.NewWriter(&buffer, flate.DefaultCompression)
	if err != nil {
		return nil, err
	}
	if _, err := writer.Write(content); err != nil {
		return nil, err
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	return buffer.Bytes(), nil
}

func fileSHA256(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}
