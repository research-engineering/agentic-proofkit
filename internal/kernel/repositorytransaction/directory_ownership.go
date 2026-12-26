package repositorytransaction

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"

	"github.com/research-engineering/agentic-proofkit/internal/kernel/admission"
	"github.com/research-engineering/agentic-proofkit/internal/kernel/admit"
	"github.com/research-engineering/agentic-proofkit/internal/kernel/stablejson"
)

const maximumDirectoryOwnershipBytes = 4096

type directoryOwnership struct {
	Identity      string
	Path          string
	TransactionID string
}

// Each mkdir must be acknowledged before the next mkdir or any file
// publication starts. Verify the entire suffix before choosing a direction:
// advancing the prefix could otherwise make a later directory appear reachable.
// The single possible interrupted mkdir still relies on cooperative writers.
func (plan Plan) verifyDirectoryProgress(root *os.Root, published int) error {
	var prefix []directoryOwnership
	for index, directory := range plan.CreatedDirectories {
		record, recorded, err := loadDirectoryOwnership(root, plan, index)
		if err != nil {
			return err
		}
		if recorded && index == len(prefix) {
			prefix = append(prefix, record)
			continue
		}
		if recorded || published > 0 {
			return errTargetSnapshotChanged
		}
		exists, err := plan.exactRouteExists(root, directory)
		if err != nil {
			return err
		}
		if !exists {
			continue
		}
		if index != len(prefix) {
			return errTargetSnapshotChanged
		}
		// An unacknowledged mkdir cannot survive rollback of its predecessors.
		for _, prior := range prefix {
			identity, present, err := plan.inspectOwnedTargetDirectory(root, prior.Path)
			if err != nil {
				return err
			}
			if !present || identity != prior.Identity {
				return errTargetSnapshotChanged
			}
		}
	}
	return nil
}

func (runtime engine) ensureTargetDirectories(root *os.Root, plan Plan) error {
	writeOwnership := runtime.directoryOwnershipWrite
	if writeOwnership == nil {
		writeOwnership = writeDirectoryOwnership
	}
	for index, directory := range plan.CreatedDirectories {
		record, recorded, err := loadDirectoryOwnership(root, plan, index)
		if err != nil {
			return err
		}
		if recorded {
			identity, exists, err := plan.inspectOwnedTargetDirectory(root, directory)
			if err != nil {
				return err
			}
			if !exists || identity != record.Identity {
				return fmt.Errorf("repository target directory ownership changed")
			}
			continue
		}
		if err := discardOwnedTemporaryFile(root, directoryOwnershipTempPath(index)); err != nil {
			return err
		}
		identity, exists, err := plan.admitRecoverableTargetDirectory(root, directory)
		if err != nil {
			return err
		}
		if !exists {
			if err := root.Mkdir(filepath.FromSlash(directory), 0o755); err != nil {
				return fmt.Errorf("create repository target directory")
			}
			identity, exists, err = plan.admitRecoverableTargetDirectory(root, directory)
			if err != nil {
				return err
			}
			if !exists {
				return fmt.Errorf("admit created repository target directory")
			}
		}
		record = directoryOwnership{Identity: identity, Path: directory, TransactionID: plan.TransactionID}
		if err := writeOwnership(root, index, record); err != nil {
			// A failed acknowledgement may follow publication. Recovery owns cleanup.
			return err
		}
	}
	return nil
}

// Only a ready, nonterminal transaction may have stopped between mkdir and
// recording ownership. Every other phase requires an existing ownership record.
func removeCreatedDirectories(root *os.Root, plan Plan, recoverUnrecorded bool) error {
	for index := len(plan.CreatedDirectories) - 1; index >= 0; index-- {
		directory := plan.CreatedDirectories[index]
		record, recorded, err := loadDirectoryOwnership(root, plan, index)
		if err != nil {
			return err
		}
		if !recorded {
			if !recoverUnrecorded {
				continue
			}
			if err := discardOwnedTemporaryFile(root, directoryOwnershipTempPath(index)); err != nil {
				return err
			}
			identity, exists, err := plan.admitRecoverableTargetDirectory(root, directory)
			if err != nil {
				return err
			}
			if !exists {
				continue
			}
			record = directoryOwnership{Identity: identity, Path: directory, TransactionID: plan.TransactionID}
			if err := writeDirectoryOwnership(root, index, record); err != nil {
				return err
			}
		}
		identity, exists, err := plan.inspectOwnedTargetDirectory(root, directory)
		if err != nil {
			return err
		}
		if !exists {
			continue
		}
		if identity != record.Identity {
			return fmt.Errorf("repository target directory ownership changed")
		}
		if err := plan.removeOwnedTargetDirectory(root, directory, identity); err != nil {
			return err
		}
	}
	return nil
}

func (plan Plan) admitRecoverableTargetDirectory(root *os.Root, relativePath string) (resultIdentity string, resultExists bool, returnErr error) {
	exact, err := plan.exactRouteExists(root, relativePath)
	if err != nil || !exact {
		return "", false, err
	}
	native := filepath.FromSlash(relativePath)
	routeInfo, err := root.Lstat(native)
	if errors.Is(err, fs.ErrNotExist) {
		return "", false, nil
	}
	if err != nil || routeInfo.Mode()&os.ModeSymlink != 0 || !routeInfo.IsDir() || routeInfo.Mode()&(fs.ModeSetuid|fs.ModeSetgid|fs.ModeSticky) != 0 || routeInfo.Mode().Perm()&^0o755 != 0 {
		return "", false, fmt.Errorf("repository target directory is unsafe")
	}
	owned, err := platformOwnedByCurrentUser(routeInfo)
	if err != nil || !owned {
		return "", false, fmt.Errorf("repository target directory is not owned by the current user")
	}
	directory, err := root.Open(native)
	if err != nil {
		return "", false, fmt.Errorf("open recoverable repository target directory")
	}
	defer closeDirectoryAdmission(directory, &resultIdentity, &resultExists, &returnErr)
	handleInfo, err := directory.Stat()
	if err != nil || !os.SameFile(routeInfo, handleInfo) || handleInfo.Mode().Perm() != routeInfo.Mode().Perm() {
		return "", false, fmt.Errorf("inspect recoverable repository target directory")
	}
	owned, err = platformOwnedByCurrentUser(handleInfo)
	if err != nil || !owned {
		return "", false, fmt.Errorf("repository target directory ownership changed during recovery admission")
	}
	identity, err := platformFileIdentity(handleInfo)
	if err != nil {
		return "", false, fmt.Errorf("repository target directory changed during recovery admission")
	}
	entries, err := directory.ReadDir(1)
	if err != nil && !errors.Is(err, io.EOF) {
		return "", false, fmt.Errorf("inspect recoverable repository target directory content")
	}
	if len(entries) != 0 {
		return "", false, fmt.Errorf("unrecorded repository target directory is not empty")
	}
	current, err := root.Lstat(native)
	if err != nil || !os.SameFile(handleInfo, current) {
		return "", false, fmt.Errorf("repository target directory route changed during recovery admission")
	}
	if handleInfo.Mode().Perm() != 0o755 {
		if err := directory.Chmod(0o755); err != nil {
			return "", false, fmt.Errorf("set repository target directory mode")
		}
		if err := syncDirectory(root, path.Dir(relativePath)); err != nil {
			return "", false, err
		}
	}
	verifiedIdentity, exists, err := plan.inspectOwnedTargetDirectory(root, relativePath)
	if err != nil {
		return "", false, err
	}
	if !exists || verifiedIdentity != identity {
		return "", false, fmt.Errorf("repository target directory changed after recovery admission")
	}
	return identity, true, nil
}

func inspectOwnedTargetDirectory(root *os.Root, relativePath string) (string, bool, error) {
	return (Plan{version: "3"}).inspectOwnedTargetDirectory(root, relativePath)
}

func (plan Plan) inspectOwnedTargetDirectory(root *os.Root, relativePath string) (resultIdentity string, resultExists bool, returnErr error) {
	exact, err := plan.exactRouteExists(root, relativePath)
	if err != nil || !exact {
		return "", false, err
	}
	native := filepath.FromSlash(relativePath)
	routeInfo, err := root.Lstat(native)
	if errors.Is(err, fs.ErrNotExist) {
		return "", false, nil
	}
	if err != nil || routeInfo.Mode()&os.ModeSymlink != 0 || !routeInfo.IsDir() || routeInfo.Mode().Perm() != 0o755 {
		return "", false, fmt.Errorf("repository target directory is unsafe")
	}
	owned, err := platformOwnedByCurrentUser(routeInfo)
	if err != nil || !owned {
		return "", false, fmt.Errorf("repository target directory is not owned by the current user")
	}
	directory, err := root.Open(native)
	if err != nil {
		return "", false, fmt.Errorf("open repository target directory")
	}
	defer closeDirectoryAdmission(directory, &resultIdentity, &resultExists, &returnErr)
	handleInfo, err := directory.Stat()
	if err != nil || !os.SameFile(routeInfo, handleInfo) {
		return "", false, fmt.Errorf("repository target directory changed during admission")
	}
	identity, err := platformFileIdentity(handleInfo)
	if err != nil {
		return "", false, err
	}
	current, err := root.Lstat(native)
	if err != nil || !os.SameFile(handleInfo, current) {
		return "", false, fmt.Errorf("repository target directory route changed during admission")
	}
	return identity, true, nil
}

// Cleanup failure cannot publish a successfully admitted directory identity.
func closeDirectoryAdmission(directory io.Closer, identity *string, exists *bool, returnErr *error) {
	if closeErr := closeReadResource(directory, "target directory admission"); closeErr != nil {
		*returnErr = errors.Join(*returnErr, closeErr)
	}
	if *returnErr != nil {
		*identity, *exists = "", false
	}
}

func (plan Plan) removeOwnedTargetDirectory(root *os.Root, relativePath, expectedIdentity string) error {
	identity, exists, err := plan.inspectOwnedTargetDirectory(root, relativePath)
	if err != nil {
		return err
	}
	if !exists || identity != expectedIdentity {
		return fmt.Errorf("repository target directory cannot be restored")
	}
	if err := root.Remove(filepath.FromSlash(relativePath)); err != nil {
		return fmt.Errorf("repository target directory cannot be restored")
	}
	return syncDirectory(root, path.Dir(relativePath))
}

func writeDirectoryOwnership(root *os.Root, index int, record directoryOwnership) error {
	content, err := stablejson.Marshal(directoryOwnershipValue(record))
	if err != nil || len(content) > maximumDirectoryOwnershipBytes {
		return fmt.Errorf("encode repository target directory ownership")
	}
	return writeAtomicOwnedFile(root, directoryOwnershipPath(index), directoryOwnershipTempPath(index), content, 0o600)
}

func loadDirectoryOwnership(root *os.Root, plan Plan, index int) (directoryOwnership, bool, error) {
	relativePath := directoryOwnershipPath(index)
	exists, err := pathExists(root, relativePath)
	if err != nil || !exists {
		return directoryOwnership{}, false, err
	}
	content, err := plan.readOwnedFile(root, relativePath, maximumDirectoryOwnershipBytes)
	if err != nil {
		return directoryOwnership{}, false, err
	}
	raw, err := admission.DecodeJSON(bytes.NewReader(content), maximumDirectoryOwnershipBytes)
	if err != nil {
		return directoryOwnership{}, false, fmt.Errorf("admit repository target directory ownership")
	}
	record, err := admitDirectoryOwnership(raw)
	if err != nil || index >= len(plan.CreatedDirectories) || record.Path != plan.CreatedDirectories[index] || record.TransactionID != plan.TransactionID {
		return directoryOwnership{}, false, fmt.Errorf("repository target directory ownership does not match the transaction")
	}
	canonical, err := stablejson.Marshal(directoryOwnershipValue(record))
	if err != nil || !bytes.Equal(content, canonical) {
		return directoryOwnership{}, false, fmt.Errorf("repository target directory ownership is not canonical")
	}
	return record, true, nil
}

func admitDirectoryOwnership(raw any) (directoryOwnership, error) {
	record, ok := raw.(map[string]any)
	if !ok {
		return directoryOwnership{}, fmt.Errorf("repository target directory ownership must be an object")
	}
	if err := admit.KnownKeys(record, []string{"directoryKind", "identity", "path", "schemaVersion", "transactionId"}, "repository target directory ownership"); err != nil {
		return directoryOwnership{}, err
	}
	if record["directoryKind"] != "proofkit.repository-created-directory" || !admit.JSONNumberEquals(record["schemaVersion"], 1) {
		return directoryOwnership{}, fmt.Errorf("repository target directory ownership identity is invalid")
	}
	identity, err := admit.NonEmptyText(record["identity"], "repository target directory ownership filesystem identity")
	if err != nil {
		return directoryOwnership{}, err
	}
	directoryPath, err := admit.SafeRepoRelativePath(recordText(record["path"]), "repository target directory ownership path")
	if err != nil {
		return directoryOwnership{}, err
	}
	transactionID, err := admit.SHA256Ref(record["transactionId"], "repository target directory ownership transactionId")
	if err != nil {
		return directoryOwnership{}, err
	}
	return directoryOwnership{Identity: identity, Path: directoryPath, TransactionID: transactionID}, nil
}

func directoryOwnershipValue(record directoryOwnership) map[string]any {
	return map[string]any{
		"directoryKind": "proofkit.repository-created-directory",
		"identity":      record.Identity,
		"path":          record.Path,
		"schemaVersion": json.Number("1"),
		"transactionId": record.TransactionID,
	}
}

func directoryOwnershipPath(index int) string {
	return fmt.Sprintf("%s/directory-%04d.json", activeDirectory, index)
}

func directoryOwnershipTempPath(index int) string {
	return fmt.Sprintf("%s/directory-%04d.tmp", activeDirectory, index)
}
