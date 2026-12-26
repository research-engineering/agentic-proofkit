package repositorytransaction

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"sort"
	"strings"

	"github.com/research-engineering/agentic-proofkit/internal/kernel/admit"
	"github.com/research-engineering/agentic-proofkit/internal/kernel/digest"
	"github.com/research-engineering/agentic-proofkit/internal/kernel/pathidentity"
)

var ErrRecoveryRequired = errors.New("repository transaction recovery is required")
var ErrBusy = errors.New("repository transaction is busy")

type RecoveryRequiredError struct {
	TransactionID string
}

func (err *RecoveryRequiredError) Error() string {
	return ErrRecoveryRequired.Error()
}

func (err *RecoveryRequiredError) Unwrap() error {
	return ErrRecoveryRequired
}

func RecoveryTransactionID(err error) (string, bool) {
	var pending *RecoveryRequiredError
	if !errors.As(err, &pending) || pending.TransactionID == "" {
		return "", false
	}
	return pending.TransactionID, true
}

func BuildPlan(ctx context.Context, rootPath string, targets []Target) (Plan, error) {
	return buildPlanWithDependencies(ctx, rootPath, targets, nativePlanDependencies())
}

type planDependencies struct {
	openLease     func(context.Context, string) (*InspectionLease, error)
	inspectTarget func(*os.Root, string, int64) (Snapshot, []byte, error)
	closeLease    func(*InspectionLease) error
}

func nativePlanDependencies() planDependencies {
	return planDependencies{openLease: OpenInspectionLease, inspectTarget: inspectTarget, closeLease: (*InspectionLease).Close}
}

func buildPlanWithDependencies(ctx context.Context, rootPath string, targets []Target, dependencies planDependencies) (plan Plan, returnErr error) {
	if err := ctx.Err(); err != nil {
		return Plan{}, fmt.Errorf("repository transaction planning interrupted: %w", err)
	}
	if len(targets) == 0 || len(targets) > MaximumOperations {
		return Plan{}, fmt.Errorf("repository transaction target count must be between 1 and %d", MaximumOperations)
	}
	// Finalize cancellation after any admitted lease has been closed, including
	// failed admission. Operational cleanup errors must not become retry guidance.
	defer func() {
		if err := ctx.Err(); err != nil {
			plan = Plan{}
			if isReadCleanup(returnErr) {
				returnErr = errors.Join(returnErr, err)
			} else {
				returnErr = fmt.Errorf("repository transaction planning interrupted: %w", err)
			}
		}
	}()
	lease, err := dependencies.openLease(ctx, rootPath)
	if err != nil {
		return Plan{}, err
	}
	defer func() {
		if closeErr := dependencies.closeLease(lease); closeErr != nil {
			plan = Plan{}
			returnErr = closeErr
		}
	}()
	root := lease.root
	// Without an existing namespace there is no cooperative lock. Do not read
	// pending state unlocked; final identity validation rejects its appearance.
	if lease.controlNamespace {
		pending, err := pendingTransactionState(root)
		if err != nil {
			return Plan{}, err
		}
		if err := lease.VerifyRootIdentity(); err != nil {
			return Plan{}, err
		}
		if pending.Exists {
			return Plan{}, &RecoveryRequiredError{TransactionID: pending.TransactionID}
		}
	}

	ordered := make([]Target, len(targets))
	var desiredBytes int64
	for index, target := range targets {
		if len(target.Content) > MaximumFileBytes {
			return Plan{}, fmt.Errorf("repository transaction target %d exceeds the file byte limit", index)
		}
		// Desired bytes alone are a lower bound. Bound the private copy
		// before inspecting the targets and accounting for rollback bytes.
		desiredBytes += int64(len(target.Content))
		if desiredBytes > MaximumAggregateBytes {
			return Plan{}, fmt.Errorf("repository transaction exceeds the aggregate byte limit")
		}
		ordered[index] = target
		ordered[index].Content = append([]byte(nil), target.Content...)
	}
	sort.Slice(ordered, func(left, right int) bool { return ordered[left].Path < ordered[right].Path })
	plan = Plan{RootID: lease.rootID, version: "3"}
	directories := map[string]struct{}{}
	prefixSpellings := map[string]string{}
	var aggregate int64
	validatedPaths := make([]string, 0, len(ordered))
	for index, target := range ordered {
		if err := ctx.Err(); err != nil {
			return Plan{}, fmt.Errorf("repository transaction planning interrupted: %w", err)
		}
		targetPath, err := admit.SafeRepoRelativePath(target.Path, fmt.Sprintf("repository transaction target %d path", index))
		if err != nil {
			return Plan{}, err
		}
		if err := registerPortablePrefixes(prefixSpellings, targetPath); err != nil {
			return Plan{}, fmt.Errorf("repository transaction target %d path has an invalid portable identity: %w", index, err)
		}
		metadata, err := pathidentity.ContainsComponentEquivalent(targetPath, ".git")
		if err != nil || metadata {
			return Plan{}, fmt.Errorf("repository transaction target must not enter Git metadata")
		}
		if pathsOverlap(targetPath, ControlRoot) {
			return Plan{}, fmt.Errorf("repository transaction target must not overlap the transaction control directory")
		}
		for _, existingPath := range validatedPaths {
			if pathsOverlap(targetPath, existingPath) {
				return Plan{}, fmt.Errorf("repository transaction target paths must be unique and non-overlapping")
			}
		}
		validatedPaths = append(validatedPaths, targetPath)
		if target.Absent && (target.Mode != 0 || len(target.Content) != 0) {
			return Plan{}, fmt.Errorf("repository transaction absent target %d must have no content or mode", index)
		}
		if !target.Absent && (target.Mode == 0 || target.Mode&^fs.ModePerm != 0 || target.Mode.Perm()&0o400 == 0) {
			return Plan{}, fmt.Errorf("repository transaction target %d mode is invalid", index)
		}
		missing, err := inspectParentDirectories(root, path.Dir(targetPath))
		if err != nil {
			return Plan{}, err
		}
		if !target.Absent {
			for _, directory := range missing {
				directories[directory] = struct{}{}
			}
		}
		before, beforeContent, err := dependencies.inspectTarget(root, targetPath, MaximumFileBytes)
		if err != nil {
			return Plan{}, err
		}
		if before.Exists && before.Mode.Perm()&0o400 == 0 {
			return Plan{}, fmt.Errorf("repository transaction target %d existing mode is not owner-readable", index)
		}
		after := Snapshot{}
		if !target.Absent {
			after = snapshotForContent(target.Content, target.Mode)
		}
		operation := Operation{
			Action: snapshotAction(before, after), After: after, Before: before, Path: targetPath,
			afterContent: target.Content, beforeContent: beforeContent,
		}
		ordered[index].Content = nil
		if operation.Action == ActionUnchanged {
			operation.afterContent = beforeContent
		}
		aggregate += plan.operationBytes(operation)
		if aggregate > MaximumAggregateBytes {
			return Plan{}, fmt.Errorf("repository transaction exceeds the aggregate byte limit")
		}
		if operation.Action == ActionDelete {
			if err := verifyDeletionFilesystem(root, targetPath); err != nil {
				return Plan{}, err
			}
		}
		plan.Operations = append(plan.Operations, operation)
	}
	for directory := range directories {
		plan.CreatedDirectories = append(plan.CreatedDirectories, directory)
	}
	sort.Strings(plan.CreatedDirectories)
	desiredStateID, err := digest.StableJSONSHA256Ref(desiredStateIdentityValue(plan))
	if err != nil {
		return Plan{}, fmt.Errorf("derive repository desired-state identity: %w", err)
	}
	plan.DesiredStateID = desiredStateID
	identity := planIdentityValue(plan)
	transactionID, err := digest.StableJSONSHA256Ref(identity)
	if err != nil {
		return Plan{}, fmt.Errorf("derive repository transaction identity: %w", err)
	}
	plan.TransactionID = transactionID
	if _, err := AdmitPlanOutput(plan.JSONValue()); err != nil {
		return Plan{}, fmt.Errorf("admit repository transaction plan output: %w", err)
	}
	plan.constructedTransactionID = plan.TransactionID
	if err := lease.VerifyRootIdentity(); err != nil {
		return Plan{}, err
	}
	return plan, nil
}

func registerPortablePrefixes(spellings map[string]string, value string) error {
	return registerPortablePrefixesIn(spellings, value, pathidentity.CanonicalCaseless)
}

func registerPortablePrefixesIn(spellings map[string]string, value string, dialect pathidentity.Dialect) error {
	prefixes, err := dialect.Prefixes(value)
	if err != nil {
		return err
	}
	for _, prefix := range prefixes {
		if prior, exists := spellings[prefix.Key]; exists && prior != prefix.Path {
			return fmt.Errorf("path prefix %q conflicts with portable spelling %q", prefix.Path, prior)
		}
		spellings[prefix.Key] = prefix.Path
	}
	return nil
}

// ValidateTargetPrefixes requires one exact spelling per portable path
// prefix under the current transaction dialect. It performs no repository I/O.
func ValidateTargetPrefixes(paths []string) error {
	return validatePortablePathSet(paths, pathidentity.CanonicalCaseless)
}

func validatePortablePathSet(paths []string, dialect pathidentity.Dialect) error {
	spellings := map[string]string{}
	for _, value := range paths {
		if err := registerPortablePrefixesIn(spellings, value, dialect); err != nil {
			return err
		}
	}
	return nil
}

func desiredStateIdentityValue(plan Plan) map[string]any {
	targets := make([]any, 0, len(plan.Operations))
	for _, operation := range plan.Operations {
		targets = append(targets, map[string]any{
			"after": snapshotValue(operation.After),
			"path":  operation.Path,
		})
	}
	return map[string]any{
		"desiredStateKind": "proofkit.repository-desired-state",
		"rootId":           plan.RootID,
		"schemaVersion":    plan.schemaVersion(),
		"targets":          targets,
	}
}

func planIdentityValue(plan Plan) map[string]any {
	value := plan.JSONValue()
	delete(value, "nonClaims")
	delete(value, "transactionId")
	delete(value, "transactionKind")
	return value
}

func snapshotForContent(content []byte, mode fs.FileMode) Snapshot {
	return Snapshot{
		ByteCount: int64(len(content)),
		Exists:    true,
		Mode:      mode.Perm(),
		SHA256:    digest.SHA256BytesRef(content),
	}
}

func equalSnapshot(left, right Snapshot) bool {
	return left.Exists == right.Exists && left.ByteCount == right.ByteCount && left.Mode == right.Mode && left.SHA256 == right.SHA256
}

func snapshotAction(before, after Snapshot) string {
	switch {
	case equalSnapshot(before, after):
		return ActionUnchanged
	case !after.Exists:
		return ActionDelete
	case !before.Exists:
		return ActionCreate
	default:
		return ActionReplace
	}
}

func pathsOverlap(left, right string) bool {
	return pathsOverlapIn(left, right, pathidentity.CanonicalCaseless)
}

func pathsOverlapIn(left, right string, dialect pathidentity.Dialect) bool {
	overlaps, err := dialect.Overlaps(left, right)
	return err != nil || overlaps
}

func isLexicalDescendant(candidate, directory string) bool {
	return strings.HasPrefix(candidate, directory+"/")
}
