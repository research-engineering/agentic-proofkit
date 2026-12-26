package repositorytransaction

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestOwnershipWriteFailureRetainsRecoverableDirectory(t *testing.T) {
	for _, publish := range []bool{false, true} {
		t.Run(map[bool]string{false: "before-publication", true: "after-publication"}[publish], func(t *testing.T) {
			rootPath, plan := readyDirectoryOwnershipFixture(t)
			calls := 0
			failure := errors.New("synthetic ownership acknowledgement failure")
			var publishedIdentity string
			runtime := engine{directoryOwnershipWrite: func(root *os.Root, index int, record directoryOwnership) error {
				calls++
				publishedIdentity = record.Identity
				if publish {
					if err := writeDirectoryOwnership(root, index, record); err != nil {
						return err
					}
				}
				return failure
			}}
			result, err := runtime.recover(t.Context(), rootPath, plan.TransactionID, RecoveryResume)
			if err != nil || result.State != StateRecoveryRequired || result.FailureClass != "resume_failed" || calls != 1 {
				t.Fatalf("write failure not observed: result=%#v error=%v calls=%d", result, err, calls)
			}
			info, err := os.Stat(filepath.Join(rootPath, "new"))
			if err != nil {
				t.Fatal("uncertain publication lost its owned directory")
			}
			identity, err := platformFileIdentity(info)
			if err != nil || identity != publishedIdentity || info.Mode().Perm() != 0755 {
				t.Fatalf("directory identity/mode changed: identity=%q mode=%v error=%v", identity, info.Mode(), err)
			}
			_, recordErr := os.Stat(filepath.Join(rootPath, directoryOwnershipPath(0)))
			if (recordErr == nil) != publish || (recordErr != nil && !os.IsNotExist(recordErr)) {
				t.Fatalf("wrong publication state: published=%v error=%v", publish, recordErr)
			}
			if !publish {
				again, err := runtime.recover(t.Context(), rootPath, plan.TransactionID, RecoveryResume)
				if err != nil || again.State != StateRecoveryRequired || calls != 2 {
					t.Fatalf("persistent pre-publication failure disappeared: %#v %v calls=%d", again, err, calls)
				}
			}
			// The public default engine must not inherit the failed engine's callback.
			resumed, err := Recover(t.Context(), rootPath, plan.TransactionID, RecoveryResume)
			if err != nil || resumed.State != StateApplied || !resumed.AppliedCountKnown || resumed.AppliedCount != 1 {
				t.Fatalf("repeat selected resume did not complete: %#v %v", resumed, err)
			}
			assertTestFile(t, rootPath, "new/target.txt", "desired\n", 0644)
			after, err := os.Stat(filepath.Join(rootPath, "new"))
			if err != nil || !os.SameFile(info, after) {
				t.Fatal("resume replaced owned directory")
			}
			before := snapshotTestTree(t, rootPath)
			repeated, err := Recover(t.Context(), rootPath, plan.TransactionID, RecoveryResume)
			if err != nil || repeated != resumed {
				t.Fatalf("terminal repeat changed: %#v %v", repeated, err)
			}
			if !reflect.DeepEqual(before, snapshotTestTree(t, rootPath)) {
				t.Fatal("terminal repeat changed retained state")
			}
		})
	}
}

func TestOwnershipWriteErrorPreservesDefaultRollbackOwner(t *testing.T) {
	for _, publish := range []bool{false, true} {
		t.Run(map[bool]string{false: "before-publication", true: "after-publication"}[publish], func(t *testing.T) {
			rootPath := t.TempDir()
			plan, err := BuildPlan(t.Context(), rootPath, []Target{{Path: "new/target.txt", Content: []byte("desired\n"), Mode: 0644}})
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			runtime := engine{directoryOwnershipWrite: func(root *os.Root, index int, record directoryOwnership) error {
				calls++
				if publish {
					if err := writeDirectoryOwnership(root, index, record); err != nil {
						return err
					}
				}
				return errors.New("synthetic ownership acknowledgement failure")
			}}
			result, err := runtime.apply(t.Context(), rootPath, plan)
			if err != nil || result.State != StateRolledBack || result.FailureClass != "publication_failed" || calls != 1 {
				t.Fatalf("automatic rollback changed: %#v %v calls=%d", result, err, calls)
			}
			assertAbsentTestPath(t, rootPath, "new")
			assertNoActiveTransaction(t, rootPath)
		})
	}
}

func TestOwnershipWriteFailureAllowsExplicitRollback(t *testing.T) {
	for _, publish := range []bool{false, true} {
		t.Run(map[bool]string{false: "before-publication", true: "after-publication"}[publish], func(t *testing.T) {
			rootPath, plan := readyDirectoryOwnershipFixture(t)
			root, _, err := openRepository(rootPath)
			if err != nil {
				t.Fatal(err)
			}
			failure := errors.New("synthetic ownership acknowledgement failure")
			calls := 0
			runtime := engine{directoryOwnershipWrite: func(root *os.Root, index int, record directoryOwnership) error {
				calls++
				if publish {
					if err := writeDirectoryOwnership(root, index, record); err != nil {
						return err
					}
				}
				return failure
			}}
			writeErr := runtime.ensureTargetDirectories(root, plan)
			closeErr := root.Close()
			if !errors.Is(writeErr, failure) || closeErr != nil || calls != 1 {
				t.Fatalf("ownership error classification changed: write=%v close=%v calls=%d", writeErr, closeErr, calls)
			}
			result, err := Recover(t.Context(), rootPath, plan.TransactionID, RecoveryRollback)
			if err != nil || result.State != StateRolledBack || result.RecoveredBy != RecoveryRollback || !result.AppliedCountKnown || result.AppliedCount != 0 {
				t.Fatalf("explicit rollback failed: %#v %v", result, err)
			}
			assertAbsentTestPath(t, rootPath, "new")
			assertNoActiveTransaction(t, rootPath)
		})
	}
}

func readyDirectoryOwnershipFixture(t *testing.T) (string, Plan) {
	t.Helper()
	return readyDirectoryTargets(t, []Target{{Path: "new/target.txt", Content: []byte("desired\n"), Mode: 0644}})
}

func readyDirectoryTargets(t *testing.T, targets []Target) (string, Plan) {
	t.Helper()
	rootPath := t.TempDir()
	plan, err := BuildPlan(t.Context(), rootPath, targets)
	if err != nil {
		t.Fatal(err)
	}
	root, _, err := openRepository(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	})
	lock, err := acquireTransactionLock(root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := lock.releaseChecked(); err != nil {
			t.Error(err)
		}
	}()
	if published, err := (engine{}).prepareJournal(t.Context(), root, lock, plan); err != nil || !published {
		t.Fatalf("prepare ready journal: published=%v error=%v", published, err)
	}
	if err := stageObjects(root, plan); err != nil {
		t.Fatal(err)
	}
	if err := writeMarker(root, readyMarker); err != nil {
		t.Fatal(err)
	}
	return rootPath, plan
}

func TestDirectoryAdmissionIncludesCloseOutcome(t *testing.T) {
	operationFailure := errors.New("initial admission failure")
	closeFailure := errors.New("underlying private close detail")
	for _, item := range []struct {
		name         string
		operationErr error
		closeErr     error
	}{
		{name: "success"},
		{name: "admission failure", operationErr: operationFailure},
		{name: "close failure", closeErr: closeFailure},
		{name: "both failures", operationErr: operationFailure, closeErr: closeFailure},
	} {
		t.Run(item.name, func(t *testing.T) {
			closer := &directoryCloseOutcome{err: item.closeErr}
			identity, exists, resultErr := "observed-directory", true, item.operationErr
			closeDirectoryAdmission(closer, &identity, &exists, &resultErr)
			if closer.calls != 1 {
				t.Fatalf("close calls = %d, want one", closer.calls)
			}
			if item.operationErr == nil && item.closeErr == nil {
				if identity != "observed-directory" || !exists || resultErr != nil {
					t.Fatalf("successful observation changed: %q %v %v", identity, exists, resultErr)
				}
				return
			}
			if identity != "" || exists || resultErr == nil {
				t.Fatalf("failed observation retained authority: %q %v %v", identity, exists, resultErr)
			}
			if item.operationErr != nil && !errors.Is(resultErr, operationFailure) {
				t.Fatalf("initial error lost: %v", resultErr)
			}
			if errors.Is(resultErr, ErrReadCleanup) != (item.closeErr != nil) {
				t.Fatalf("cleanup classification changed: %v", resultErr)
			}
			if strings.Contains(resultErr.Error(), closeFailure.Error()) {
				t.Fatalf("private close diagnostic was disclosed: %v", resultErr)
			}
		})
	}
}

type directoryCloseOutcome struct {
	err   error
	calls int
}

func (closer *directoryCloseOutcome) Close() error {
	closer.calls++
	return closer.err
}

func TestPreparingRollbackPreservesUnrecordedDirectories(t *testing.T) {
	for _, stage := range []string{"absent", "preparing", "rollback-marker"} {
		t.Run(stage, func(t *testing.T) {
			ctx, root := t.Context(), t.TempDir()
			plan, err := BuildPlan(ctx, root, []Target{{Path: "new/file", Mode: 0o644, Content: []byte("desired")}})
			if err != nil {
				t.Fatal(err)
			}
			runtime := engine{fault: func(point failurePoint, _ int) error {
				if point == faultAfterPreparationPublish {
					return errors.New("stop after journal publication")
				}
				return nil
			}}
			result, err := runtime.apply(ctx, root, plan)
			if err != nil || result.State != StateRecoveryRequired || result.FailureClass != "journal_preparation_failed" {
				t.Fatalf("preparing: %#v %v", result, err)
			}
			assertAbsentTestPath(t, root, readyMarker)
			assertAbsentTestPath(t, root, "new")
			if stage == "rollback-marker" {
				handle, _, err := openRepository(root)
				if err != nil {
					t.Fatal(err)
				}
				if err := selectRecoveryAction(handle, plan.TransactionID, RecoveryRollback); err != nil {
					handle.Close()
					t.Fatal(err)
				}
				err = writeMarker(handle, rolledBackMarker)
				if closeErr := handle.Close(); err != nil || closeErr != nil {
					t.Fatal(errors.Join(err, closeErr))
				}
			}
			dir := filepath.Join(root, "new")
			var before os.FileInfo
			if stage != "absent" {
				if err := os.Mkdir(dir, 0o700); err != nil {
					t.Fatal(err)
				}
				before, err = os.Stat(dir)
				if err != nil {
					t.Fatal(err)
				}
			}
			want := Result{State: StateRolledBack, AppliedCountKnown: true, TransactionID: plan.TransactionID, RecoveredBy: RecoveryRollback}
			for attempt := range 2 {
				got, err := Recover(ctx, root, plan.TransactionID, RecoveryRollback)
				if err != nil || got != want {
					t.Fatalf("attempt %d: %#v %v", attempt, got, err)
				}
				if before == nil {
					assertAbsentTestPath(t, root, "new")
				} else if after, err := os.Stat(dir); err != nil || !os.SameFile(before, after) || after.Mode() != before.Mode() {
					t.Fatalf("attempt %d changed an unowned directory: %v", attempt, err)
				}
			}
		})
	}
}

func orderedDirectoryTargets() []Target {
	return []Target{
		{Path: "alpha/a.txt", Mode: 0o644, Content: []byte("a")},
		{Path: "beta/b.txt", Mode: 0o644, Content: []byte("b")},
		{Path: "gamma/c.txt", Mode: 0o644, Content: []byte("c")},
	}
}

func TestRecoveryRejectsUnreachedDirectoriesBeforeDirection(t *testing.T) {
	for _, action := range []string{RecoveryResume, RecoveryRollback} {
		for _, scenario := range []string{"missing-first", "unacknowledged-first", "recorded-first", "removed-first", "replaced-first", "published-first"} {
			t.Run(action+"/"+scenario, func(t *testing.T) {
				path, plan := readyDirectoryTargets(t, orderedDirectoryTargets())
				late := "beta"
				if scenario != "missing-first" {
					if err := os.Mkdir(filepath.Join(path, "alpha"), 0o700); err != nil {
						t.Fatal(err)
					}
				}
				if scenario == "published-first" {
					// File publication requires ownership of all planned directories.
					mustWriteTestFile(t, path, "alpha/a.txt", "a", 0o644)
				}
				if scenario == "recorded-first" || scenario == "removed-first" || scenario == "replaced-first" {
					root, _, err := openRepository(path)
					if err != nil {
						t.Fatal(err)
					}
					defer root.Close()
					identity, exists, err := plan.admitRecoverableTargetDirectory(root, "alpha")
					if err != nil || !exists {
						t.Fatalf("first directory: %v", err)
					}
					if err := writeDirectoryOwnership(root, 0, directoryOwnership{Identity: identity, Path: "alpha", TransactionID: plan.TransactionID}); err != nil {
						t.Fatal(err)
					}
					if scenario == "recorded-first" {
						late = "gamma"
					} else {
						if err := root.Rename("alpha", "preserved"); err != nil {
							t.Fatal(err)
						}
						if scenario == "replaced-first" {
							if err := root.Mkdir("alpha", 0o755); err != nil {
								t.Fatal(err)
							}
							if err := root.Chmod("alpha", 0o755); err != nil {
								t.Fatal(err)
							}
						}
					}
				}
				dir := filepath.Join(path, late)
				if scenario == "published-first" {
					dir = filepath.Join(path, "alpha")
				} else if err := os.Mkdir(dir, 0o700); err != nil {
					t.Fatal(err)
				}
				before, err := os.Stat(dir)
				if err != nil {
					t.Fatal(err)
				}
				tree := snapshotTestTree(t, path)
				for attempt := range 2 {
					result, err := Recover(t.Context(), path, plan.TransactionID, action)
					want := Result{State: StateRecoveryRequired, TransactionID: plan.TransactionID, FailureClass: "ambiguous_target_state"}
					if err != nil || result != want {
						t.Fatalf("attempt %d: %#v %v", attempt, result, err)
					}
					after, err := os.Stat(dir)
					if err != nil || !os.SameFile(before, after) || after.Mode() != before.Mode() || !reflect.DeepEqual(tree, snapshotTestTree(t, path)) {
						t.Fatal("unreached directory conflict advanced the transaction")
					}
				}
			})
		}
	}
}

func TestRecoveryClosesOneUnacknowledgedDirectory(t *testing.T) {
	for _, action := range []string{RecoveryResume, RecoveryRollback} {
		t.Run(action, func(t *testing.T) {
			path, plan := readyDirectoryTargets(t, orderedDirectoryTargets())
			root, _, err := openRepository(path)
			if err != nil {
				t.Fatal(err)
			}
			stop := errors.New("stop before second ownership record")
			runtime := engine{directoryOwnershipWrite: func(root *os.Root, index int, record directoryOwnership) error {
				if index == 1 {
					return stop
				}
				return writeDirectoryOwnership(root, index, record)
			}}
			err = runtime.ensureTargetDirectories(root, plan)
			if closeErr := root.Close(); !errors.Is(err, stop) || closeErr != nil {
				t.Fatalf("fixture: %v %v", err, closeErr)
			}
			assertAbsentTestPath(t, path, directoryOwnershipPath(1))
			assertAbsentTestPath(t, path, "gamma")
			before, err := os.Stat(filepath.Join(path, "beta"))
			if err != nil {
				t.Fatal(err)
			}
			result, err := Recover(t.Context(), path, plan.TransactionID, action)
			if err != nil || result.RecoveredBy != action || !result.AppliedCountKnown {
				t.Fatalf("recover: %#v %v", result, err)
			}
			if action == RecoveryRollback {
				if result.State != StateRolledBack || result.AppliedCount != 0 {
					t.Fatalf("rollback: %#v", result)
				}
				for _, dir := range plan.CreatedDirectories {
					assertAbsentTestPath(t, path, dir)
				}
			} else {
				after, err := os.Stat(filepath.Join(path, "beta"))
				if err != nil || !os.SameFile(before, after) || result.State != StateApplied || result.AppliedCount != 3 {
					t.Fatalf("resume: %#v %v", result, err)
				}
				for _, target := range orderedDirectoryTargets() {
					assertTestFile(t, path, target.Path, string(target.Content), target.Mode)
				}
			}
		})
	}
}

func TestApplyRejectsUnreachedDirectoriesBeforePublication(t *testing.T) {
	for _, dir := range []string{"alpha", "beta"} {
		t.Run(dir, func(t *testing.T) {
			ctx, path := t.Context(), t.TempDir()
			plan, err := BuildPlan(ctx, path, orderedDirectoryTargets())
			if err != nil {
				t.Fatal(err)
			}
			var before os.FileInfo
			runtime := engine{fault: func(point failurePoint, _ int) error {
				if point == faultAfterReady {
					if err := os.Mkdir(filepath.Join(path, dir), 0o700); err != nil {
						t.Fatal(err)
					}
					before, err = os.Stat(filepath.Join(path, dir))
					if err != nil {
						t.Fatal(err)
					}
				}
				return nil
			}}
			result, err := runtime.apply(ctx, path, plan)
			if err != nil || before == nil || result.State != StateRecoveryRequired || !result.AppliedCountKnown || result.AppliedCount != 0 {
				t.Fatalf("unexpected apply: %#v %v", result, err)
			}
			after, err := os.Stat(filepath.Join(path, dir))
			if err != nil || !os.SameFile(before, after) || after.Mode() != before.Mode() {
				t.Fatal("new apply took ownership of an existing directory")
			}
			assertAbsentTestPath(t, path, recoveryActionPath)
			assertAbsentTestPath(t, path, directoryOwnershipPath(0))
			for _, target := range orderedDirectoryTargets() {
				assertAbsentTestPath(t, path, target.Path)
			}
		})
	}
}
