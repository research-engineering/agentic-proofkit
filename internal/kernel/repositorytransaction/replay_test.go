package repositorytransaction

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestReplayAppliedRequiresCurrentNativePlanAndExactRetainedResult(t *testing.T) {
	t.Run("aggregate byte budget", testReplayAggregateByteBudget)
	for _, mutation := range []string{"content", "unsafe-parent"} {
		t.Run("observation/"+mutation, func(t *testing.T) {
			ctx := t.Context()
			root := t.TempDir()
			targets := []Target{{Path: "nested/owned", Content: []byte("managed"), Mode: 0o644}}
			initial, err := BuildPlan(ctx, root, targets)
			if err != nil {
				t.Fatal(err)
			}
			if result, err := Apply(ctx, root, initial); err != nil || result.State != StateApplied {
				t.Fatalf("initial: %#v %v", result, err)
			}
			current, err := BuildPlan(ctx, root, targets)
			if err != nil {
				t.Fatal(err)
			}
			if mutation == "unsafe-parent" {
				if err := os.Rename(filepath.Join(root, "nested"), filepath.Join(root, "moved")); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("moved", filepath.Join(root, "nested")); err != nil {
					t.Fatal(err)
				}
			} else {
				mustWriteTestFile(t, root, "nested/owned", "changed", 0o644)
			}
			before := snapshotTestTree(t, root)
			result, err := ReplayApplied(ctx, root, current, initial.TransactionID)
			if err == nil || result != (Result{}) || errors.Is(err, ErrReplayMismatch) != (mutation == "content") {
				t.Fatalf("observation error classification: %#v %v", result, err)
			}
			if mutation == "unsafe-parent" && !strings.Contains(err.Error(), "symlink or non-directory") {
				t.Fatal("native observation error was erased")
			}
			if !reflect.DeepEqual(before, snapshotTestTree(t, root)) {
				t.Fatal("replay mutated the repository")
			}
		})
	}
	for _, state := range []string{"valid", "stale", "pending", "busy", "wrong-id", "other-desired-state", "legacy-receipt", "descriptive", "changed-plan", "cancelled"} {
		t.Run(state, func(t *testing.T) {
			root := t.TempDir()
			mustWriteTestFile(t, root, "a", "old", 0o644)
			targets := []Target{{Path: "a", Absent: true}}
			initial, err := BuildPlan(context.Background(), root, targets)
			if err != nil {
				t.Fatal(err)
			}
			if result, err := Apply(context.Background(), root, initial); err != nil || result.State != StateApplied {
				t.Fatalf("initial: %#v %v", result, err)
			}
			current, err := BuildPlan(context.Background(), root, targets)
			if err != nil {
				t.Fatal(err)
			}
			expected := initial.TransactionID
			ctx := context.Background()
			switch state {
			case "stale":
				mustWriteTestFile(t, root, "a", "foreign", 0o644)
			case "pending":
				pending, err := BuildPlan(ctx, root, []Target{{Path: "b", Mode: 0o644, Content: []byte("pending")}})
				if err != nil {
					t.Fatal(err)
				}
				leaveInterruptedPrefix(t, root, pending, 0)
				if historical, err := ReadTerminalResult(ctx, root, initial.TransactionID); err != nil || historical.State != StateApplied {
					t.Fatalf("historical receipt should exist beside pending: %#v %v", historical, err)
				}
			case "busy":
				handle, _, err := openRepository(root)
				if err != nil {
					t.Fatal(err)
				}
				defer handle.Close()
				lock, err := acquireTransactionLock(handle)
				if err != nil {
					t.Fatal(err)
				}
				defer lock.release()
			case "wrong-id":
				expected = "sha256:" + strings.Repeat("f", 64)
			case "other-desired-state":
				current, err = BuildPlan(ctx, root, []Target{{Path: "unrelated", Absent: true}})
				if err != nil {
					t.Fatal(err)
				}
			case "legacy-receipt":
				rewriteTerminalAsLegacy(t, root, terminalTombstonePath(expected, StateApplied))
			case "descriptive":
				current = readmittedConstructionPlan(t, current)
			case "changed-plan":
				current = initial
			case "cancelled":
				cancelled, cancel := context.WithCancel(ctx)
				cancel()
				ctx = cancelled
			}
			before := snapshotTestTree(t, root)
			result, err := ReplayApplied(ctx, root, current, expected)
			if state == "valid" {
				want := Result{State: StateAlreadySatisfied, AppliedCountKnown: true, TransactionID: expected}
				if err != nil || result != want {
					t.Fatalf("replay: %#v %v", result, err)
				}
			} else if err == nil {
				t.Fatalf("invalid replay passed: %#v", result)
			}
			if state == "pending" && !errors.Is(err, ErrRecoveryRequired) || state == "busy" && !errors.Is(err, ErrBusy) || state == "cancelled" && !errors.Is(err, context.Canceled) {
				t.Fatalf("lost precise state: %v", err)
			}
			if !reflect.DeepEqual(before, snapshotTestTree(t, root)) {
				t.Fatal("read-only replay changed repository")
			}
		})
	}
}

func testReplayAggregateByteBudget(t *testing.T) {
	for _, size := range []int{MaximumAggregateBytes/2 - 1, MaximumAggregateBytes / 2, MaximumAggregateBytes/2 + 1, MaximumAggregateBytes} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			root := t.TempDir()
			var targets []Target
			for remaining := size; remaining > 0; remaining -= MaximumFileBytes {
				targets = append(targets, Target{
					Path: fmt.Sprintf("record-%02d", len(targets)), Mode: 0o644,
					Content: make([]byte, min(remaining, MaximumFileBytes)),
				})
			}
			initial, err := BuildPlan(t.Context(), root, targets)
			if err != nil {
				t.Fatal(err)
			}
			if result, err := Apply(t.Context(), root, initial); err != nil || result.State != StateApplied {
				t.Fatalf("initial apply: %#v %v", result, err)
			}
			current, err := BuildPlan(t.Context(), root, targets)
			if err != nil || changedCount(current) != 0 || current.DesiredStateID != initial.DesiredStateID {
				t.Fatalf("unchanged plan failed: %v", err)
			}
			copy := clonePlan(current)
			for i, op := range current.Operations {
				cloned := copy.Operations[i]
				if &op.beforeContent[0] != &op.afterContent[0] || &cloned.beforeContent[0] != &cloned.afterContent[0] ||
					&op.beforeContent[0] == &cloned.beforeContent[0] || &op.afterContent[0] == &targets[i].Content[0] {
					t.Fatal("each unchanged operation must own one independent payload")
				}
			}
			if _, err := admitJournal(journalValue(current)); err != nil {
				t.Fatalf("journal disagrees with native plan: %v", err)
			}
			for _, version := range []json.Number{"1", "2"} {
				legacy := current
				legacy.version = version
				if version == "2" {
					// v2 requires an absence. An unchanged absence adds zero bytes.
					legacy.Operations = append([]Operation(nil), current.Operations...)
					legacy.Operations = append(legacy.Operations, Operation{Action: ActionUnchanged, Path: "z-absent"})
				}
				refreshPlanIdentity(t, &legacy)
				_, err := admitJournal(journalValue(legacy))
				if (err != nil) != (size > MaximumAggregateBytes/2) || err != nil && !strings.Contains(err.Error(), "aggregate byte limit") {
					t.Fatalf("legacy v%s byte boundary changed: %v", version, err)
				}
			}
			if _, err := ReplayApplied(cancelledContext(), root, current, initial.TransactionID); !errors.Is(err, context.Canceled) {
				t.Fatalf("cancelled replay: %v", err)
			}
			want := Result{State: StateAlreadySatisfied, AppliedCountKnown: true, TransactionID: initial.TransactionID}
			if result, err := ReplayApplied(t.Context(), root, current, initial.TransactionID); err != nil || result != want {
				t.Fatalf("retained replay: %#v %v", result, err)
			}
			if size != MaximumAggregateBytes {
				return
			}
			for _, change := range []string{"create", "mode", "replace"} {
				changed := append([]Target(nil), targets...)
				switch change {
				case "create":
					changed = append(changed, Target{Path: "extra", Content: []byte("x"), Mode: 0o644})
				case "mode":
					changed[0].Mode = 0o600
				case "replace":
					changed[0].Content = []byte("x")
				}
				if _, err := BuildPlan(t.Context(), root, changed); err == nil || !strings.Contains(err.Error(), "aggregate byte limit") {
					t.Fatalf("%s escaped the aggregate byte limit: %v", change, err)
				}
			}
			// A deletion costs just its before-image. The mixed journal at
			// the exact limit must still support interrupted publication.
			targets[0] = Target{Path: targets[0].Path, Absent: true}
			deletion, err := BuildPlan(t.Context(), root, targets)
			if err != nil || deletion.Operations[0].Action != ActionDelete {
				t.Fatalf("delete must fit exactly: %v", err)
			}
			leaveInterruptedPrefix(t, root, deletion, 0)
			result, err := Recover(t.Context(), root, deletion.TransactionID, RecoveryResume)
			if err != nil || result.State != StateApplied || result.AppliedCount != 1 {
				t.Fatalf("recover at aggregate limit: %#v %v", result, err)
			}
			if _, err := os.Stat(filepath.Join(root, targets[0].Path)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("recovered deletion did not remove the target: %v", err)
			}
		})
	}
}

func TestApplyRequiresReceiptForPreviouslyChangedTargets(t *testing.T) {
	for _, scenario := range []string{"absent", "legacy", "applied", "replaced"} {
		t.Run(scenario, func(t *testing.T) {
			ctx, root := t.Context(), t.TempDir()
			targets := []Target{{Path: "a", Content: []byte("current"), Mode: 0o644}}
			plan, err := BuildPlan(ctx, root, targets)
			if err != nil {
				t.Fatal(err)
			}
			if scenario == "absent" {
				mustWriteTestFile(t, root, "a", "current", 0o644)
			} else {
				if result, err := Apply(ctx, root, plan); err != nil || result.State != StateApplied {
					t.Fatalf("first apply: %#v %v", result, err)
				}
				switch scenario {
				case "legacy":
					rewriteTerminalAsLegacy(t, root, terminalTombstonePath(plan.TransactionID, StateApplied))
				case "replaced":
					other, err := BuildPlan(ctx, root, []Target{{Path: "other", Mode: 0o644}})
					if err != nil {
						t.Fatal(err)
					}
					if result, err := Apply(ctx, root, other); err != nil || result.State != StateApplied {
						t.Fatalf("other apply: %#v %v", result, err)
					}
				}
			}
			before := snapshotTestTree(t, root)
			result, err := Apply(ctx, root, plan)
			if scenario == "applied" {
				want := Result{State: StateAlreadySatisfied, AppliedCountKnown: true, TransactionID: plan.TransactionID}
				if result != want || err != nil {
					t.Fatalf("lost acknowledgement: %#v %v", result, err)
				}
			} else if !errors.Is(err, ErrReplayMismatch) || result != (Result{}) {
				t.Errorf("acknowledged without matching receipt: %#v %v", result, err)
			}
			if !reflect.DeepEqual(before, snapshotTestTree(t, root)) {
				t.Fatal("retry changed repository")
			}
			current, err := BuildPlan(ctx, root, targets)
			if err != nil {
				t.Fatal(err)
			}
			if result, err := Apply(ctx, root, current); err != nil || result.State != StateAlreadySatisfied || result.TransactionID != current.TransactionID {
				t.Fatalf("fresh no-op: %#v %v", result, err)
			}
		})
	}
}
