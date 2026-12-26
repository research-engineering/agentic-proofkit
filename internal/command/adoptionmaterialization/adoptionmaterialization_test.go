package adoptionmaterialization

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/research-engineering/agentic-proofkit/internal/command/adoptionplan"
	"github.com/research-engineering/agentic-proofkit/internal/command/repositoryinventory"
	"github.com/research-engineering/agentic-proofkit/internal/command/requirementbinding"
	"github.com/research-engineering/agentic-proofkit/internal/command/requirementsourceadmission"
	"github.com/research-engineering/agentic-proofkit/internal/command/testevidenceinventory"
	"github.com/research-engineering/agentic-proofkit/internal/kernel/admission"
	"github.com/research-engineering/agentic-proofkit/internal/kernel/cliexec"
	"github.com/research-engineering/agentic-proofkit/internal/kernel/digest"
	"github.com/research-engineering/agentic-proofkit/internal/kernel/repositorytransaction"
	"github.com/research-engineering/agentic-proofkit/internal/kernel/stablejson"
)

func TestMaterializationWholeChainIsCanonicalAndOwnerClosed(t *testing.T) {
	t.Run("bounded plan text", testBoundedPlanText)
	root := t.TempDir()
	request := validRequest(t, root)

	plan, err := BuildPlan(context.Background(), request, root)
	if err != nil {
		t.Fatalf("BuildPlan() error = %v", err)
	}
	planRaw := jsonRoundTripValue(t, plan.JSONValue()).(map[string]any)
	if planRaw["schemaVersion"] != json.Number("1") || planRaw["transaction"].(map[string]any)["schemaVersion"] != json.Number("3") {
		t.Fatal("outer adoption v1 did not carry the fresh nested transaction v3")
	}
	if admitted, err := AdmitPlanOutput(planRaw); err != nil || admitted.Transaction.TransactionID != plan.Transaction.TransactionID {
		t.Fatalf("AdmitPlanOutput() plan=%#v error=%v", admitted, err)
	}
	planBytes, err := stablejson.Marshal(plan.JSONValue())
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"Pilot materialization preserves admitted requirement meaning", "go test ./internal/pilot"} {
		if bytes.Contains(planBytes, []byte(forbidden)) {
			t.Fatalf("plan disclosed payload %q: %s", forbidden, planBytes)
		}
	}
	if _, err := os.Stat(filepath.Join(root, ".agentic-proofkit")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("read-only plan created transaction state: %v", err)
	}

	receipt, exitCode, err := Apply(context.Background(), request, root, plan.Transaction.TransactionID, plan.Transaction.DesiredStateID)
	if err != nil || exitCode != 0 || receipt.State != ReceiptStatePassed || receipt.TransactionResult == nil || receipt.TransactionResult.State != repositorytransaction.StateApplied {
		t.Fatalf("Apply() receipt=%#v exit=%d err=%v", receipt, exitCode, err)
	}
	if admitted, err := AdmitReceiptOutput(jsonRoundTripValue(t, receipt.JSONValue())); err != nil || admitted.ReceiptID != receipt.ReceiptID {
		t.Fatalf("AdmitReceiptOutput() receipt=%#v error=%v", admitted, err)
	}

	sourceRaw := readJSON(t, filepath.Join(root, "docs/specs/pilot/requirements.v2.json"))
	source, err := requirementsourceadmission.Evaluate(sourceRaw)
	if err != nil || source.ExitCode != 0 {
		t.Fatalf("materialized source admission=%#v err=%v", source, err)
	}
	bindingRaw := readJSON(t, filepath.Join(root, "proofkit/requirement-bindings.json"))
	binding, err := requirementbinding.Build(bindingRaw)
	if err != nil || binding.Record.State != "passed" {
		t.Fatalf("materialized binding admission=%#v err=%v", binding, err)
	}
	inventoryRaw := readJSON(t, filepath.Join(root, "proofkit/test-evidence-inventory.json"))
	inventory, err := testevidenceinventory.EvaluateDirect(inventoryRaw)
	if err != nil || inventory.ExitCode != 0 {
		t.Fatalf("materialized inventory admission=%#v err=%v", inventory, err)
	}
	manifestRaw := readJSON(t, filepath.Join(root, ProjectManifestPath))
	manifest, err := AdmitManifest(manifestRaw)
	if err != nil || manifest.ProjectID != "pilot.project" || len(manifest.Routes) != 3 {
		t.Fatalf("materialized manifest=%#v err=%v", manifest, err)
	}
}

func testBoundedPlanText(t *testing.T) {
	root := t.TempDir()
	raw := validRequest(t, root)
	sources := raw["requirementSources"].([]any)
	for _, count := range []int{1, MaximumRequirementSources} {
		for len(sources) < count {
			source := maps.Clone(sources[0].(map[string]any))
			source["sourceId"] = fmt.Sprintf("pilot.extra%d", len(sources))
			source["specPackagePath"] = fmt.Sprintf("docs/specs/%sextra%d", strings.Repeat(strings.Repeat("domain-", 12)+"/", 8), len(sources))
			source["groups"] = []any{}
			sources = append(sources, source)
		}
		raw["requirementSources"] = sources
		plan, err := BuildPlan(t.Context(), raw, root)
		if err != nil {
			t.Fatal(err)
		}
		text, err := RenderPlanText(plan)
		if err != nil || len(text) > MaximumTextBytes || strings.Count(text, "\n") > MaximumTextLines {
			t.Fatalf("plan text size=%d: %v", len(text), err)
		}
		tx := plan.Transaction
		header := fmt.Sprintf("Adoption materialization plan\nState: ready\nProject: %s\nTransaction: %s\nDesired state: %s\nOperations: %d\n", plan.ProjectID, tx.TransactionID, tx.DesiredStateID, len(tx.Operations))
		visible := strings.Count(text, "\n- ")
		omitted := len(tx.Operations) - visible
		if visible == 0 || omitted < 0 || (omitted > 0) != (count > 1) {
			t.Fatalf("unexpected omission count %d for %d sources", omitted, count)
		}
		var expected strings.Builder
		expected.WriteString(header)
		for _, op := range tx.Operations[:visible] {
			fmt.Fprintf(&expected, "- %s %s\n", op.Action, op.Path)
		}
		if omitted > 0 {
			fmt.Fprintf(&expected, "Omitted operations: %d. Review the full plan with --format json before applying.\n", omitted)
		}
		if text != expected.String() {
			t.Fatal("plan text lost its identities, operation prefix or exact omission notice")
		}
	}
}

func TestMaterializationNestedLegacyTransactionRemainsDescriptive(t *testing.T) {
	root := t.TempDir()
	plan, err := BuildPlan(context.Background(), validRequest(t, root), root)
	if err != nil {
		t.Fatal(err)
	}
	wire := jsonRoundTripValue(t, plan.JSONValue()).(map[string]any)
	transaction := wire["transaction"].(map[string]any)
	bindLegacyTransaction(t, transaction)
	retained, err := AdmitPlanOutput(wire)
	if err != nil || retained.Transaction.JSONValue()["schemaVersion"] != json.Number("1") {
		t.Fatalf("nested legacy admission: %v", err)
	}
	if _, err := repositorytransaction.Apply(context.Background(), root, retained.Transaction); err == nil {
		t.Fatal("nested descriptive legacy plan gained native authority")
	}
	transaction["schemaVersion"] = json.Number("3")
	if _, err := AdmitPlanOutput(wire); err == nil {
		t.Fatal("nested version forgery retained old identities")
	}
}

func bindLegacyTransaction(t *testing.T, transaction map[string]any) {
	t.Helper()
	var err error
	transaction["schemaVersion"] = json.Number("1")
	targets := []any{}
	for _, raw := range transaction["operations"].([]any) {
		operation := raw.(map[string]any)
		targets = append(targets, map[string]any{"after": operation["after"], "path": operation["path"]})
	}
	transaction["desiredStateId"], err = digest.StableJSONSHA256Ref(map[string]any{"desiredStateKind": "proofkit.repository-desired-state", "rootId": transaction["rootId"], "schemaVersion": json.Number("1"), "targets": targets})
	if err != nil {
		t.Fatal(err)
	}
	identity := map[string]any{}
	for key, value := range transaction {
		if key != "transactionId" && key != "transactionKind" && key != "nonClaims" {
			identity[key] = value
		}
	}
	transaction["transactionId"], err = digest.StableJSONSHA256Ref(identity)
	if err != nil {
		t.Fatal(err)
	}
}

func TestMaterializationLegacyPlanUsesHistoricalTargetPrefixes(t *testing.T) {
	// These distinct legacy directory keys merge under canonical caseless
	// matching. The current manifest and a retained v1 plan differ intentionally.
	const binding = "docs/s\u015b/binding.json"
	const previous = "docs/t/inventory.json"
	const historical = "docs/\u00df\u0301/inventory.json"
	root := t.TempDir()
	raw := validRequest(t, root)
	raw["requirementProofBinding"].(map[string]any)["path"] = binding
	source := raw["requirementSources"].([]any)[0].(map[string]any)
	materializationSourceMember(source)["fields"].(map[string]any)["proofBindingRefs"] = []any{binding}
	raw["testEvidenceInventory"].(map[string]any)["path"] = previous
	plan, err := BuildPlan(t.Context(), raw, root)
	if err != nil {
		t.Fatal(err)
	}
	for i, route := range plan.Manifest.Routes {
		if route.Path == previous {
			plan.Manifest.Routes[i].Path = historical
		}
	}
	plan.Manifest.ManifestID, err = digest.StableJSONSHA256Ref(plan.Manifest.identityValue())
	if err != nil {
		t.Fatal(err)
	}
	content, err := stablejson.Marshal(plan.Manifest.JSONValue())
	if err != nil {
		t.Fatal(err)
	}
	wire := plan.JSONValue()
	tx := wire["transaction"].(map[string]any)
	dirs := tx["createdDirectories"].([]any)
	for i, dir := range dirs {
		if dir == "docs/t" {
			dirs[i] = "docs/\u00df\u0301"
		}
	}
	for _, raw := range tx["operations"].([]any) {
		op := raw.(map[string]any)
		switch op["path"] {
		case previous:
			op["path"] = historical
		case ProjectManifestPath:
			after := op["after"].(map[string]any)
			after["sha256"] = digest.SHA256BytesRef(content)
			after["byteCount"] = json.Number(fmt.Sprint(len(content)))
		}
	}
	bindLegacyTransaction(t, tx)
	if _, err := AdmitPlanOutput(wire); err != nil {
		t.Fatalf("legacy plan: %v", err)
	}
	if _, err := AdmitManifest(plan.Manifest.JSONValue()); err == nil {
		t.Fatal("standalone manifest admitted conflicting current prefixes")
	}
}

func TestMaterializationAdmissionRejectsCoherentOmittedRoute(t *testing.T) {
	root := t.TempDir()
	raw := validRequest(t, root)
	plan, err := BuildPlan(t.Context(), raw, root)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AdmitPlanOutput(plan.JSONValue()); err != nil {
		t.Fatal(err)
	}
	request, err := admitRequest(raw)
	if err != nil {
		t.Fatal(err)
	}
	children, err := childArtifacts(request)
	if err != nil || len(children) < 2 {
		t.Fatalf("fixture children: %d %v", len(children), err)
	}
	manifest, err := stablejson.Marshal(plan.Manifest.JSONValue())
	if err != nil {
		t.Fatal(err)
	}
	targets := []repositorytransaction.Target{{Path: ProjectManifestPath, Content: manifest, Mode: 0644}}
	for _, child := range children[1:] {
		targets = append(targets, repositorytransaction.Target{Path: child.Path, Content: child.Content, Mode: 0644})
	}
	reduced, err := repositorytransaction.BuildPlan(t.Context(), root, targets)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repositorytransaction.AdmitPlanOutput(reduced.JSONValue()); err != nil {
		t.Fatalf("reduced fixture is not independently canonical: %v", err)
	}
	const want = "adoption materialization manifest routes do not close the transaction target set"
	if err := validatePlanRouteClosure(plan.Manifest, reduced); err == nil || err.Error() != want {
		t.Fatalf("route-specific guard missed coherent omitted route: %v", err)
	}
	wire := plan.JSONValue()
	wire["transaction"] = reduced.JSONValue()
	if _, err := AdmitPlanOutput(wire); err == nil || err.Error() != want {
		t.Fatalf("whole-operation route guard missed coherent omitted route: %v", err)
	}
}

func TestMaterializationOutputAdmissionRejectsCrossOwnerMutants(t *testing.T) {
	root := t.TempDir()
	request := validRequest(t, root)
	plan, err := BuildPlan(context.Background(), request, root)
	if err != nil {
		t.Fatal(err)
	}
	planMutant := jsonRoundTripValue(t, plan.JSONValue()).(map[string]any)
	transaction := planMutant["transaction"].(map[string]any)
	operations := transaction["operations"].([]any)
	transaction["operations"] = operations[1:]
	if _, err := AdmitPlanOutput(planMutant); err == nil {
		t.Fatal("AdmitPlanOutput() admitted a transaction that omitted a manifest route")
	}

	requestRecord, err := admitRequest(request)
	if err != nil {
		t.Fatal(err)
	}
	children, err := childArtifacts(requestRecord)
	if err != nil {
		t.Fatal(err)
	}
	forgedManifest := plan.Manifest
	forgedManifest.Routes = append([]Route(nil), plan.Manifest.Routes...)
	forgedManifest.Routes[0].ArtifactID = digest.SHA256BytesRef([]byte("forged artifact identity"))
	forgedManifest.ManifestID, err = digest.StableJSONSHA256Ref(forgedManifest.identityValue())
	if err != nil {
		t.Fatal(err)
	}
	manifestContent, err := stablejson.Marshal(forgedManifest.JSONValue())
	if err != nil {
		t.Fatal(err)
	}
	artifacts := append(append([]artifact(nil), children...), artifact{
		Content: manifestContent, ID: forgedManifest.ManifestID, Kind: ArtifactProjectManifest, Path: ProjectManifestPath,
	})
	targets := make([]repositorytransaction.Target, 0, len(artifacts))
	for _, item := range artifacts {
		targets = append(targets, repositorytransaction.Target{Content: item.Content, Mode: 0o644, Path: item.Path})
	}
	forgedTransaction, err := repositorytransaction.BuildPlan(context.Background(), root, targets)
	if err != nil {
		t.Fatal(err)
	}
	forgedPlan := plan
	forgedPlan.Manifest = forgedManifest
	forgedPlan.Transaction = forgedTransaction
	if _, err := AdmitPlanOutput(forgedPlan.JSONValue()); err == nil {
		t.Fatal("AdmitPlanOutput() admitted a route identity that did not match its target bytes")
	}

	receipt, exitCode, err := Apply(context.Background(), request, root, plan.Transaction.TransactionID, plan.Transaction.DesiredStateID)
	if err != nil || exitCode != 0 {
		t.Fatalf("Apply() receipt=%#v exit=%d error=%v", receipt, exitCode, err)
	}
	receiptMutant := jsonRoundTripValue(t, receipt.JSONValue()).(map[string]any)
	receiptMutant["state"] = ReceiptStateBlocked
	identity := cloneValue(t, receiptMutant).(map[string]any)
	delete(identity, "receiptId")
	receiptMutant["receiptId"], err = digest.StableJSONSHA256Ref(identity)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AdmitReceiptOutput(receiptMutant); err == nil {
		t.Fatal("AdmitReceiptOutput() admitted a state that contradicted its transaction result")
	}
}

func TestReceiptAdmissionRejectsOperationAttributionMutants(t *testing.T) {
	transactionID := "sha256:" + strings.Repeat("a", 64)
	desiredStateID := "sha256:" + strings.Repeat("b", 64)
	for _, id := range []string{"sha256:" + strings.Repeat("c", 64), transactionID, ""} {
		pending := &repositorytransaction.RecoveryRequiredError{TransactionID: id}
		result, code, err := pendingReceipt(OperationApply, transactionID, desiredStateID, pending, nil)
		if err != nil || code != 1 {
			t.Fatalf("pending receipt=%#v code=%d err=%v", result, code, err)
		}
		receipt, err := AdmitReceiptOutput(jsonRoundTripValue(t, result.JSONValue()))
		if err != nil || receipt.ExpectedTransactionID != transactionID || receipt.TransactionResult == nil || receipt.TransactionResult.TransactionID != id {
			t.Fatalf("pending receipt identity changed: %#v %v", receipt, err)
		}
		text, err := RenderReceiptText(receipt)
		if err != nil || !strings.Contains(text, "\nExpected transaction: "+transactionID+"\n") ||
			strings.Contains(text, "Pending transaction:") != (id != "") || id != "" && !strings.Contains(text, "\nPending transaction: "+id+"\n") {
			t.Fatalf("pending transaction %q: %q, %v", id, text, err)
		}
	}
	tests := []Receipt{
		{
			ExpectedDesiredStateID: desiredStateID,
			ExpectedTransactionID:  transactionID,
			NonClaims:              mergedNonClaims(nil),
			Operation:              OperationApply,
			State:                  ReceiptStatePassed,
			TransactionResult: &repositorytransaction.Result{
				AppliedCount: 1, AppliedCountKnown: true, RecoveredBy: repositorytransaction.RecoveryResume,
				State: repositorytransaction.StateApplied, TransactionID: transactionID,
			},
		},
		{
			ExpectedTransactionID: transactionID,
			NonClaims:             mergedNonClaims(nil),
			Operation:             OperationRecover,
			State:                 ReceiptStatePassed,
			TransactionResult: &repositorytransaction.Result{
				AppliedCount: 1, AppliedCountKnown: true, State: repositorytransaction.StateApplied, TransactionID: transactionID,
			},
		},
		{
			ExpectedTransactionID: transactionID,
			FailureClass:          "cleanup_failed",
			NonClaims:             mergedNonClaims(nil),
			Operation:             OperationRecover,
			State:                 ReceiptStateCleanupRequired,
			TransactionResult: &repositorytransaction.Result{
				FailureClass: "cleanup_failed", State: repositorytransaction.StateCleanupRequired, TransactionID: transactionID,
			},
		},
		{
			ExpectedTransactionID: transactionID,
			FailureClass:          "ambiguous_target_state",
			NonClaims:             mergedNonClaims(nil),
			Operation:             OperationRecover,
			State:                 ReceiptStateRecoveryRequired,
			TransactionResult: &repositorytransaction.Result{
				FailureClass: "ambiguous_target_state", State: repositorytransaction.StateRecoveryRequired,
				TransactionID: "sha256:" + strings.Repeat("c", 64),
			},
		},
		{
			ExpectedTransactionID: transactionID,
			FailureClass:          "ambiguous_target_state",
			NonClaims:             mergedNonClaims(nil),
			Operation:             OperationRecover,
			State:                 ReceiptStateRecoveryRequired,
			TransactionResult: &repositorytransaction.Result{
				AppliedCount: 1, AppliedCountKnown: true, FailureClass: "ambiguous_target_state",
				State: repositorytransaction.StateRecoveryRequired,
			},
		},
	}
	for index := range tests {
		identity := tests[index].identityValue()
		receiptID, err := digest.StableJSONSHA256Ref(identity)
		if err != nil {
			t.Fatal(err)
		}
		tests[index].ReceiptID = receiptID
		if _, err := AdmitReceiptOutput(jsonRoundTripValue(t, tests[index].JSONValue())); err == nil {
			t.Fatalf("AdmitReceiptOutput() admitted operation-attribution mutant %d", index)
		}
	}
}

func TestRecoveryWithUnknownJournalIdentityCannotPass(t *testing.T) {
	root := t.TempDir()
	active := filepath.Join(root, ".agentic-proofkit", "transactions", "active")
	if err := os.MkdirAll(active, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, directory := range []string{filepath.Join(root, ".agentic-proofkit"), filepath.Join(root, ".agentic-proofkit", "transactions"), active} {
		if err := os.Chmod(directory, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(active, "journal.tmp"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	transactionID := "sha256:" + strings.Repeat("c", 64)
	receipt, exitCode, err := Recover(context.Background(), root, transactionID, repositorytransaction.RecoveryRollback)
	if err != nil || exitCode != 1 || receipt.State != ReceiptStateRecoveryRequired || receipt.TransactionResult == nil || receipt.TransactionResult.TransactionID != "" {
		t.Fatalf("Recover() receipt=%#v exit=%d error=%v", receipt, exitCode, err)
	}
	if _, err := AdmitReceiptOutput(jsonRoundTripValue(t, receipt.JSONValue())); err != nil {
		t.Fatalf("AdmitReceiptOutput() rejected the fail-closed recovery receipt: %v", err)
	}
}

func jsonRoundTripValue(t *testing.T, value any) any {
	t.Helper()
	content, err := stablejson.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := admission.DecodeJSON(bytes.NewReader(content), int64(len(content)))
	if err != nil {
		t.Fatal(err)
	}
	return decoded
}

func TestMaterializationRejectsRetiredRequestBeforeRepositoryRead(t *testing.T) {
	root := t.TempDir()
	request := validRequest(t, root)
	request["schemaVersion"] = json.Number("1")
	if _, err := BuildPlan(context.Background(), request, filepath.Join(root, "missing")); err == nil || !strings.Contains(err.Error(), "request identity is invalid") {
		t.Fatalf("retired request reached repository read: %v", err)
	}
}

func TestApplyBlocksStaleMutationButAcceptsLostAcknowledgementRetry(t *testing.T) {
	root := t.TempDir()
	request := validRequest(t, root)
	initial, err := BuildPlan(context.Background(), request, root)
	if err != nil {
		t.Fatal(err)
	}

	changed := cloneRequest(t, request)
	source := changed["requirementSources"].([]any)[0].(map[string]any)
	requirement := materializationSourceMember(source)
	requirement["statementCompletion"] = "Pilot materialization preserves revised admitted requirement meaning."
	blocked, exitCode, err := Apply(context.Background(), changed, root, initial.Transaction.TransactionID, initial.Transaction.DesiredStateID)
	if err != nil || exitCode != 1 || blocked.State != ReceiptStateBlocked || blocked.FailureClass != "desired_state_identity_mismatch" || blocked.TransactionResult != nil {
		t.Fatalf("stale Apply() receipt=%#v exit=%d err=%v", blocked, exitCode, err)
	}
	if _, err := os.Stat(filepath.Join(root, "docs")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale apply mutated repository: %v", err)
	}

	first, exitCode, err := Apply(context.Background(), request, root, initial.Transaction.TransactionID, initial.Transaction.DesiredStateID)
	if err != nil || exitCode != 0 || first.State != ReceiptStatePassed {
		t.Fatalf("first Apply() receipt=%#v exit=%d err=%v", first, exitCode, err)
	}
	retry, exitCode, err := Apply(context.Background(), request, root, initial.Transaction.TransactionID, initial.Transaction.DesiredStateID)
	if err != nil || exitCode != 0 || retry.State != ReceiptStatePassed || retry.TransactionResult == nil || retry.TransactionResult.State != repositorytransaction.StateAlreadySatisfied {
		t.Fatalf("retry Apply() receipt=%#v exit=%d err=%v", retry, exitCode, err)
	}
	if retry.ExpectedTransactionID != initial.Transaction.TransactionID || retry.ExpectedDesiredStateID != initial.Transaction.DesiredStateID || retry.TransactionResult.TransactionID != initial.Transaction.TransactionID {
		t.Fatalf("retry was not bound to the retained terminal transaction: %#v", retry)
	}
	wrongTransaction := "sha256:" + strings.Repeat("1", 64)
	blocked, exitCode, err = Apply(context.Background(), request, root, wrongTransaction, initial.Transaction.DesiredStateID)
	if err != nil || exitCode != 1 || blocked.FailureClass != "transaction_identity_mismatch" {
		t.Fatalf("wrong-transaction retry receipt=%#v exit=%d err=%v", blocked, exitCode, err)
	}
	wrongDesired := "sha256:" + strings.Repeat("0", 64)
	blocked, exitCode, err = Apply(context.Background(), request, root, initial.Transaction.TransactionID, wrongDesired)
	if err != nil || exitCode != 1 || blocked.FailureClass != "desired_state_identity_mismatch" {
		t.Fatalf("wrong desired-state Apply() receipt=%#v exit=%d err=%v", blocked, exitCode, err)
	}
}

func TestTerminalReplayClassificationPreservesDistinctOutcomes(t *testing.T) {
	transactionID := "sha256:" + strings.Repeat("a", 64)
	operational := errors.New("native observation failed")
	tests := []struct {
		name             string
		result           repositorytransaction.Result
		err              error
		wantFailureClass string
		wantError        error
		wantState        string
	}{
		{name: "admitted replay", result: repositorytransaction.Result{AppliedCountKnown: true, State: repositorytransaction.StateAlreadySatisfied, TransactionID: transactionID}, wantState: repositorytransaction.StateAlreadySatisfied},
		{name: "historical result only", result: repositorytransaction.Result{AppliedCount: 3, AppliedCountKnown: true, RecoveredBy: repositorytransaction.RecoveryResume, State: repositorytransaction.StateApplied, TransactionID: transactionID}, wantFailureClass: "transaction_identity_mismatch"},
		{name: "read cleanup", err: repositorytransaction.ErrReadCleanup, wantError: repositorytransaction.ErrReadCleanup},
		{name: "busy", err: repositorytransaction.ErrBusy, wantFailureClass: "transaction_busy"},
		{name: "cancelled", err: context.Canceled, wantError: context.Canceled},
		{name: "deadline", err: context.DeadlineExceeded, wantError: context.DeadlineExceeded},
		{name: "absent", err: repositorytransaction.ErrReplayMismatch, wantFailureClass: "transaction_identity_mismatch"},
		{name: "operational", err: operational, wantError: operational},
		{name: "mismatch and cleanup", err: errors.Join(repositorytransaction.ErrReplayMismatch, repositorytransaction.ErrReadCleanup), wantError: repositorytransaction.ErrReadCleanup},
		{name: "busy and cleanup", err: errors.Join(repositorytransaction.ErrBusy, repositorytransaction.ErrReadCleanup), wantError: repositorytransaction.ErrReadCleanup},
		{name: "pending and cleanup", err: errors.Join(repositorytransaction.ErrRecoveryRequired, repositorytransaction.ErrReadCleanup), wantError: repositorytransaction.ErrReadCleanup},
		{name: "wrong terminal state", result: repositorytransaction.Result{AppliedCountKnown: true, State: repositorytransaction.StateRolledBack, TransactionID: transactionID}, wantFailureClass: "transaction_identity_mismatch"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result, failureClass, err := classifyTerminalReplay(test.result, test.err)
			if !errors.Is(err, test.wantError) || failureClass != test.wantFailureClass || result.State != test.wantState {
				t.Fatalf("classifyTerminalReplay() result=%#v failure=%q error=%v", result, failureClass, err)
			}
			if test.wantState == repositorytransaction.StateAlreadySatisfied && (result.AppliedCount != 0 || !result.AppliedCountKnown || result.RecoveredBy != "" || result.TransactionID != transactionID) {
				t.Fatalf("lost-ack replay result=%#v", result)
			}
		})
	}
}

func TestApplyDistinguishesStaleBeforeSnapshotFromDesiredState(t *testing.T) {
	root := t.TempDir()
	// The source plan observes docs/ so the later target edit leaves its
	// repository root unchanged and only the before-snapshot goes stale.
	if err := os.Mkdir(filepath.Join(root, "docs"), 0o755); err != nil {
		t.Fatal(err)
	}
	request := validRequest(t, root)
	initial, err := BuildPlan(context.Background(), request, root)
	if err != nil {
		t.Fatal(err)
	}
	existing := cloneRequest(t, request)["requirementSources"].([]any)[0].(map[string]any)
	materializationSourceMember(existing)["statementCompletion"] = "A different but owner-valid current invariant."
	content, err := stablejson.Marshal(existing)
	if err != nil {
		t.Fatal(err)
	}
	mustWrite(t, root, "docs/specs/pilot/requirements.v2.json", content)
	receipt, exitCode, err := Apply(context.Background(), request, root, initial.Transaction.TransactionID, initial.Transaction.DesiredStateID)
	if err != nil || exitCode != 1 || receipt.State != ReceiptStateBlocked || receipt.FailureClass != "transaction_identity_mismatch" {
		t.Fatalf("stale-before Apply() receipt=%#v exit=%d err=%v", receipt, exitCode, err)
	}
}

// A sourcePlan is admitted only as the decision the project manifest records
// or as an adopt plan of the repository root as it is now (pilot defect D14).
func TestSourcePlanMustBeRecordedOrObserveCurrentRoot(t *testing.T) {
	root := t.TempDir()
	request := validRequest(t, root)
	stale := func(label string, packet map[string]any) {
		t.Helper()
		for _, run := range []func() error{
			func() error { _, err := BuildPlan(context.Background(), packet, root); return err },
			func() error {
				_, _, err := Apply(context.Background(), packet, root, "sha256:"+strings.Repeat("1", 64), "sha256:"+strings.Repeat("2", 64))
				return err
			},
		} {
			if err := run(); err == nil || !strings.Contains(err.Error(), "sourcePlan is stale") {
				t.Fatalf("%s error=%v, want stale sourcePlan refusal", label, err)
			}
		}
	}
	freshPlan := func() any {
		t.Helper()
		inventory, err := repositoryinventory.Scan(context.Background(), root)
		if err != nil {
			t.Fatal(err)
		}
		plan, err := adoptionplan.Build(adoptionplan.IntentFresh, inventory, "")
		if err != nil {
			t.Fatal(err)
		}
		return plan.JSONValue()
	}

	mustWrite(t, root, "notes.txt", []byte("written after adopt plan\n"))
	stale("first adoption after a root change", request)
	if _, err := os.Stat(filepath.Join(root, ".agentic-proofkit")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale refusal created transaction state: %v", err)
	}
	request = cloneRequest(t, request)
	request["sourcePlan"] = freshPlan()
	initial, err := BuildPlan(context.Background(), request, root)
	if err != nil {
		t.Fatalf("plan of the current root: %v", err)
	}
	if _, exitCode, err := Apply(context.Background(), request, root, initial.Transaction.TransactionID, initial.Transaction.DesiredStateID); err != nil || exitCode != 0 {
		t.Fatalf("Apply() exit=%d err=%v", exitCode, err)
	}
	// The recorded decision stays admissible after the root changes.
	mustWrite(t, root, "more-notes.txt", []byte("written after materialization\n"))
	replan, err := BuildPlan(context.Background(), request, root)
	if err != nil || transactionHasChanges(replan.Transaction) {
		t.Fatalf("recorded plan replan changes=%v err=%v", err == nil && transactionHasChanges(replan.Transaction), err)
	}
	// A new decision on the current root replaces the recorded one.
	decided := cloneRequest(t, request)
	decided["sourcePlan"] = freshPlan()
	next, err := BuildPlan(context.Background(), decided, root)
	if err != nil {
		t.Fatalf("new plan of the current root: %v", err)
	}
	if _, exitCode, err := Apply(context.Background(), decided, root, next.Transaction.TransactionID, next.Transaction.DesiredStateID); err != nil || exitCode != 0 {
		t.Fatalf("Apply(new decision) exit=%d err=%v", exitCode, err)
	}
	// The superseded plan neither is recorded nor observes the current root.
	stale("superseded plan", request)
}

// The guide names every class of root change that makes an unrecorded source
// plan stale, and a change below the top level is not one of them.
func TestSourcePlanFreshnessGuideNamesEveryRootChange(t *testing.T) {
	guide := strings.Join(strings.Fields(InputGuide(cliexec.PathRenderer())), " ")
	for _, phrase := range []string{
		"the inventory changes when a top-level entry is added or removed",
		repositorytransaction.ControlRoot + "/ left by a rolled-back apply",
		"a recognized root file such as README.md, AGENTS.md, a manifest or a lockfile changes",
	} {
		if !strings.Contains(guide, phrase) {
			t.Fatalf("materialization guide does not state %q", phrase)
		}
	}
	edit := func(path string) func(string) {
		return func(root string) { mustWrite(t, root, path, []byte("after\n")) }
	}
	for name, test := range map[string]struct {
		change func(root string)
		stale  bool
	}{
		"added top-level entry":   {edit("scratch/notes.txt"), true},
		"removed top-level entry": {func(root string) { _ = os.Remove(filepath.Join(root, "go.sum")) }, true},
		"control root left by a rolled-back apply": {func(root string) {
			if err := os.Mkdir(filepath.Join(root, repositorytransaction.ControlRoot), 0o700); err != nil {
				t.Fatal(err)
			}
		}, true},
		"README.md":                {edit("README.md"), true},
		"AGENTS.md":                {edit("AGENTS.md"), true},
		"manifest":                 {edit("go.mod"), true},
		"lockfile":                 {edit("go.sum"), true},
		"file below the top level": {edit("docs/notes.md"), false},
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			for _, path := range []string{"AGENTS.md", "docs/notes.md", "go.mod", "go.sum"} {
				mustWrite(t, root, path, []byte("before\n"))
			}
			request := validRequest(t, root)
			test.change(root)
			_, err := BuildPlan(context.Background(), request, root)
			if stale := err != nil && strings.Contains(err.Error(), "sourcePlan is stale"); stale != test.stale || (!test.stale && err != nil) {
				t.Fatalf("BuildPlan error=%v, want stale=%v", err, test.stale)
			}
		})
	}
}

func TestApplyReportsObservedPendingTransaction(t *testing.T) {
	root := t.TempDir()
	request := validRequest(t, root)
	initial, err := BuildPlan(context.Background(), request, root)
	if err != nil {
		t.Fatal(err)
	}
	observedID := "sha256:" + strings.Repeat("a", 64)
	tombstone := filepath.Join(root, ".agentic-proofkit", "transactions", "gc-"+strings.TrimPrefix(observedID, "sha256:")+"-applied")
	if err := os.MkdirAll(tombstone, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Join(root, ".agentic-proofkit"), filepath.Join(root, ".agentic-proofkit", "transactions"), tombstone} {
		if err := os.Chmod(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(tombstone, "ready"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	receipt, exitCode, err := Apply(context.Background(), request, root, initial.Transaction.TransactionID, initial.Transaction.DesiredStateID)
	if err != nil || exitCode != 1 || receipt.State != ReceiptStateRecoveryRequired || receipt.TransactionResult == nil || receipt.TransactionResult.TransactionID != observedID {
		t.Fatalf("pending Apply() receipt=%#v exit=%d err=%v", receipt, exitCode, err)
	}
}

func TestMaterializationReplacesOnlyCompatibleOwnerRecords(t *testing.T) {
	root := t.TempDir()
	request := validRequest(t, root)
	initial, err := BuildPlan(context.Background(), request, root)
	if err != nil {
		t.Fatal(err)
	}
	if _, exitCode, err := Apply(context.Background(), request, root, initial.Transaction.TransactionID, initial.Transaction.DesiredStateID); err != nil || exitCode != 0 {
		t.Fatalf("initial Apply() exit=%d err=%v", exitCode, err)
	}

	changed := cloneRequest(t, request)
	requirement := materializationSourceMember(changed["requirementSources"].([]any)[0].(map[string]any))
	requirement["statementCompletion"] = "Pilot materialization preserves a reviewed replacement invariant."
	replacement, err := BuildPlan(context.Background(), changed, root)
	if err != nil {
		t.Fatalf("replacement BuildPlan() error = %v", err)
	}
	if _, exitCode, err := Apply(context.Background(), changed, root, replacement.Transaction.TransactionID, replacement.Transaction.DesiredStateID); err != nil || exitCode != 0 {
		t.Fatalf("replacement Apply() exit=%d err=%v", exitCode, err)
	}
	got := readJSON(t, filepath.Join(root, "docs/specs/pilot/requirements.v2.json")).(map[string]any)
	gotInvariant := materializationSourceMember(got)["statementCompletion"]
	if gotInvariant != requirement["statementCompletion"] {
		t.Fatalf("materialized invariant=%q, want %q", gotInvariant, requirement["statementCompletion"])
	}

	unknownRoot := t.TempDir()
	unknown := validRequest(t, unknownRoot)
	mustWrite(t, unknownRoot, "proofkit/requirement-bindings.json", []byte("{}\n"))
	if _, err := BuildPlan(context.Background(), unknown, unknownRoot); err == nil || !strings.Contains(err.Error(), "incompatible ownership") {
		t.Fatalf("BuildPlan(unknown owner) error=%v", err)
	}
	if _, err := os.Stat(filepath.Join(unknownRoot, ".agentic-proofkit")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("owner rejection created transaction state: %v", err)
	}
}

func TestMaterializationRejectsCrossRecordDriftAndManifestMutation(t *testing.T) {
	root := t.TempDir()
	request := validRequest(t, root)
	drifted := cloneRequest(t, request)
	binding := drifted["requirementProofBinding"].(map[string]any)["record"].(map[string]any)
	binding["requirements"].([]any)[0].(map[string]any)["ownerId"] = "pilot.other"
	if _, err := BuildPlan(context.Background(), drifted, root); err == nil || !strings.Contains(err.Error(), "projection does not match") {
		t.Fatalf("BuildPlan(drifted owner) error=%v", err)
	}

	plan, err := BuildPlan(context.Background(), request, root)
	if err != nil {
		t.Fatal(err)
	}
	manifest := cloneValue(t, plan.Manifest.JSONValue()).(map[string]any)
	manifest["routes"].([]any)[0].(map[string]any)["path"] = "../outside.json"
	if _, err := AdmitManifest(manifest); err == nil {
		t.Fatal("AdmitManifest() accepted root-escaping route")
	}

}

func TestMaterializationIdentifiersAreScopedByChildOwner(t *testing.T) {
	root := t.TempDir()
	request := validRequest(t, root)
	request["requirementSources"].([]any)[0].(map[string]any)["sourceId"] = "pilot.bindings"
	if _, err := BuildPlan(context.Background(), request, root); err != nil {
		t.Fatalf("BuildPlan(cross-owner identifier reuse) error=%v", err)
	}
}

func TestReceiptOutcomeIsOperationSpecific(t *testing.T) {
	tests := []struct {
		operation string
		state     string
		want      string
		exitCode  int
	}{
		{OperationApply, repositorytransaction.StateApplied, ReceiptStatePassed, 0},
		{OperationApply, repositorytransaction.StateAlreadySatisfied, ReceiptStatePassed, 0},
		{OperationApply, repositorytransaction.StateRolledBack, ReceiptStateFailed, 1},
		{OperationRecover, repositorytransaction.StateApplied, ReceiptStatePassed, 0},
		{OperationRecover, repositorytransaction.StateRolledBack, ReceiptStatePassed, 0},
		{OperationRecover, repositorytransaction.StateRecoveryRequired, ReceiptStateRecoveryRequired, 1},
		{OperationRecover, repositorytransaction.StateCleanupRequired, ReceiptStateCleanupRequired, 1},
		{OperationRecover, repositorytransaction.StateDurabilityUnknown, ReceiptStateDurabilityUnknown, 1},
	}
	for _, test := range tests {
		got, exitCode := receiptOutcome(test.operation, repositorytransaction.Result{State: test.state})
		if got != test.want || exitCode != test.exitCode {
			t.Fatalf("receiptOutcome(%s, %s)=(%s,%d), want (%s,%d)", test.operation, test.state, got, exitCode, test.want, test.exitCode)
		}
	}
}

func validRequest(t *testing.T, root string) map[string]any {
	t.Helper()
	mustWrite(t, root, "README.md", []byte("# Pilot\n"))
	inventory, err := repositoryinventory.Scan(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	sourcePlan, err := adoptionplan.Build(adoptionplan.IntentFresh, inventory, "")
	if err != nil {
		t.Fatal(err)
	}
	requirementNonClaims := []any{"Pilot requirement fixture does not prove rollout."}
	return map[string]any{
		"schemaVersion": json.Number("2"),
		"requestKind":   RequestKind,
		"requestId":     "pilot.materialization.request",
		"projectId":     "pilot.project",
		"sourcePlan":    sourcePlan.JSONValue(),
		"requirementSources": []any{map[string]any{
			"kind":            "proofkit.requirement-source",
			"schemaVersion":   json.Number("2"),
			"sourceId":        "pilot.requirements",
			"specPackagePath": "docs/specs/pilot",
			"sourceNonClaims": []any{"Pilot source fixture does not prove production readiness."},
			"groups": []any{map[string]any{
				"groupId": "RGRP-PILOT", "profileId": "", "statementStem": "", "sharedPremises": []any{},
				"members": []any{map[string]any{
					"requirementId":       "REQ-PILOT-001",
					"statementCompletion": "Pilot materialization preserves admitted requirement meaning.",
					"fields": map[string]any{
						"claimLevel":           "blocking",
						"deferral":             nil,
						"lifecycle":            map[string]any{"state": "active"},
						"nonClaimRefs":         []any{},
						"externalNonClaimRefs": []any{},
						"nonClaims":            requirementNonClaims,
						"ownerId":              "pilot.owner",
						"proofBindingRefs":     []any{"proofkit/requirement-bindings.json"},
						"riskClass":            "high",
						"updatePolicy": map[string]any{
							"requiresImpactDeclaration":  true,
							"requiresProofBindingReview": true,
							"reviewOwnerId":              "pilot.owner",
						},
					}}}}},
		}},
		"requirementProofBinding": map[string]any{
			"path": "proofkit/requirement-bindings.json",
			"record": map[string]any{
				"schemaVersion": json.Number("1"),
				"bindingId":     "pilot.bindings",
				"requirements": []any{map[string]any{
					"claimLevel":    "blocking",
					"nonClaims":     requirementNonClaims,
					"ownerId":       "pilot.owner",
					"proofState":    "witness_backed",
					"requirementId": "REQ-PILOT-001",
					"specPath":      "docs/specs/pilot/requirements.v2.json",
				}},
				"bindings": []any{map[string]any{
					"commandIds":         []any{"pilot.command.test"},
					"environmentClasses": []any{"local-go"},
					"requirementId":      "REQ-PILOT-001",
					"scenarioId":         "pilot.scenario.materialization",
					"witnessId":          "pilot.witness.materialization",
					"witnessKind":        "contract",
					"witnessPath":        "internal/pilot/materialization_test.go",
				}},
				"witnessCommands": []any{map[string]any{
					"command":            "go test ./internal/pilot",
					"commandId":          "pilot.command.test",
					"environmentClasses": []any{"local-go"},
				}},
				"selection": map[string]any{
					"changedPaths":   []any{},
					"ownerIds":       []any{},
					"requirementIds": []any{},
				},
				"nonClaims": []any{"Pilot binding fixture does not execute witnesses."},
			},
		},
		"testEvidenceInventory": map[string]any{
			"path": "proofkit/test-evidence-inventory.json",
			"record": map[string]any{
				"schemaVersion": json.Number("1"),
				"inventoryId":   "pilot.inventory",
				"authority":     "caller_owned_inventory",
				"entries": []any{map[string]any{
					"testId":             "pilot.test.materialization",
					"selector":           "go test ./internal/pilot -run TestMaterialization",
					"sourcePath":         "internal/pilot/materialization_test.go",
					"ownerId":            "pilot.owner",
					"evidenceClass":      "declared_semantic_falsifier_route",
					"requirementRefs":    []any{"REQ-PILOT-001"},
					"ownerInvariantRefs": []any{},
					"commandRefs":        []any{"pilot.command.test"},
					"witnessRefs":        []any{"pilot.witness.materialization"},
					"falsifier": map[string]any{
						"falsifierId":                "pilot.falsifier.materialization",
						"negativeCaseId":             "pilot.case.materialization",
						"wrongImplementationClassId": "pilot.wrong.materialization",
						"dominanceGroup":             "pilot.materialization",
						"supersedes":                 []any{},
					},
					"oracle": map[string]any{
						"oracleId":              "pilot.oracle.materialization",
						"oracleKind":            "negative_exit_and_diagnostic",
						"expectedPublicOutcome": "invalid materialization fails closed",
						"assertionSummary":      "A contradictory materialization request is rejected before mutation.",
					},
					"nonClaims": []any{},
				}},
				"nonClaims": []any{"Pilot inventory fixture does not execute native tests."},
			},
		},
		"nonClaims": []any{"Pilot materialization request is test-only."},
	}
}

func cloneRequest(t *testing.T, request map[string]any) map[string]any {
	t.Helper()
	return cloneValue(t, request).(map[string]any)
}

func cloneValue(t *testing.T, value any) any {
	t.Helper()
	content, err := stablejson.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	clone, err := admission.DecodeJSON(bytes.NewReader(content), int64(len(content)))
	if err != nil {
		t.Fatal(err)
	}
	return clone
}

func readJSON(t *testing.T, path string) any {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	value, err := admission.DecodeJSON(file, repositorytransaction.MaximumFileBytes)
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func mustWrite(t *testing.T, root, relative string, content []byte) {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(relative))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, content, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestPlanRefusesGitMetadataTargets(t *testing.T) {
	for _, path := range []string{".git/index.lock", "nested/.GIT/hooks/pre-commit"} {
		root := t.TempDir()
		input := validRequest(t, root)
		input["testEvidenceInventory"].(map[string]any)["path"] = path
		if _, err := BuildPlan(t.Context(), input, root); err == nil || !strings.Contains(err.Error(), "must not enter Git metadata") {
			t.Fatalf("BuildPlan(%q) error=%v, want reserved metadata refusal", path, err)
		}
	}
}
