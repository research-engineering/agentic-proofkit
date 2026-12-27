package proofreceiptadmission

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/research-engineering/agentic-proofkit/internal/kernel/proofvocab"
	"github.com/research-engineering/agentic-proofkit/internal/testsupport/commandcoverage"
)

func TestBuildAdmitsAdvisoryReceiptAndRejectsMergeSatisfyingWithoutProvenance(t *testing.T) {
	commandcoverage.SemanticRoute(t, "proofkit.command_coverage.source_oracle.v1.086367316685053098894220945395583898153955316069549184851388914447217184796402")
	record, exitCode, err := Build(validProofReceiptInput())
	if err != nil {
		t.Fatalf("Build() error = %v", err)
	}
	if exitCode != 0 || record.State != "passed" {
		t.Fatalf("Build() exitCode=%d state=%s, want passed", exitCode, record.State)
	}

	input := validProofReceiptInput()
	receipt := input["receipts"].([]any)[0].(map[string]any)
	receipt["producerAdmissionClass"] = "merge_satisfying"
	record, exitCode, err = Build(input)
	if err != nil {
		t.Fatalf("Build() merge_satisfying error = %v", err)
	}
	encoded, _ := json.Marshal(record)
	if exitCode == 0 || record.State != "failed" || !strings.Contains(string(encoded), "without provenanceRef") {
		t.Fatalf("Build() accepted merge_satisfying receipt without provenance: exitCode=%d record=%s", exitCode, string(encoded))
	}
}

func TestBuildRejectsUnknownReceiptStatus(t *testing.T) {
	input := validProofReceiptInput()
	receipt := input["receipts"].([]any)[0].(map[string]any)
	receipt["status"] = "cancelled"

	_, _, err := Build(input)
	if err == nil || !strings.Contains(err.Error(), "proof receipt admission receipt.status must be one of") {
		t.Fatalf("Build() error=%v, want receipt status vocabulary rejection", err)
	}
}

func TestReceiptV2RejectsUnboundValueEvidence(t *testing.T) {
	input := validProofReceiptInput()
	if _, report, code, err := Evaluate(input); err != nil || code != 0 || report.State != "passed" {
		t.Fatalf("control: state=%q exit=%d error=%v", report.State, code, err)
	}
	// A receipt's artifact digest does not bind a metric or its baseline.
	for _, field := range []struct{ key, value string }{
		{"metricId", "duration"},
		{"observedValue", "1.25"},
		{"baselineEvidenceRef", testDigest("baseline")},
	} {
		t.Run(field.key, func(t *testing.T) {
			raw := validProofReceiptInput()
			raw["receipts"].([]any)[0].(map[string]any)[field.key] = field.value
			projection, report, code, err := Evaluate(raw)
			if err == nil || err.Error() != "proof receipt admission receipt has unsupported field(s): 1" ||
				code != 1 || report.State != "" || len(projection.Receipts) != 0 {
				t.Fatalf("unbound %s: state=%q exit=%d error=%v", field.key, report.State, code, err)
			}
		})
	}
}

func TestProofReceiptPreservesDistinctPathReferences(t *testing.T) {
	input := validProofReceiptInput()
	row := input["receipts"].([]any)[0].(map[string]any)
	row["provenanceRef"] = " artifacts/task-requirements.json "
	row["evidenceRefs"] = []any{"artifacts/run.json", "artifacts/run.json "}
	row["artifactRefs"] = []any{
		map[string]any{"kind": "report", "path": "artifacts/run.json", "sha256": testDigest("first")},
		map[string]any{"kind": "report", "path": "artifacts/run.json ", "sha256": testDigest("second")},
	}
	admitted, err := admitInput(input)
	if err != nil {
		t.Fatal(err)
	}
	got := admitted.Receipts[0]
	if got.ProvenanceRef == nil || *got.ProvenanceRef != row["provenanceRef"] ||
		got.EvidenceRefs[1] != "artifacts/run.json " || got.ArtifactRefs[1].Path != "artifacts/run.json " {
		t.Fatalf("receipt reference changed: %#v", got)
	}
	row["provenanceRef"] = "artifacts/run.json\n"
	if _, _, err := Build(input); err == nil {
		t.Fatal("invalid trailing path control accepted")
	}
}

// A version 1 receipt never recorded which plan node it ran under, so it
// cannot be admitted as node-bound evidence, and a v2 receipt needs the digest.
func TestBuildRequiresPlanNodeDigestFromVersionTwo(t *testing.T) {
	input := validProofReceiptInput()
	input["schemaVersion"] = json.Number("1")
	if _, _, err := Build(input); err == nil || !strings.Contains(err.Error(), "schemaVersion must be 2") {
		t.Fatalf("Build() error=%v, want version 1 refusal", err)
	}
	input = validProofReceiptInput()
	delete(input["receipts"].([]any)[0].(map[string]any), "proofNodeDigest")
	if _, _, err := Build(input); err == nil || !strings.Contains(err.Error(), "receipt.proofNodeDigest") {
		t.Fatalf("Build() error=%v, want missing proofNodeDigest refusal", err)
	}
	projection, _, exitCode, err := Evaluate(validProofReceiptInput())
	if err != nil || exitCode != 0 || projection.Receipts[0].ProofNodeDigest != testDigest("node") {
		t.Fatalf("Evaluate() projection=%#v exit=%d err=%v, want projected proofNodeDigest", projection, exitCode, err)
	}
}

func TestBuildAdmitsEveryProofVocabularyReceiptStatus(t *testing.T) {
	for _, status := range proofvocab.ReceiptStatuses() {
		t.Run(status, func(t *testing.T) {
			input := validProofReceiptInput()
			receipt := input["receipts"].([]any)[0].(map[string]any)
			receipt["status"] = status
			receipt["exitCode"] = proofReceiptExitCode(status)
			if status == "blocked" || status == "not_run" {
				receipt["nonClaims"] = []any{"Synthetic blocked receipt does not prove command execution."}
			}

			if _, _, err := Build(input); err != nil {
				t.Fatalf("Build() rejected owner receipt status %q: %v", status, err)
			}
		})
	}
}

func validProofReceiptInput() map[string]any {
	return map[string]any{
		"schemaVersion": json.Number("2"),
		"receiptSetId":  "proofkit.test.receipt-set",
		"nonClaims":     []any{},
		"receipts": []any{
			map[string]any{
				"artifactRefs": []any{
					map[string]any{"kind": "report", "path": "artifacts/proofkit/report.json", "sha256": testDigest("artifact")},
				},
				"commandDigest":          testDigest("command"),
				"dependencyDigest":       nil,
				"environmentClass":       "local-go",
				"environmentDigest":      testDigest("environment"),
				"evidenceRefs":           []any{"artifacts/proofkit/evidence.json"},
				"exitCode":               json.Number("0"),
				"finishedAt":             "2026-06-26T10:00:01Z",
				"lockfileDigest":         nil,
				"nonClaims":              []any{},
				"preconditionDigest":     testDigest("precondition"),
				"producerAdmissionClass": "advisory",
				"producerId":             "producer.local",
				"proofBindingDigest":     testDigest("binding"),
				"proofNodeDigest":        testDigest("node"),
				"proofPlanId":            "proofkit.test.plan",
				"provenanceRef":          nil,
				"receiptId":              "proofkit.test.receipt",
				"receiptKind":            "unit-test",
				"runnerClass":            "local",
				"runnerIdentity":         "runner.local",
				"sourceRevision":         "commit",
				"startedAt":              "2026-06-26T10:00:00Z",
				"status":                 "passed",
				"toolchainDigest":        testDigest("toolchain"),
				"witnessSelectorDigest":  testDigest("witness-selector"),
				"witnessSelectors":       []any{"proofkit.test.witness"},
			},
		},
	}
}

func proofReceiptExitCode(status string) any {
	switch status {
	case "passed":
		return json.Number("0")
	case "failed":
		return json.Number("1")
	default:
		return nil
	}
}

func testDigest(seed string) string {
	hexDigits := "abcdef0123456789"
	return "sha256:" + strings.Repeat(hexDigits[len(seed)%len(hexDigits):len(seed)%len(hexDigits)+1], 64)
}
