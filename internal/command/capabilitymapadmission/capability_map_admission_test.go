package capabilitymapadmission

import (
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/research-engineering/agentic-proofkit/internal/kernel/admit"
	"github.com/research-engineering/agentic-proofkit/internal/testsupport/commandcoverage"
)

func TestCapabilityFailuresCountDistinctMessagesAcrossAnchors(t *testing.T) {
	const prefix = "scenario anchor sample.backend.auth.missing_bearer_fails_closed commandRef "
	const suffix = " must reference requiredVerification"
	const shared = prefix + "sample.pytest.auth" + suffix
	const other = prefix + "sample.other" + suffix
	for _, mode := range []string{TrustModeCodeBaseline, TrustModeAuditFromCode} {
		t.Run(mode, func(t *testing.T) {
			input := validCapabilityMapInput(mode)
			second := maps.Clone(firstScenarioAnchor(input))
			second["selector"] = "service/tests/auth_test.py::test_other"
			input["scenarioAnchors"] = append(input["scenarioAnchors"].([]any), second)
			if record, code, err := Build(input); err != nil || code != 0 || record.Summary["candidateProofBindingSeedCount"] != 2 {
				t.Fatalf("distinct anchors did not survive: exit=%d err=%v summary=%v", code, err, record.Summary)
			}
			input["requiredVerification"] = []any{}
			for _, tc := range []struct {
				refs []any
				want []string
			}{
				{[]any{"sample.pytest.auth"}, []string{shared}},
				{[]any{"sample.other", "sample.pytest.auth"}, []string{other, shared}},
			} {
				second["commandRefs"] = tc.refs
				record, code, err := Build(input)
				if err != nil || code != 1 || record.State != "failed" || record.Summary["failureCount"] != len(tc.want) {
					t.Fatalf("wanted %d distinct failures: exit=%d err=%v summary=%v", len(tc.want), code, err, record.Summary)
				}
				got := admit.AnySliceToString(record.Diagnostics[1].Value.([]any))
				if !slices.Equal(got, tc.want) || record.RuleResults[0].Message != strings.Join(tc.want, "; ") {
					t.Fatalf("failure projection: got %v and %q, want %v", got, record.RuleResults[0].Message, tc.want)
				}
			}
		})
	}
}

func TestCapabilityAnchorPreservesExactSelectorPaths(t *testing.T) {
	const base = "src/request_test.go"
	paths := []string{" ", " " + base, "docs/risk-assessment.md", "inputs/task-validation.json", base, base + " "}
	input := validCapabilityMapInput(TrustModeCodeBaseline)
	var anchors []any
	for _, path := range paths {
		anchor := maps.Clone(firstScenarioAnchor(input))
		anchor["sourcePath"], anchor["selector"] = path, path+"::TestRequest"
		anchors = append(anchors, anchor)
	}
	input["scenarioAnchors"] = anchors
	record, code, err := Build(input)
	if err != nil || code != 0 || record.Summary["candidateProofBindingSeedCount"] != len(paths) {
		t.Fatalf("distinct anchor paths: exit=%d err=%v summary=%v", code, err, record.Summary)
	}
	output := capabilityWireValue(t, record.JSONValue())
	if err := OutputShape().CheckGenerated(output, "report"); err != nil {
		t.Fatal(err)
	}
	seeds := diagnosticValue(output, 4).([]any)
	for i, path := range paths {
		seed := seeds[i].(map[string]any)
		if seed["sourcePath"] != path || seed["selector"] != path+"::TestRequest" {
			t.Fatalf("path %q changed to %q and selector %q", path, seed["sourcePath"], seed["selector"])
		}
	}
	input["scenarioAnchors"] = append(anchors, anchors[0])
	if _, _, err := Build(input); err == nil || !strings.Contains(err.Error(), "must be unique") {
		t.Fatalf("duplicate anchor: %v", err)
	}
	for _, path := range []string{" " + base, base + " "} {
		anchor := maps.Clone(anchors[0].(map[string]any))
		anchor["sourcePath"], anchor["selector"] = path, base+"::TestRequest"
		input["scenarioAnchors"] = []any{anchor}
		if _, _, err := Build(input); err == nil || !strings.Contains(err.Error(), "sourcePath must match selector path") {
			t.Fatalf("path drift %q: %v", path, err)
		}
	}
}

func TestBuildCodeBaselineEmitsCandidateRequirementsAndBindings(t *testing.T) {
	t.Parallel()

	record, exitCode, err := Build(validCapabilityMapInput("code_baseline"))
	if err != nil {
		t.Fatalf("Build() error = %v", err)
	}
	if exitCode != 0 || record.State != "passed" {
		t.Fatalf("Build() exit=%d state=%s, want passed", exitCode, record.State)
	}
	if record.Summary["candidateRequirementSeedCount"] != 1 || record.Summary["candidateProofBindingSeedCount"] != 1 {
		t.Fatalf("summary=%#v, want one candidate requirement and binding", record.Summary)
	}
	diagnostics := record.JSONValue()["diagnostics"].([]any)
	if !diagnosticContains(diagnostics, "candidateRequirementSeeds", "REQ-SAMPLE-AUTH-001") {
		t.Fatalf("candidate requirement missing from diagnostics: %#v", diagnostics)
	}
	if !diagnosticContains(diagnostics, "candidateRequirementSeeds", "negative_test") {
		t.Fatalf("candidate requirement did not preserve requiredEvidence: %#v", diagnostics)
	}
	if !diagnosticContains(diagnostics, "candidateProofBindingSeeds", "service/tests/auth_test.py::test_missing_bearer_fails_closed") {
		t.Fatalf("candidate proof binding missing from diagnostics: %#v", diagnostics)
	}
	if !diagnosticContains(diagnostics, "candidateProofBindingSeeds", "negative_test") {
		t.Fatalf("candidate proof binding did not preserve requiredEvidence: %#v", diagnostics)
	}
}

func TestBuildCodeBaselineFailsMissingCandidateRequirementAndAnchor(t *testing.T) {
	commandcoverage.SemanticRoute(t, "proofkit.command_coverage.source_oracle.v1.041970606749231645876678604048526384598001204543928460199336186892471779260591")
	t.Parallel()

	input := validCapabilityMapInput("code_baseline")
	shape := firstScenarioShape(input)
	delete(shape, "candidateRequirementId")
	input["scenarioAnchors"] = []any{}

	record, exitCode, err := Build(input)
	if err != nil {
		t.Fatalf("Build() error = %v", err)
	}
	if exitCode == 0 || record.State != "failed" {
		t.Fatalf("Build() exit=%d state=%s, want failed", exitCode, record.State)
	}
	encoded, _ := json.Marshal(record.JSONValue())
	if !strings.Contains(string(encoded), "candidateRequirementId in code_baseline mode") {
		t.Fatalf("baseline failure did not mention missing candidate requirement: %s", encoded)
	}
	if !strings.Contains(string(encoded), "active scenario anchor in code_baseline mode") {
		t.Fatalf("baseline failure did not mention missing anchor: %s", encoded)
	}
}

func TestBuildCodeBaselineDoesNotEmitBindingSeedForNonExecutableAnchor(t *testing.T) {
	t.Parallel()

	input := validCapabilityMapInput("code_baseline")
	anchor := firstScenarioAnchor(input)
	anchor["commandRefs"] = []any{}
	anchor["positiveWitness"] = false
	anchor["falsificationWitness"] = false

	record, exitCode, err := Build(input)
	if err != nil {
		t.Fatalf("Build() error = %v", err)
	}
	if exitCode == 0 || record.State != "failed" {
		t.Fatalf("Build() exit=%d state=%s, want failed", exitCode, record.State)
	}
	if record.Summary["candidateRequirementSeedCount"] != 1 || record.Summary["candidateProofBindingSeedCount"] != 0 {
		t.Fatalf("summary=%#v, want requirement seed without proof-binding seed", record.Summary)
	}
	encoded, _ := json.Marshal(record.JSONValue())
	if strings.Contains(string(encoded), `"candidateProofBindingSeeds":[{`) {
		t.Fatalf("non-executable anchor emitted candidate proof binding seed: %s", encoded)
	}
	if !strings.Contains(string(encoded), "must declare an executable anchor satisfying requiredEvidence") {
		t.Fatalf("failure did not mention missing executable anchor: %s", encoded)
	}
}

func TestBuildCodeBaselineRequiresAnchorsToSatisfyRequiredEvidence(t *testing.T) {
	t.Parallel()

	input := validCapabilityMapInput("code_baseline")
	anchor := firstScenarioAnchor(input)
	anchor["positiveWitness"] = true
	anchor["falsificationWitness"] = false

	record, exitCode, err := Build(input)
	if err != nil {
		t.Fatalf("Build() error = %v", err)
	}
	if exitCode == 0 || record.State != "failed" {
		t.Fatalf("Build() exit=%d state=%s, want failed", exitCode, record.State)
	}
	encoded, _ := json.Marshal(record.JSONValue())
	if !strings.Contains(string(encoded), "requiredEvidence negative_test requires an executable falsification witness anchor") {
		t.Fatalf("failure did not mention requiredEvidence mismatch: %s", encoded)
	}
	if strings.Contains(string(encoded), `"candidateProofBindingSeeds":[{`) {
		t.Fatalf("requiredEvidence-mismatched anchor emitted binding seed: %s", encoded)
	}
}

func TestBuildCodeBaselineRejectsUnsupportedRequiredEvidence(t *testing.T) {
	t.Parallel()

	input := validCapabilityMapInput("code_baseline")
	firstScenarioShape(input)["requiredEvidence"] = []any{"mutation_test"}

	_, exitCode, err := Build(input)
	if exitCode != 1 || err == nil || !strings.Contains(err.Error(), "requiredEvidence mutation_test is unsupported") {
		t.Fatalf("Build() exit=%d error=%v, want unsupported requiredEvidence admission failure", exitCode, err)
	}
}

func TestBuildAuditModeRejectsUnsupportedRequiredEvidence(t *testing.T) {
	t.Parallel()

	input := validCapabilityMapInput("audit_from_code")
	firstScenarioShape(input)["requiredEvidence"] = []any{"mutation_test"}

	_, exitCode, err := Build(input)
	if exitCode != 1 || err == nil || !strings.Contains(err.Error(), "requiredEvidence mutation_test is unsupported") {
		t.Fatalf("Build() exit=%d error=%v, want audit-mode vocabulary admission failure", exitCode, err)
	}
}

func TestBuildAuditModeAllowsMissingAnchorAsOwnerAction(t *testing.T) {
	t.Parallel()

	input := validCapabilityMapInput("audit_from_code")
	input["scenarioAnchors"] = []any{}

	record, exitCode, err := Build(input)
	if err != nil {
		t.Fatalf("Build() error = %v", err)
	}
	if exitCode != 0 || record.State != "passed" {
		t.Fatalf("Build() exit=%d state=%s, want passed audit guidance", exitCode, record.State)
	}
	encoded, _ := json.Marshal(record.JSONValue())
	if !strings.Contains(string(encoded), "add_scenario_anchor") {
		t.Fatalf("audit mode did not emit missing-anchor owner action: %s", encoded)
	}
	if !strings.Contains(string(encoded), "Treat code observations as untrusted hypotheses") {
		t.Fatalf("audit mode did not emit untrusted-code instruction: %s", encoded)
	}
}

func TestBuildAuditModeMarksCandidateSeedsAsUntrustedOwnerDrafts(t *testing.T) {
	t.Parallel()

	record, exitCode, err := Build(validCapabilityMapInput("audit_from_code"))
	if err != nil {
		t.Fatalf("Build() error = %v", err)
	}
	if exitCode != 0 || record.State != "passed" {
		t.Fatalf("Build() exit=%d state=%s, want passed audit guidance", exitCode, record.State)
	}
	encoded, _ := json.Marshal(record.JSONValue())
	for _, want := range []string{
		`"sourceTrustMode":"audit_from_code"`,
		`"promotionState":"owner_review_required"`,
		`"evidenceAuthority":"untrusted_code_observation"`,
		`"executableEvidenceState":"not_executable_until_owner_materialized"`,
	} {
		if !strings.Contains(string(encoded), want) {
			t.Fatalf("audit candidate seeds missing %s: %s", want, encoded)
		}
	}
	if strings.Contains(string(encoded), `"executableEvidenceState":"candidate_executable_anchor"`) {
		t.Fatalf("audit candidate seed looked executable before owner materialization: %s", encoded)
	}
}

func TestBuildRejectsUnsafePathsUnknownModeAndSecretText(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		mutate func(map[string]any)
		want   string
	}{
		{
			name: "unknown mode",
			mutate: func(input map[string]any) {
				input["trustMode"] = "trust_me"
			},
			want: "capability map trustMode must be one of",
		},
		{
			name: "unsafe source path",
			mutate: func(input map[string]any) {
				firstCapability(input)["sourcePaths"] = []any{"../backend"}
			},
			want: "must not escape the repository root",
		},
		{
			name: "secret-shaped caller text",
			mutate: func(input map[string]any) {
				firstScenarioShape(input)["summary"] = "Bearer abcdefghijklmnop should not appear"
			},
			want: "must not contain secret-like values",
		},
		{
			name: "selector without source separator",
			mutate: func(input map[string]any) {
				firstScenarioAnchor(input)["selector"] = "test_missing_bearer_fails_closed"
			},
			want: "must use source::selector form",
		},
		{
			name: "selector source path drift",
			mutate: func(input map[string]any) {
				firstScenarioAnchor(input)["selector"] = "service/tests/other_test.py::test_missing_bearer_fails_closed"
			},
			want: "sourcePath must match selector path",
		},
	}

	for _, item := range cases {
		t.Run(item.name, func(t *testing.T) {
			input := validCapabilityMapInput("code_baseline")
			item.mutate(input)
			_, _, err := Build(input)
			if err == nil || !strings.Contains(err.Error(), item.want) {
				t.Fatalf("Build() error=%v, want %q", err, item.want)
			}
		})
	}
}

func validCapabilityMapInput(mode string) map[string]any {
	return map[string]any{
		"schemaVersion": json.Number("1"),
		"mapId":         "sample.backend.auth.capability_map",
		"authority":     "caller_owned_observation",
		"trustMode":     mode,
		"repository": map[string]any{
			"repositoryId":     "sample_repo",
			"primaryLanguages": []any{"python", "typescript"},
			"nonClaims":        []any{"Repository metadata is a test fixture."},
		},
		"proofScope": map[string]any{
			"scopeId":    "sample.backend.auth.scope",
			"dirtyState": "clean",
			"baseRef":    "origin/main",
			"headRef":    "HEAD",
			"nonClaims":  []any{"Proof scope fixture does not prove checkout freshness."},
		},
		"capabilities": []any{
			map[string]any{
				"capabilityId": "sample.backend.auth",
				"ownerId":      "sample.backend",
				"summary":      "Authentication requests resolve authorization headers and fail closed when they are absent.",
				"sourcePaths":  []any{"service/src/auth", "service/tests/auth_test.py"},
				"riskClasses":  []any{"runtime", "security"},
				"nonClaims":    []any{"Capability fixture does not claim production auth readiness."},
				"scenarioShapes": []any{
					map[string]any{
						"scenarioId":             "sample.backend.auth.missing_bearer_fails_closed",
						"candidateRequirementId": "REQ-SAMPLE-AUTH-001",
						"summary":                "Requests without authentication headers fail closed before protected backend state is accessed.",
						"requiredEvidence":       []any{"negative_test"},
						"ownerQuestions":         []any{"Should anonymous health checks bypass this invariant?"},
						"nonClaims":              []any{"Scenario fixture does not claim every auth edge case."},
					},
				},
			},
		},
		"scenarioAnchors": []any{
			map[string]any{
				"scenarioId":           "sample.backend.auth.missing_bearer_fails_closed",
				"selector":             "service/tests/auth_test.py::test_missing_bearer_fails_closed",
				"sourcePath":           "service/tests/auth_test.py",
				"commandRefs":          []any{"sample.pytest.auth"},
				"status":               "candidate",
				"positiveWitness":      false,
				"falsificationWitness": true,
				"nonClaims":            []any{"Anchor fixture does not execute pytest."},
			},
		},
		"requiredVerification": []any{
			map[string]any{
				"commandId":        "sample.pytest.auth",
				"command":          "uv run pytest service/tests/auth_test.py",
				"environmentClass": "local_python",
				"reason":           "Auth failure mode needs an executable negative witness.",
				"nonClaims":        []any{"Command fixture does not prove test freshness."},
			},
		},
		"nonClaims": []any{"Capability map fixture is not merge evidence."},
	}
}

func firstCapability(input map[string]any) map[string]any {
	return input["capabilities"].([]any)[0].(map[string]any)
}

func firstScenarioShape(input map[string]any) map[string]any {
	return firstCapability(input)["scenarioShapes"].([]any)[0].(map[string]any)
}

func firstScenarioAnchor(input map[string]any) map[string]any {
	return input["scenarioAnchors"].([]any)[0].(map[string]any)
}

func diagnosticContains(diagnostics []any, key string, needle string) bool {
	for _, raw := range diagnostics {
		diagnostic := raw.(map[string]any)
		if diagnostic["key"] != key {
			continue
		}
		encoded, _ := json.Marshal(diagnostic["value"])
		if strings.Contains(string(encoded), needle) {
			return true
		}
	}
	return false
}
