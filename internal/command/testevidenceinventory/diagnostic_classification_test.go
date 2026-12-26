package testevidenceinventory

import (
	"reflect"
	"slices"
	"testing"
)

func TestInventoryFindingIdentitySurvivesDiagnosticProjection(t *testing.T) {
	for _, severity := range []string{"failure", "warning"} {
		t.Run(severity, func(t *testing.T) {
			input := validInventory(t).(map[string]any)
			var entries []any
			for _, ids := range [][2]string{{"a:b", "c"}, {"a", "b:c"}, {"a.b", "c"}} {
				entry := sourceInventoryEntry(t, "source", ids[0])
				entry["testId"] = ids[0]
				entry["qualityFindings"] = []any{map[string]any{
					"class": "missing_edge", "findingId": ids[1], "severity": severity, "ownerReviewState": "confirmed",
					"evidenceRefs": []any{"evidence.example"}, "nonClaims": []any{"Inventory fixture only."},
				}}
				entries = append(entries, entry)
			}
			input["entries"] = entries
			want := []string{"quality_finding:missing_edge:a.b:c", "quality_finding:missing_edge:v2#a#b:c", "quality_finding:missing_edge:v2#a:b#c"}
			count := "qualityFindingWarningCount"
			if severity == "failure" {
				count = "qualityFindingFailureCount"
			}
			for range 2 {
				record, code, err := Build(input)
				if err != nil || (code == 1) != (severity == "failure") {
					t.Fatalf("report exit=%d, err=%v", code, err)
				}
				value := record.JSONValue()
				assertInventoryStructure(t, ReportOutputShape(), value)
				got := stringDiagnostics(value, severity+"s")
				if !slices.Equal(got, want) || record.Summary[count] != len(want) || record.Summary["agentActionCount"] != len(want) {
					t.Fatalf("finding identity lost: %v, summary=%v", got, record.Summary)
				}
				actions := agentActions(value)
				if len(actions) != len(want) {
					t.Fatalf("actions=%d, want %d", len(actions), len(want))
				}
				for i, action := range actions {
					if action["classificationId"] != "missing_edge" || action["diagnostic"] != want[i] || !slices.Equal(anyStrings(action["evidenceRefs"]), []string{want[i]}) {
						t.Fatalf("action lost its finding: %v", action)
					}
				}
				projected, exit, err := BuildNormalized(input)
				if err != nil || exit != code {
					t.Fatalf("normalization exit=%d, err=%v", exit, err)
				}
				if code == 0 {
					if projection, err := AdmitNormalizedProjection(projected, nil, "inventory"); err != nil || len(projection.Result.Warnings) != len(want) {
						t.Fatalf("replayed warnings=%v, err=%v", projection.Result.Warnings, err)
					}
				} else if !reflect.DeepEqual(projected, value) {
					t.Fatal("failed normalization changed the report")
				}
				slices.Reverse(entries)
			}
		})
	}
}

func TestInventoryFailureCountersUseClassOnly(t *testing.T) {
	input := validInventory(t).(map[string]any)
	entry := input["entries"].([]any)[0].(map[string]any)
	entry["commandRefs"] = []any{}
	entry["testId"] = "test.wrong_evidence_boundary.incomplete_declared_oracle_metadata"
	record, code, err := Build(input)
	if err != nil || code != 1 || record.Summary["failureCount"] != 1 ||
		record.Summary["wrongBoundaryFailureCount"] != 0 || record.Summary["incompleteDeclaredOracleMetadataFailureCount"] != 0 {
		t.Fatalf("unrelated identifiers affected failure counts: %v, err=%v", record.Summary, err)
	}
	entry["oracle"] = nil
	record, code, err = Build(input)
	if err != nil || code != 1 || record.Summary["failureCount"] != 2 ||
		record.Summary["wrongBoundaryFailureCount"] != 0 || record.Summary["incompleteDeclaredOracleMetadataFailureCount"] != 1 {
		t.Fatalf("real incomplete oracle counted incorrectly: %v, err=%v", record.Summary, err)
	}
}

func TestInventorySupersessionDiagnosticsKeepDistinctOwners(t *testing.T) {
	left := falsifierLedgerEntry{Key: "left", TestID: "a:unknown:b", FalsifierID: "first", Supersedes: []string{"c"}}
	right := falsifierLedgerEntry{Key: "right", TestID: "a", FalsifierID: "second", Supersedes: []string{"b:unknown:c"}}
	for _, row := range []*falsifierLedgerEntry{&left, &right} {
		row.DeclarationRef = "owner"
		row.DeclarationRefs = []string{"owner"}
	}
	failures := classifyFalsifierSupersession([]falsifierLedgerEntry{left, right})
	for _, want := range []string{"invalid_falsifier_supersession:v2#a:unknown:b#unknown#c", "invalid_falsifier_supersession:v2#a#unknown#b:unknown:c"} {
		if !slices.Contains(failures, want) {
			t.Fatalf("missing %s in %v", want, failures)
		}
	}
}

func TestDiagnosticClassificationPreservesPrefixAndFallbackSemantics(t *testing.T) {
	for _, test := range []struct{ diagnostic, want string }{
		{"candidate_only:test.x", "candidate_only"},
		{"declared_duplicate_falsifier:test.x", "declared_duplicate_falsifier"},
		{"invalid_falsifier_supersession:test.x", "invalid_falsifier_supersession"},
		{"missing_declared_route_anchor:test.x", "missing_declared_route_anchor"},
		{"missing_executable_command_ref:test.x", "missing_executable_command_ref"},
		{"proof_route_candidate:test.x", "proof_route_candidate"},
		{"route_only_nonclaim:test.x", "routing_smoke_only"},
		{"selector_fragility:test.x", "selector_fragility"},
		{"incomplete_declared_oracle_metadata:test.x", "incomplete_declared_oracle_metadata"},
		{"wrong_evidence_boundary:test.x", "wrong_evidence_boundary"},
		{"quality_finding:empty_oracle:test.x:detail", "empty_oracle"},
		{"quality_finding:wrong_boundary", "wrong_boundary"},
		{"quality_finding:", ""},
		{"missing_declared_assertion_signal:test.x", "unclassified_test_inventory_gap"},
		{"candidate_only", "unclassified_test_inventory_gap"},
		{"candidate_only_suffix:test.x", "unclassified_test_inventory_gap"},
		{"", "unclassified_test_inventory_gap"},
	} {
		if got := diagnosticClassID(test.diagnostic); got != test.want {
			t.Fatalf("classification(%q)=%q want %q", test.diagnostic, got, test.want)
		}
	}
	want := []string{"candidate_only", "declared_duplicate_falsifier", "duplicate_falsifier_candidate", "empty_oracle", "fixture_leak_risk",
		"flaky_time", "implementation_mirror", "import_cost_leak", "incomplete_declared_oracle_metadata", "invalid_falsifier_supersession",
		"missing_declared_route_anchor", "missing_edge", "missing_executable_command_ref", "mock_tests_mock", "over_broad_integration",
		"proof_route_candidate", "routing_smoke_only", "selector_fragility", "snapshot_without_oracle", "tautology",
		"unasserted_diagnostic", "unclassified_test_inventory_gap", "wrong_boundary", "wrong_evidence_boundary"}
	actual := ClassificationIDs()
	if !reflect.DeepEqual(actual, want) {
		t.Fatalf("classification vocabulary=%v want %v", actual, want)
	}
	actual[0] = "changed"
	if !reflect.DeepEqual(ClassificationIDs(), want) {
		t.Fatal("classification vocabulary aliases caller mutation")
	}
}
