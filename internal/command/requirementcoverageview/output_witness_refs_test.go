package requirementcoverageview

import (
	"slices"
	"strings"
	"testing"
)

func TestCoverageRetainsInventoryDiagnosticTuples(t *testing.T) {
	const scope = "inventory_entry_owner_outside_scope:"
	for field, prefix := range map[string]string{
		"requirementRefs":    "unknown_requirement_ref:",
		"ownerInvariantRefs": "unknown_owner_invariant_ref:",
		"commandRefs":        "unknown_command_or_witness_ref:",
		"witnessRefs":        "unknown_command_or_witness_ref:",
	} {
		t.Run(field, func(t *testing.T) {
			input := validCoverageInput(t).(map[string]any)
			inventory := input["testEvidenceInventory"].(map[string]any)
			for index, pair := range [][2]string{{"a:b", "c"}, {"a", "b:c"}} {
				entry := cloneRelationValue(t, inventoryEntry(input))
				entry["testId"], entry["ownerId"] = pair[0], pair[1]
				entry["evidenceClass"], entry["falsifier"], entry["oracle"] = "helper_or_testkit", nil, nil
				entry["requirementRefs"], entry["ownerInvariantRefs"] = []any{}, []any{}
				entry["commandRefs"], entry["witnessRefs"] = []any{}, []any{}
				entry[field] = []any{pair[1]}
				inventory["entries"] = append(inventory["entries"].([]any), entry)
				view, code, err := BuildJSON(input, Options{})
				if err != nil || code != 1 {
					t.Fatalf("expected a failed coverage report: exit=%d, err=%v", code, err)
				}
				record := view.(map[string]any)
				want := []string{scope + "v2#a:b#c", prefix + "v2#a:b#c"}
				if index != 0 {
					want = append(want, scope+"v2#a#b:c", prefix+"v2#a#b:c")
					slices.Sort(want)
				}
				if got := stringArray(record["failures"]); !slices.Equal(got, want) {
					t.Fatalf("diagnostic identity drift: got %q, want %q", got, want)
				}
				if _, err := AdmitOutput(record); err != nil {
					t.Fatalf("current output rejected: %v", err)
				}
				for _, missing := range want {
					setCoverageAggregateDiagnostics(record, withoutDiagnostic(want, missing), nil)
					if _, err := AdmitOutput(record); err == nil {
						t.Fatalf("missing diagnostic accepted: %s", missing)
					}
				}
				extra := append(slices.Clone(want), prefix+"v2#other#b:c")
				slices.Sort(extra)
				setCoverageAggregateDiagnostics(record, extra, nil)
				if _, err := AdmitOutput(record); err == nil {
					t.Fatal("foreign test supplied an additional diagnostic")
				}
				if index == 0 {
					setCoverageAggregateDiagnostics(record, []string{want[0], prefix + "a:b:c"}, nil)
					if _, err := AdmitOutput(record); err == nil {
						t.Fatal("mixed diagnostic tuple formats were accepted")
					}
				}
				// Old reports are readable only where recomputing the original
				// spelling preserves every diagnostic in the retained inventory.
				setCoverageAggregateDiagnostics(record, []string{scope + "a:b:c", prefix + "a:b:c"}, nil)
				if _, err := AdmitOutput(record); (err == nil) != (index == 0) {
					t.Fatalf("legacy replay with %d tuples: %v", index+1, err)
				}
			}
		})
	}
}

func TestCompactWitnessReferencesSurviveOutputReadmission(t *testing.T) {
	input := validCoverageInput(t).(map[string]any)
	input["requirementProofBinding"] = nil
	input["compactProofContract"] = validCompactCoverageContract()
	input["localEnvironmentPolicy"] = map[string]any{
		"authority": "caller_provided", "localEnvironmentClasses": []any{"local-go"},
	}
	entry := inventoryEntry(input)
	entry["witnessRefs"] = []any{}
	initial, _, err := BuildJSON(input, Options{})
	if err != nil {
		t.Fatal(err)
	}
	row := initial.(map[string]any)["requirementCoverage"].([]any)[0].(map[string]any)
	routes := row["declaredWitnessRoutes"].([]any)
	if len(routes) != 2 {
		t.Fatalf("expected both compact witness roles, got %d", len(routes))
	}
	for _, raw := range routes {
		route := raw.(map[string]any)
		id := route["witnessRouteId"].(string)
		t.Run(route["role"].(string), func(t *testing.T) {
			entry["witnessRefs"] = []any{id}
			value, _, err := BuildJSON(input, Options{})
			if err != nil {
				t.Fatalf("declared route refused by its output owner: %v", err)
			}
			record := value.(map[string]any)
			if _, err := AdmitOutput(record); err != nil {
				t.Fatal(err)
			}
			for _, failure := range stringArray(record["failures"]) {
				if strings.HasPrefix(failure, "unknown_command_or_witness_ref:") && strings.HasSuffix(failure, id) {
					t.Fatal("a retained route was classified as unknown")
				}
			}
			projected := record["requirementCoverage"].([]any)[0].(map[string]any)["tests"].([]any)[0].(map[string]any)
			projected["witnessRefs"] = []any{id + " "}
			if _, err := AdmitOutput(record); err == nil || !strings.Contains(err.Error(), "witnessRefs must retain canonical wire values") {
				t.Fatalf("noncanonical retained reference was not rejected at its field boundary: %v", err)
			}
		})
	}
	entry["witnessRefs"] = []any{"foreign.witness"}
	value, _, err := BuildJSON(input, Options{})
	if err != nil {
		t.Fatal(err)
	}
	record := value.(map[string]any)
	diagnostic := "unknown_command_or_witness_ref:" + entry["testId"].(string) + ":foreign.witness"
	found := false
	for _, failure := range stringArray(record["failures"]) {
		found = found || failure == diagnostic
	}
	if !found || record["state"] != "failed" {
		t.Fatal("foreign witness reference did not remain a failed diagnostic")
	}
	if _, err := AdmitOutput(record); err != nil {
		t.Fatal(err)
	}
}
