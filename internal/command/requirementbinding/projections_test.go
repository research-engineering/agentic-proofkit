package requirementbinding

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/research-engineering/agentic-proofkit/internal/kernel/admission"
	"github.com/research-engineering/agentic-proofkit/internal/kernel/report"
	"github.com/research-engineering/agentic-proofkit/internal/testsupport/commandcoverage"
)

func TestSelfHostingProofSliceSelectsActualWitnesses(t *testing.T) {
	input := readOwnerJSON(t, filepath.Join("..", "..", "..", "proofkit", "requirement-bindings.json")).(map[string]any)
	const retire = "REQ-PROOFKIT-RETIRE-"
	const spec = "REQ-PROOFKIT-SPEC-"
	const quality = "REQ-PROOFKIT-QUALITY-"
	const pkg = "REQ-PROOFKIT-PACKAGE-"
	for _, row := range []struct {
		path         string
		requirements []string
		command      string
	}{
		{"internal/command/migrationplan/migrationplan_test.go", []string{retire + "001"}, "proofkit.go-test"},
		{"internal/command/migrationplan/structure_test.go", []string{retire + "001"}, "proofkit.go-test"},
		{"internal/command/packageruntimedependency/package_runtime_dependency_test.go", []string{retire + "002"}, "proofkit.go-test"},
		{"internal/command/workspaceregistry/workspaceregistry_test.go", []string{retire + "003"}, "proofkit.go-test"},
		{"internal/command/workspaceregistry/structure_test.go", []string{retire + "003"}, "proofkit.go-test"},
		{"internal/command/repoprofileadmission/repo_profile_admission_test.go", []string{retire + "004"}, "proofkit.go-test"},
		{"scripts/profile-registry-structure.test.mjs", []string{retire + "001", retire + "003", retire + "009"}, "proofkit.boundary-contract-check"},
		{"internal/command/requirementimpactinput/requirementimpactinput_test.go", []string{spec + "010"}, "proofkit.go-test"},
		{"internal/command/requirementgraph/requirementgraph_test.go", []string{spec + "023"}, "proofkit.go-test"},
		{"internal/command/requirementcoverageinput/requirementcoverageinput_test.go", []string{spec + "006"}, "proofkit.go-test"},
		{"internal/command/requirementcoverageview/output_closure_test.go", []string{spec + "006"}, "proofkit.go-test"},
		{"internal/command/readinesscloseout/policy_table_test.go", []string{pkg + "002"}, "proofkit.go-test"},
		{"internal/command/agentintegration/lifecycle_test.go", []string{"REQ-PROOFKIT-WORKFLOW-019"}, "proofkit.go-test"},
		{"internal/kernel/repositorytransaction/replay_test.go", []string{spec + "033"}, "proofkit.go-test"},
		{"internal/kernel/repositorytransaction/directory_cleanup_test.go", []string{spec + "033"}, "proofkit.go-test"},
		{"internal/tools/releasecloseoutinput/main_test.go", []string{quality + "002", quality + "015", quality + "018", quality + "023", quality + "024"}, "proofkit.go-test"},
		{"internal/tools/releasemanifest/archive_test.go", []string{quality + "024"}, "proofkit.go-test"},
		{"internal/tools/pypiregistry/output_test.go", []string{quality + "024"}, "proofkit.go-test"},
		{"internal/command/releaseauthority/releaseauthority_test.go", []string{quality + "012"}, "proofkit.go-test"},
		{"internal/tools/packageverify/main_test.go", []string{
			pkg + "001", pkg + "003", pkg + "007", quality + "016", quality + "019", quality + "023", quality + "027", spec + "001",
		}, "proofkit.go-test"},
		{"internal/tools/pythonpackage/output_boundary_test.go", []string{pkg + "006", quality + "015"}, "proofkit.go-test"},
		{"scripts/workflow_legacy_unicode_test.go", []string{quality + "011", spec + "033"}, "proofkit.go-test"},
		{"internal/app/self_hosting_semantics_test.go", []string{
			"REQ-PROOFKIT-RECEIPT-001", "REQ-PROOFKIT-RECEIPT-002", "REQ-PROOFKIT-RECEIPT-003",
			"REQ-PROOFKIT-SPEC-001", "REQ-PROOFKIT-SPEC-002", "REQ-PROOFKIT-SPEC-003",
		}, "proofkit.go-test"},
	} {
		t.Run(row.path, func(t *testing.T) {
			input["selection"] = map[string]any{"changedPaths": []any{row.path}}
			value, code, err := BuildProofSlice(input)
			if err != nil || code != 0 {
				t.Fatalf("proof-slice: exit=%d, err=%v", code, err)
			}
			slice := value.(map[string]any)
			var ids []string
			for _, requirement := range slice["selectedRequirements"].([]any) {
				record := requirement.(map[string]any)
				id := record["requirementId"].(string)
				ids = append(ids, id)
				// The command union can also include unrelated witnesses of this requirement.
				if !slices.ContainsFunc(record["scenarios"].([]any), func(candidate any) bool {
					scenario := candidate.(map[string]any)
					return scenario["witnessPath"] == row.path && slices.Contains(stringValues(scenario["commandIds"].([]any)), row.command)
				}) {
					t.Fatalf("%s has no witness at %s for %s", id, row.path, row.command)
				}
			}
			commands := stringValues(slice["selectedCommandIds"].([]any))
			if !slices.Equal(ids, row.requirements) || !slices.Contains(commands, row.command) {
				t.Fatalf("selected %v with %v, want %v including %s", ids, commands, row.requirements, row.command)
			}
		})
	}
}

func TestSelfHostingWitnessCommandIdentityMatchesWitnessPlan(t *testing.T) {
	repositoryRoot := filepath.Join("..", "..", "..")
	bindingRaw := readOwnerJSON(t, filepath.Join(repositoryRoot, "proofkit", "requirement-bindings.json"))
	result, err := Build(bindingRaw)
	if err != nil {
		t.Fatalf("Build(requirement-bindings.json) error=%v", err)
	}
	if result.Record.State != "passed" {
		t.Fatalf("requirement-bindings.json state=%s, want passed", result.Record.State)
	}

	witnessPlan := readOwnerJSON(t, filepath.Join(repositoryRoot, "proofkit", "witness-plan.json")).(map[string]any)
	planCommands := map[string]map[string]any{}
	for _, rawCommand := range witnessPlan["commands"].([]any) {
		command := rawCommand.(map[string]any)
		commandID := command["id"].(string)
		if _, exists := planCommands[commandID]; exists {
			t.Fatalf("witness-plan.json repeats command id %s", commandID)
		}
		planCommands[commandID] = command
	}
	if len(planCommands) != len(result.Input.WitnessCommands) {
		t.Fatalf("witness command count binding=%d plan=%d", len(result.Input.WitnessCommands), len(planCommands))
	}
	for _, bindingCommand := range result.Input.WitnessCommands {
		planCommand, ok := planCommands[bindingCommand.CommandID]
		if !ok {
			t.Errorf("binding witness command %s is absent from witness-plan.json", bindingCommand.CommandID)
			continue
		}
		argv, err := displayCommandArgv(bindingCommand.Command)
		if err != nil {
			t.Fatalf("parse binding command %s: %v", bindingCommand.CommandID, err)
		}
		if got := stringValues(planCommand["argv"].([]any)); !reflect.DeepEqual(got, argv) {
			t.Errorf("command %s argv=%q, want %q", bindingCommand.CommandID, got, argv)
		}
		environment := planCommand["environment"].(map[string]any)
		if got := stringValues(environment["classes"].([]any)); !reflect.DeepEqual(got, bindingCommand.EnvironmentClasses) {
			t.Errorf("command %s environment classes=%q, want %q", bindingCommand.CommandID, got, bindingCommand.EnvironmentClasses)
		}
	}
}

func readOwnerJSON(t *testing.T, path string) any {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = file.Close() })
	value, err := admission.DecodeJSON(file, 8<<20)
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func TestBuildReportFailsUnknownRequirementBinding(t *testing.T) {
	commandcoverage.SemanticRoute(t, "proofkit.command_coverage.source_oracle.v1.006781441425154247333133631169445758062349553831425234148684262403215403003170")
	input := validRequirementBindingInput()
	input["bindings"].([]any)[0].(map[string]any)["requirementId"] = "REQ-PROOFKIT-MISSING"

	record, exitCode, err := BuildReport(input)
	if err != nil {
		t.Fatalf("BuildReport() unexpected error=%v", err)
	}
	if exitCode == 0 || record.State != "failed" {
		t.Fatalf("BuildReport() exit=%d state=%s, want failed", exitCode, record.State)
	}
	assertRuleDiagnosticContains(t, record.RuleResults, "binding references unknown requirementId=REQ-PROOFKIT-MISSING")
}

func TestBuildReportRejectsBindingThatOmitsMultiEnvironmentCommandClass(t *testing.T) {
	input := validRequirementBindingInput()
	input["witnessCommands"].([]any)[0].(map[string]any)["environmentClasses"] = []any{"local-go", "local-python"}
	delete(input["witnessCommands"].([]any)[0].(map[string]any), "environmentClass")

	record, exitCode, err := BuildReport(input)
	if err != nil {
		t.Fatalf("BuildReport() unexpected error=%v", err)
	}
	if exitCode == 0 || record.State != "failed" {
		t.Fatalf("BuildReport() exit=%d state=%s, want failed", exitCode, record.State)
	}
	assertRuleDiagnosticContains(t, record.RuleResults, "binding proofkit.test.scenario.one omits command environmentClass=local-python")
}

func TestBuildReportRejectsBindingWithoutCommandIDs(t *testing.T) {
	input := validRequirementBindingInput()
	input["bindings"].([]any)[0].(map[string]any)["commandIds"] = []any{}

	record, exitCode, err := BuildReport(input)
	if err != nil {
		t.Fatalf("BuildReport() unexpected error=%v", err)
	}
	if exitCode == 0 || record.State != "failed" {
		t.Fatalf("BuildReport() exit=%d state=%s, want failed", exitCode, record.State)
	}
	assertRuleDiagnosticContains(t, record.RuleResults, "binding proofkit.test.scenario.one must cite at least one commandId")
}

func TestBuildReportRejectsUnboundWitnessCommand(t *testing.T) {
	input := validRequirementBindingInput()
	input["witnessCommands"] = append(input["witnessCommands"].([]any), map[string]any{
		"command":          "go test ./internal/unbound",
		"commandId":        "proofkit.unbound-command",
		"environmentClass": "local-go",
	})

	record, exitCode, err := BuildReport(input)
	if err != nil {
		t.Fatalf("BuildReport() unexpected error=%v", err)
	}
	if exitCode == 0 || record.State != "failed" {
		t.Fatalf("BuildReport() exit=%d state=%s, want failed", exitCode, record.State)
	}
	assertRuleDiagnosticContains(t, record.RuleResults, "witness command is not referenced by any binding commandId: proofkit.unbound-command")

	_, err = BuildWitnessPlanInput(input, map[string]any{
		"schemaVersion": json.Number("1"),
		"parallelGroups": []any{
			map[string]any{"id": "local", "maxParallel": json.Number("1")},
		},
	})
	if err == nil || !strings.Contains(err.Error(), "cannot project witness-plan input from failed requirement proof bindings") {
		t.Fatalf("BuildWitnessPlanInput() error=%v, want failed projection", err)
	}
}

func TestBuildReportRejectsEmptyWitnessCommandEnvironmentClasses(t *testing.T) {
	input := validRequirementBindingInput()
	input["witnessCommands"].([]any)[0].(map[string]any)["environmentClasses"] = []any{}
	delete(input["witnessCommands"].([]any)[0].(map[string]any), "environmentClass")

	_, _, err := BuildReport(input)
	if err == nil || !strings.Contains(err.Error(), "environmentClasses must be non-empty") {
		t.Fatalf("BuildReport() error=%v, want non-empty environmentClasses rejection", err)
	}
}

func TestBuildEvidenceGraphBuildsGraphAndRejectsFailedReport(t *testing.T) {
	commandcoverage.SemanticRoute(t, "proofkit.command_coverage.source_oracle.v1.106664769115320409045707252880376697541304793801587746134683234647988969824937")
	graph, exitCode, err := BuildEvidenceGraph(validRequirementBindingInput())
	if err != nil {
		t.Fatalf("BuildEvidenceGraph() error=%v", err)
	}
	if exitCode != 0 {
		t.Fatalf("BuildEvidenceGraph() exit=%d, want 0", exitCode)
	}
	graphRecord := graph.(map[string]any)
	if graphRecord["graphKind"] != "proofkit.requirement-evidence-graph" || graphRecord["requirementCount"] != 2 {
		t.Fatalf("graph=%#v, want graph kind and two requirements", graphRecord)
	}

	input := validRequirementBindingInput()
	input["bindings"].([]any)[0].(map[string]any)["commandIds"] = []any{"proofkit.command.missing"}
	_, exitCode, err = BuildEvidenceGraph(input)
	if exitCode != 1 || err == nil || !strings.Contains(err.Error(), "cannot build evidence graph from failed requirement proof bindings") {
		t.Fatalf("BuildEvidenceGraph() exit=%d err=%v, want failed binding rejection", exitCode, err)
	}
}

func TestBuildProofSliceSelectsRequirementsAndRejectsFailedReport(t *testing.T) {
	commandcoverage.SemanticRoute(t, "proofkit.command_coverage.source_oracle.v1.044542665943108637823252106214058056605966553305196284592890698016502907775137")
	input := validRequirementBindingInput()
	input["selection"] = map[string]any{
		"changedPaths":   []any{},
		"ownerIds":       []any{},
		"requirementIds": []any{"REQ-PROOFKIT-ONE"},
	}

	slice, exitCode, err := BuildProofSlice(input)
	if err != nil {
		t.Fatalf("BuildProofSlice() error=%v", err)
	}
	if exitCode != 0 {
		t.Fatalf("BuildProofSlice() exit=%d, want 0", exitCode)
	}
	sliceRecord := slice.(map[string]any)
	if sliceRecord["sliceKind"] != "proofkit.requirement-proof-slice" ||
		sliceRecord["selectedRequirementCount"] != 1 ||
		sliceRecord["omittedRequirementCount"] != 1 {
		t.Fatalf("slice=%#v, want one selected and one omitted requirement", sliceRecord)
	}

	input = validRequirementBindingInput()
	input["bindings"].([]any)[0].(map[string]any)["commandIds"] = []any{"proofkit.command.missing"}
	_, exitCode, err = BuildProofSlice(input)
	if exitCode != 1 || err == nil || !strings.Contains(err.Error(), "cannot build proof slice from failed requirement proof bindings") {
		t.Fatalf("BuildProofSlice() exit=%d err=%v, want failed binding rejection", exitCode, err)
	}
}

func TestProofSliceSelectsExactPaths(t *testing.T) {
	t.Run("shared witness after a path change", checkSharedWitnessRoutesAfterPathChange)
	for _, field := range []struct{ list, key string }{{"bindings", "witnessPath"}, {"requirements", "specPath"}} {
		for _, path := range []string{" specs/test.go", "specs/test.go "} {
			input := validRequirementBindingInput()
			rows := input[field.list].([]any)
			rows[0].(map[string]any)[field.key] = "specs/test.go"
			rows[1].(map[string]any)[field.key] = path
			input["selection"] = map[string]any{"changedPaths": []any{path}}
			result, err := Build(input)
			if err != nil {
				t.Fatal(err)
			}
			selected := result.Slice["selectedRequirements"].([]any)
			if len(selected) != 1 || selected[0].(map[string]any)["requirementId"] != "REQ-PROOFKIT-TWO" ||
				!reflect.DeepEqual(result.Input.Selection.ChangedPaths, []string{path}) {
				t.Fatalf("%s %q selected the wrong paths: %v", field.key, path, result.Slice)
			}
			replayed, err := Build(InputValue(result.Input))
			if err != nil || !reflect.DeepEqual(result, replayed) {
				t.Fatalf("replayed %s %q changed: %v", field.key, path, err)
			}
			input["selection"] = map[string]any{"changedPaths": []any{path, "specs/test.go"}}
			if both, err := Build(input); err != nil || both.Slice["selectedRequirementCount"] != 2 {
				t.Fatalf("distinct %s values were merged: %v", field.key, err)
			}
			input["selection"] = map[string]any{"changedPaths": []any{path, path}}
			if _, err := Build(input); err == nil {
				t.Fatal("duplicate path was accepted")
			}
		}
	}
}

func checkSharedWitnessRoutesAfterPathChange(t *testing.T) {
	input := validRequirementBindingInput()
	rows := input["bindings"].([]any)
	first, second := rows[0].(map[string]any), rows[1].(map[string]any)
	const oldPath, newPath = "internal/test_one.go", "internal/test_split.go"
	// Both routes share the kind, command, environment, witness ID and
	// initially even the file. The two selectors still have distinct owners.
	second["witnessId"], second["witnessPath"] = first["witnessId"], oldPath
	for i, name := range []string{"TestOne", "TestTwo"} {
		rows[i].(map[string]any)["witnessSelectors"] = []any{
			map[string]any{"selector": name, "command": "go test ./internal -run '^" + name + "$'"},
		}
	}
	check := func(path string, want ...map[string]any) {
		t.Helper()
		input["selection"] = map[string]any{"changedPaths": []any{path}}
		slice, code, err := BuildProofSlice(input)
		if err != nil || code != 0 {
			t.Fatalf("select %q: exit=%d, error=%v", path, code, err)
		}
		got := slice.(map[string]any)["selectedRequirements"].([]any)
		if len(got) != len(want) {
			t.Fatalf("select %q: got %d requirements, want %d", path, len(got), len(want))
		}
		for i, binding := range want {
			req := got[i].(map[string]any)
			scenarios := req["scenarios"].([]any)
			if req["requirementId"] != binding["requirementId"] || len(scenarios) != 1 {
				t.Fatalf("select %q: unexpected route for %v", path, binding["requirementId"])
			}
			for _, key := range []string{"scenarioId", "witnessId", "witnessPath", "witnessSelectors"} {
				if !reflect.DeepEqual(scenarios[0].(map[string]any)[key], binding[key]) {
					t.Fatalf("select %q: %v lost %s", path, req["requirementId"], key)
				}
			}
		}
	}
	check(oldPath, first, second)
	check(newPath)
	first["witnessPath"] = newPath
	check(oldPath, second)
	check(newPath, first)

	// Keeping both paths under one requirement/scenario/witness key is invalid.
	previous := maps.Clone(first)
	previous["witnessPath"] = oldPath
	input["bindings"] = append(rows, previous)
	if slice, code, err := BuildProofSlice(input); err == nil || code != 1 || slice != nil || !strings.Contains(err.Error(), "duplicate binding scenario/witness") {
		t.Fatalf("ambiguous route returned a slice: exit=%d error=%v", code, err)
	}
}

func validRequirementBindingInput() map[string]any {
	return map[string]any{
		"schemaVersion": json.Number("1"),
		"bindingId":     "proofkit.test.bindings",
		"requirements": []any{
			map[string]any{
				"claimLevel":    "blocking",
				"nonClaims":     []any{"Requirement one test fixture does not execute commands."},
				"ownerId":       "proofkit.test",
				"proofState":    "witness_backed",
				"requirementId": "REQ-PROOFKIT-ONE",
				"specPath":      "docs/specs/proofkit-test/requirements.v1.json",
			},
			map[string]any{
				"claimLevel":    "blocking",
				"nonClaims":     []any{"Requirement two test fixture does not execute commands."},
				"ownerId":       "proofkit.test",
				"proofState":    "witness_backed",
				"requirementId": "REQ-PROOFKIT-TWO",
				"specPath":      "docs/specs/proofkit-test/requirements.v1.json",
			},
		},
		"bindings": []any{
			map[string]any{
				"commandIds":         []any{"proofkit.test.command"},
				"environmentClasses": []any{"local-go"},
				"requirementId":      "REQ-PROOFKIT-ONE",
				"scenarioId":         "proofkit.test.scenario.one",
				"witnessId":          "proofkit.test.witness.one",
				"witnessKind":        "contract",
				"witnessPath":        "internal/test_one.go",
			},
			map[string]any{
				"commandIds":         []any{"proofkit.test.command"},
				"environmentClasses": []any{"local-go"},
				"requirementId":      "REQ-PROOFKIT-TWO",
				"scenarioId":         "proofkit.test.scenario.two",
				"witnessId":          "proofkit.test.witness.two",
				"witnessKind":        "contract",
				"witnessPath":        "internal/test_two.go",
			},
		},
		"witnessCommands": []any{
			map[string]any{
				"command":          "go test ./internal/test",
				"commandId":        "proofkit.test.command",
				"environmentClass": "local-go",
			},
		},
		"selection": map[string]any{
			"changedPaths":   []any{},
			"ownerIds":       []any{},
			"requirementIds": []any{},
		},
		"nonClaims": []any{"Requirement binding test input does not execute witnesses."},
	}
}

func assertRuleDiagnosticContains(t *testing.T, rules []report.RuleResult, want string) {
	t.Helper()
	for _, rule := range rules {
		if strings.Contains(rule.Message, want) {
			return
		}
		for _, diagnostic := range rule.Diagnostics {
			if text, ok := diagnostic.Value.(string); ok && strings.Contains(text, want) {
				return
			}
		}
	}
	t.Fatalf("rule diagnostics do not contain %q: %#v", want, rules)
}
