package requirementcoverageview

import (
	"encoding/json"
	"maps"
	"reflect"
	"strings"
	"testing"
)

func TestCoverageReadmissionUsesBindingWitnessKinds(t *testing.T) {
	for _, kind := range []string{"contract", "falsification", "technical"} {
		input := validCoverageInput(t).(map[string]any)
		proof := input["requirementProofBinding"].(map[string]any)
		proof["bindings"].([]any)[0].(map[string]any)["witnessKind"] = kind
		view, code, err := BuildJSON(input, Options{})
		if err != nil || code != 0 {
			t.Fatalf("%s: exit %d, %v", kind, code, err)
		}
		report, err := AdmitOutput(view)
		if err != nil {
			t.Fatal(err)
		}
		row := report["requirementCoverage"].([]any)[0].(map[string]any)
		scenario := row["scenarios"].([]any)[0].(map[string]any)
		if scenario["witnessKind"] != kind {
			t.Fatalf("witnessKind = %v, want %s", scenario["witnessKind"], kind)
		}
		scenario["witnessKind"] = "not_a_witness_kind"
		if _, err := AdmitOutput(report); err == nil || !strings.Contains(err.Error(), "witnessKind") {
			t.Fatalf("unsupported witness kind: %v", err)
		}
	}
}

func TestStructuredCoverageRequiresReportWideSharedCommandEnvironment(t *testing.T) {
	input := validCoverageInput(t).(map[string]any)
	proof := input["requirementProofBinding"].(map[string]any)
	const otherID = "REQ-PROOFKIT-COVERAGE-002"
	group := coverageSourceGroup(input["requirementSource"].(map[string]any))
	member := maps.Clone(group["members"].([]any)[0].(map[string]any))
	member["requirementId"], member["statementCompletion"] = otherID, "A second requirement uses the same command."
	group["members"] = append(group["members"].([]any), member)
	requirement := maps.Clone(proof["requirements"].([]any)[0].(map[string]any))
	requirement["requirementId"] = otherID
	proof["requirements"] = append(proof["requirements"].([]any), requirement)

	// All three share local-go, but the sets are unequal. The unrelated
	// command need not have anything in common with the shared command.
	first := proof["bindings"].([]any)[0].(map[string]any)
	second, third, separate := maps.Clone(first), maps.Clone(first), maps.Clone(first)
	first["environmentClasses"] = []any{"alpha", "local-go"}
	second["scenarioId"], second["environmentClasses"] = "case.second", []any{"beta", "local-go"}
	third["requirementId"], third["environmentClasses"] = otherID, []any{"alpha", "beta", "local-go"}
	separate["scenarioId"], separate["environmentClasses"] = "case.separate", []any{"other"}
	separate["commandIds"] = []any{"separate"}
	proof["bindings"] = []any{first, second, third, separate}
	proof["witnessCommands"] = append(proof["witnessCommands"].([]any), map[string]any{
		"commandId": "separate", "command": "go test ./other", "environmentClass": "other",
	})
	entry := inventoryEntry(input)
	entry["requirementRefs"] = []any{first["requirementId"], otherID}
	entry["commandRefs"] = []any{"proofkit.coverage.command", "separate"}
	view, code, err := BuildJSON(input, Options{})
	if err != nil || code != 0 {
		t.Fatalf("valid shared command: exit %d, %v", code, err)
	}
	report, err := AdmitOutput(view)
	if err != nil {
		t.Fatal(err)
	}

	// Each pair still intersects, but no nonempty command environment set
	// is contained in all three. Keep the affected requirement union exact.
	split := []any{"alpha", "beta"}
	third["environmentClasses"] = split
	if _, code, err = BuildJSON(input, Options{}); code != 1 || err == nil {
		t.Fatal("the binding owner accepted the split")
	}
	row := report["requirementCoverage"].([]any)[1].(map[string]any)
	row["environmentClasses"] = split
	row["scenarios"].([]any)[0].(map[string]any)["environmentClasses"] = split
	if _, err := AdmitOutput(report); err == nil || !strings.Contains(err.Error(), "common environment") {
		t.Fatalf("expected shared-command environment refusal: %v", err)
	}
}

func TestStructuredCoverageReadmissionRequiresCommandRoutes(t *testing.T) {
	input := validCoverageInput(t).(map[string]any)
	universe := input["coverageUniverse"].(map[string]any)
	universe["completenessDeclaration"] = "selected_paths_advisory"
	universe["commandRefs"] = []any{"proofkit.coverage.command", "proofkit.coverage.extra"}
	view, code, err := BuildJSON(input, Options{})
	if err != nil || code != 0 {
		t.Fatalf("additional declared command: exit %d, %v", code, err)
	}
	report, err := AdmitOutput(view)
	if err != nil || len(report["commandCoverage"].([]any)) != 2 {
		t.Fatalf("valid command superset rejected: %v", err)
	}
	for _, tc := range []struct {
		field string
		value []any
		want  string
	}{
		{"commandIds", []any{}, "commandIds"},
		{"environmentClasses", []any{}, "environmentClasses"},
		{"commandIds", []any{"absent"}, "commandCoverage"},
	} {
		changed := cloneCoverageJSONValue(report).(map[string]any)
		row := changed["requirementCoverage"].([]any)[0].(map[string]any)
		scenario := row["scenarios"].([]any)[0].(map[string]any)
		scenario[tc.field], row[tc.field] = tc.value, tc.value
		if _, err := AdmitOutput(changed); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s = %v: got %v, want %s refusal", tc.field, tc.value, err, tc.want)
		}
		if len(tc.value) == 0 && OutputShape().CheckGenerated(changed, "coverage") == nil {
			t.Errorf("schema admitted an empty structured %s", tc.field)
		}
	}
}

func TestCompactCoverageReadmissionRequiresExactRouteIDs(t *testing.T) {
	input := validCoverageInput(t).(map[string]any)
	binding := compactCoverageBinding("proofkit.coverage::scenario")
	binding[6] = []any{}
	for _, index := range []int{7, 8} {
		binding[index].([]any)[1] = []any{}
	}
	input["requirementProofBinding"] = nil
	input["compactProofContract"] = validCompactCoverageContract(binding)
	input["localEnvironmentPolicy"] = map[string]any{"authority": "caller_provided", "localEnvironmentClasses": []any{}}
	inventoryEntry(input)["witnessRefs"] = []any{}
	view, code, err := BuildJSON(input, Options{})
	if err != nil || code != 0 {
		t.Fatalf("compact view with empty environment lists: exit %d, %v", code, err)
	}
	report, err := AdmitOutput(view)
	if err != nil {
		t.Fatal(err)
	}
	row := report["requirementCoverage"].([]any)[0].(map[string]any)
	scenario := row["scenarios"].([]any)[0].(map[string]any)
	check := func(target map[string]any, key string) {
		t.Helper()
		exact := target[key].(string)
		defer func() { target[key] = exact }()
		for _, invalid := range []string{" " + exact + " ", strings.Replace(exact, ":", ": ", 1)} {
			target[key] = invalid
			if _, err := AdmitOutput(report); err == nil || !strings.Contains(err.Error(), key) {
				t.Errorf("noncanonical %s: %v", key, err)
			}
			if OutputShape().CheckGenerated(report, "coverage") == nil {
				t.Errorf("schema admitted noncanonical %s", key)
			}
		}
	}
	check(scenario, "bindingRecordId")
	for _, parent := range []map[string]any{scenario, row} {
		for _, raw := range parent["declaredWitnessRoutes"].([]any) {
			route := raw.(map[string]any)
			check(route, "bindingRecordId")
			check(route, "witnessRouteId")
		}
	}
	// Compact commands are inventory references. An unknown reference must
	// remain reportable even though it has no commandCoverage parent.
	inventoryEntry(input)["commandRefs"] = []any{"absent"}
	failed, code, err := BuildJSON(input, Options{})
	if err != nil || code != 1 {
		t.Fatalf("unknown compact command: exit %d, %v", code, err)
	}
	if _, err := AdmitOutput(failed); err != nil {
		t.Fatal(err)
	}
}

func TestStructuredCoveragePreservesScenarioWitnessPairs(t *testing.T) {
	input := validCoverageInput(t).(map[string]any)
	proof := input["requirementProofBinding"].(map[string]any)
	first := proof["bindings"].([]any)[0].(map[string]any)
	second := maps.Clone(first)
	second["witnessId"], second["witnessPath"] = "proofkit.coverage.witness.extra", "tests/second.go"
	third := maps.Clone(first)
	third["scenarioId"] = "proofkit.coverage.scenario.next"
	proof["bindings"] = []any{third, second, first}
	inventoryEntry(input)["witnessRefs"] = []any{first["witnessId"], second["witnessId"]}

	view, code, err := BuildJSON(input, Options{})
	if err != nil || code != 0 {
		t.Fatalf("structured view: exit %d, %v", code, err)
	}
	output, err := AdmitOutput(view)
	if err != nil {
		t.Fatal(err)
	}
	row := output["requirementCoverage"].([]any)[0].(map[string]any)
	rows := row["scenarios"].([]any)
	if row["scenarioCount"] != json.Number("3") || len(rows) != 3 {
		t.Fatalf("scenarioCount must count all scenario/witness rows: %v", rows)
	}
	for i, want := range []map[string]any{first, second, third} {
		got := rows[i].(map[string]any)
		for _, key := range []string{"scenarioId", "witnessId", "witnessPath"} {
			if got[key] != want[key] {
				t.Fatalf("scenario row %d %s = %v, want %v", i, key, got[key], want[key])
			}
		}
	}
	for _, invalid := range [][]any{{rows[1], rows[0], rows[2]}, {rows[0], rows[0], rows[2]}, {rows[2], rows[0], rows[1]}} {
		row["scenarios"] = invalid
		if _, err := AdmitOutput(output); err == nil || !strings.Contains(err.Error(), "sorted and unique") {
			t.Fatalf("invalid scenario/witness order or duplicate: %v", err)
		}
	}
	proof["bindings"] = []any{first, first}
	if _, _, err := BuildJSON(input, Options{}); err == nil {
		t.Fatal("duplicate binding was accepted")
	}
}

func TestAdmitOutputRejectsRequirementProofProjectionDrift(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(map[string]any)
		want   string
	}{
		{
			name: "scenario removal",
			mutate: func(row map[string]any) {
				row["scenarios"] = []any{}
				row["scenarioCount"] = 0
			},
			want: "proofState and scenarios are inconsistent",
		},
		{
			name: "scenario count",
			mutate: func(row map[string]any) {
				row["scenarioCount"] = 0
			},
			want: "scenarioCount does not match scenarios",
		},
		{
			name: "command union",
			mutate: func(row map[string]any) {
				row["commandIds"] = []any{}
			},
			want: "commandIds are not derived from scenarios",
		},
		{
			name: "environment union",
			mutate: func(row map[string]any) {
				row["environmentClasses"] = []any{}
			},
			want: "environmentClasses are not derived from scenarios",
		},
		{
			name: "witness union",
			mutate: func(row map[string]any) {
				row["witnessRefs"] = []any{}
			},
			want: "witnessRefs are not derived from scenarios",
		},
	}
	for _, item := range tests {
		t.Run(item.name, func(t *testing.T) {
			view, _, err := BuildJSON(validCoverageInput(t), Options{})
			if err != nil {
				t.Fatalf("BuildJSON() error=%v", err)
			}
			record := view.(map[string]any)
			item.mutate(record["requirementCoverage"].([]any)[0].(map[string]any))
			if _, err := AdmitOutput(record); err == nil || !strings.Contains(err.Error(), item.want) {
				t.Fatalf("AdmitOutput() error=%v, want %q", err, item.want)
			}
		})
	}
}

func TestCoverageReadmissionReplaysDeadZoneRelations(t *testing.T) {
	for _, scope := range []string{"selected_owner_surfaces", "full_repository", "selected_paths_advisory"} {
		t.Run(scope, func(t *testing.T) {
			input := validCoverageInput(t).(map[string]any)
			universe := input["coverageUniverse"].(map[string]any)
			universe["completenessDeclaration"] = scope
			universe["ownerIds"] = []any{"proofkit.coverage", "proofkit.other"}
			path := inventoryEntry(input)["sourcePath"].(string)
			// A code and spec surface may share both the same owner and path.
			for _, key := range []string{"codeSurfaces", "specSurfaces", "testSurfaces"} {
				item := universe[key].([]any)[0].(map[string]any)
				item["ownerId"], item["path"] = "proofkit.other", path
			}
			universe["testSurfaces"] = append(universe["testSurfaces"].([]any),
				map[string]any{"ownerId": "proofkit.coverage", "path": path + " ", "surfaceId": "test.distinct"},
				map[string]any{"ownerId": "proofkit.other", "path": "tests/second.go", "surfaceId": "test.second"})
			view, code, err := BuildJSON(input, Options{})
			if err != nil || (code == 0) != (scope == "selected_paths_advisory") {
				t.Fatalf("dead-zone report: exit %d, %v", code, err)
			}
			output, err := AdmitOutput(view)
			if err != nil {
				t.Fatal(err)
			}
			zones := output["deadZones"].([]any)
			if len(zones) != 5 {
				t.Fatalf("got %d dead zones, want 5", len(zones))
			}
			for _, raw := range zones {
				zone := raw.(map[string]any)
				check := func(field, value string) {
					t.Helper()
					original := zone[field]
					zone[field] = value
					if _, err := AdmitOutput(output); err == nil || !strings.Contains(err.Error(), "deadZones") {
						t.Errorf("%s accepted inconsistent %s %q: %v", zone["surfaceId"], field, value, err)
					}
					zone[field] = original
				}
				check("ownerId", "proofkit.outside")
				switch zone["surfaceId"] {
				case "test.distinct": // Exact match to the retained inventory.
					check("path", path)
				case "test.second": // Duplicate owner/path under another ID.
					check("path", path)
				default:
					check("ownerId", "proofkit.coverage")
				}
			}
		})
	}
}

func TestCoverageDeadZonesAccountForUnmappedTests(t *testing.T) {
	input := validCoverageInput(t).(map[string]any)
	universe := input["coverageUniverse"].(map[string]any)
	surface := universe["testSurfaces"].([]any)[0].(map[string]any)
	surface["path"] = "tests/another.go"
	entry := inventoryEntry(input)
	entry["evidenceClass"] = "helper_or_testkit"
	for _, field := range []string{"requirementRefs", "commandRefs", "witnessRefs", "ownerInvariantRefs"} {
		entry[field] = []any{}
	}
	delete(entry, "falsifier")
	delete(entry, "oracle")
	view, _, err := BuildJSON(input, Options{})
	if err != nil {
		t.Fatal(err)
	}
	output, err := AdmitOutput(view)
	if err != nil || len(output["unmappedTests"].([]any)) != 1 || len(output["deadZones"].([]any)) != 1 {
		t.Fatalf("expected one unmapped test and one distinct unbound surface: %v", err)
	}
	output["deadZones"].([]any)[0].(map[string]any)["path"] = entry["sourcePath"]
	if _, err := AdmitOutput(output); err == nil || !strings.Contains(err.Error(), "deadZones") {
		t.Fatalf("retained unmapped test was ignored: %v", err)
	}
}

func TestCoverageDeadZonesKeepSurfaceKind(t *testing.T) {
	input := validCoverageInput(t).(map[string]any)
	universe := input["coverageUniverse"].(map[string]any)
	universe["ownerIds"] = []any{"proofkit.coverage", "proofkit.other"}
	lists := []string{"codeSurfaces", "specSurfaces", "testSurfaces"}
	for _, list := range lists {
		universe[list].([]any)[0].(map[string]any)["surfaceId"] = "shared"
	}
	if _, code, err := BuildJSON(input, Options{}); err != nil || code != 0 {
		t.Fatalf("covered surfaces: exit %d, %v", code, err)
	}
	for _, list := range lists {
		universe[list].([]any)[0].(map[string]any)["ownerId"] = "proofkit.other"
	}
	view, code, err := BuildJSON(input, Options{})
	if err != nil || code != 1 {
		t.Fatalf("uncovered surfaces: exit %d, %v", code, err)
	}
	output, err := AdmitOutput(view)
	if err != nil {
		t.Fatal(err)
	}
	zones := output["deadZones"].([]any)
	if len(zones) != 3 || len(output["failures"].([]any)) != 3 {
		t.Fatalf("lost dead zones or diagnostics: %v, %v", zones, output["failures"])
	}
	for i, kind := range []string{"unbound_code_surface", "unbound_spec_surface", "unbound_test_surface"} {
		zone := zones[i].(map[string]any)
		if zone["surfaceId"] != "shared" || zone["deadZoneKind"] != kind ||
			!stringArrayContains(output["failures"], "dead_zone:"+kind+":shared") {
			t.Fatalf("dead zone %d or its diagnostic lost %s", i, kind)
		}
	}
	for _, invalid := range [][]any{{zones[1], zones[0], zones[2]}, {zones[0], zones[0], zones[2]}} {
		output["deadZones"] = invalid
		if _, err := AdmitOutput(output); err == nil || !strings.Contains(err.Error(), "sorted and unique") {
			t.Fatalf("invalid dead-zone order or duplicate: %v", err)
		}
	}
	codes := universe["codeSurfaces"].([]any)
	universe["codeSurfaces"] = append(codes, codes[0])
	if _, _, err := BuildJSON(input, Options{}); err == nil || !strings.Contains(err.Error(), "duplicate surfaceId") {
		t.Fatalf("duplicate within a single surface kind: %v", err)
	}
}

func TestCoverageReadmissionUsesTypedPaths(t *testing.T) {
	const path = "docs/risk-assessment.md"
	for _, mode := range []string{"structured", "compact"} {
		t.Run(mode, func(t *testing.T) {
			input := validCoverageInput(t).(map[string]any)
			entry := inventoryEntry(input)
			entry["sourcePath"], entry["selector"] = path, path+"::Check"
			const spec = "docs/specs/risk-assessment"
			input["requirementSource"].(map[string]any)["specPackagePath"] = spec
			universe := input["coverageUniverse"].(map[string]any)
			universe["specSurfaces"].([]any)[0].(map[string]any)["path"] = spec + "/requirements.v2.json"
			universe["testSurfaces"].([]any)[0].(map[string]any)["path"] = path
			if mode == "compact" {
				row := compactCoverageBinding("proofkit.coverage::scenario")
				row[7].([]any)[0] = path + "::Positive"
				row[8].([]any)[0] = path + "::Negative"
				input["compactProofContract"] = validCompactCoverageContract(row)
				input["requirementProofBinding"] = nil
				input["localEnvironmentPolicy"] = map[string]any{"authority": "caller_provided", "localEnvironmentClasses": []any{"local-go"}}
				entry["witnessRefs"] = []any{}
			} else {
				proof := input["requirementProofBinding"].(map[string]any)
				proof["requirements"].([]any)[0].(map[string]any)["specPath"] = spec + "/requirements.v2.json"
				proof["bindings"].([]any)[0].(map[string]any)["witnessPath"] = path
			}
			view, code, err := BuildJSON(input, Options{})
			if err != nil || code != 0 {
				t.Fatalf("view: exit %d, %v", code, err)
			}
			before := cloneCoverageJSONValue(view)
			output, err := AdmitOutput(view)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(before, view) {
				t.Fatal("typed path validation changed the view")
			}
			row := output["requirementCoverage"].([]any)[0].(map[string]any)
			test := row["tests"].([]any)[0].(map[string]any)
			if test["sourcePath"] != path || test["selector"] != path+"::Check" {
				t.Fatal("test path or selector lost during re-admission")
			}
			if mode == "compact" {
				route := row["declaredWitnessRoutes"].([]any)[0].(map[string]any)
				original := route["selector"].(string)
				route["selector"] = original + " "
				if _, err := AdmitOutput(output); err == nil {
					t.Fatal("noncanonical selector accepted")
				}
				route["selector"] = original
			}
			output["nonClaims"] = append(output["nonClaims"].([]any), path)
			if _, err := AdmitOutput(output); err == nil {
				t.Fatal("free text was treated as a path")
			}
		})
	}
	output := coverageRecordWithOwnerInvariant(t)
	output["ownerInvariantCoverage"].([]any)[0].(map[string]any)["sourcePath"] = path
	if _, err := AdmitOutput(output); err != nil {
		t.Fatal(err)
	}
}

func TestAdmitOutputRejectsIncompleteProjectedTestFields(t *testing.T) {
	for _, field := range projectedTestKeys {
		t.Run(field, func(t *testing.T) {
			view, _, err := BuildJSON(validCoverageInput(t), Options{})
			if err != nil {
				t.Fatalf("BuildJSON() error=%v", err)
			}
			record := view.(map[string]any)
			mutateProjectedTestCopies(t, record, "test.coverage.semantic", func(test map[string]any) {
				delete(test, field)
			})
			if _, err := AdmitOutput(record); err == nil {
				t.Fatalf("AdmitOutput() admitted projected test without %s", field)
			}
		})
	}
}

func TestAdmitOutputRejectsMissingInverseParentProjection(t *testing.T) {
	for _, rowsKey := range []string{"requirementCoverage", "ownerInvariantCoverage", "commandCoverage"} {
		t.Run(rowsKey, func(t *testing.T) {
			record := coverageRecordWithOwnerInvariant(t)
			row := record[rowsKey].([]any)[0].(map[string]any)
			row["tests"] = []any{}
			if _, err := AdmitOutput(record); err == nil || !strings.Contains(err.Error(), "missing from retained parent") {
				t.Fatalf("AdmitOutput() error=%v, want inverse parent projection rejection", err)
			}
		})
	}
}

func TestAdmitOutputRejectsCompactProjectionDrift(t *testing.T) {
	buildCompact := func(t *testing.T) map[string]any {
		t.Helper()
		input := validCoverageInput(t).(map[string]any)
		input["requirementProofBinding"] = nil
		input["compactProofContract"] = validCompactCoverageContract()
		input["localEnvironmentPolicy"] = map[string]any{
			"authority": "caller_provided", "localEnvironmentClasses": []any{"local-go"},
		}
		inventoryEntry(input)["witnessRefs"] = []any{}
		view, _, err := BuildJSON(input, Options{})
		if err != nil {
			t.Fatalf("BuildJSON() error=%v", err)
		}
		return view.(map[string]any)
	}
	for _, item := range []struct {
		name   string
		mutate func(map[string]any)
		want   string
	}{
		{name: "duplicate compact scenario", mutate: func(row map[string]any) {
			scenario := row["scenarios"].([]any)[0]
			row["scenarios"], row["scenarioCount"] = []any{scenario, scenario}, 2
		}, want: "sorted and unique by scenarioId"},
		{name: "command ids", mutate: func(row map[string]any) { row["commandIds"] = []any{"proofkit.coverage.other"} }, want: "commandIds are not derived from projected tests"},
		{name: "witness selector", mutate: func(row map[string]any) {
			row["declaredWitnessRoutes"].([]any)[0].(map[string]any)["selector"] = "not-a-selector"
		}, want: "repo/path::stable_anchor"},
		{name: "verify command", mutate: func(row map[string]any) { row["verifyCommands"] = []any{"go test ./...; false"} }, want: "shell control tokens"},
		{name: "valid witness selector substitution", mutate: func(row map[string]any) {
			row["declaredWitnessRoutes"].([]any)[0].(map[string]any)["selector"] = "internal/command/requirementcoverageview/requirementcoverageview_test.go::falsification.substituted"
		}, want: "witnessRouteId does not match"},
		{name: "valid verify command substitution", mutate: func(row map[string]any) {
			row["verifyCommands"] = []any{"go test ./internal/command/requirementcontext"}
		}, want: "verifyCommands are not derived from scenarios"},
		{name: "delimiter collision in route verify commands", mutate: func(row map[string]any) {
			scenario := row["scenarios"].([]any)[0].(map[string]any)
			scenarioRoute := scenario["declaredWitnessRoutes"].([]any)[0].(map[string]any)
			projectedRoute := row["declaredWitnessRoutes"].([]any)[0].(map[string]any)
			scenarioRoute["verifyCommands"] = []any{"alpha", "beta"}
			projectedRoute["verifyCommands"] = []any{"alpha\x1fbeta"}
			scenario["verifyCommands"] = []any{"alpha", "beta", "go test ./internal/command/requirementcoverageview"}
			row["verifyCommands"] = []any{"alpha", "beta", "go test ./internal/command/requirementcoverageview"}
		}, want: "declaredWitnessRoutes are not the exact scenario route union"},
		{name: "valid but unscoped scenario id", mutate: func(row map[string]any) {
			row["scenarios"].([]any)[0].(map[string]any)["scenarioId"] = "arbitrary-scenario"
		}, want: "surface_id::stable_anchor"},
		{name: "scenario surface mismatch", mutate: func(row map[string]any) {
			row["scenarios"].([]any)[0].(map[string]any)["scenarioId"] = "other.surface::scenario"
		}, want: "scenarioId must be scoped to surfaceId"},
		{name: "scenario parent requirement mismatch", mutate: func(row map[string]any) {
			row["scenarios"].([]any)[0].(map[string]any)["requirementId"] = "REQ-PROOFKIT-COVERAGE-OTHER"
		}, want: "requirementId must match its parent requirement row"},
	} {
		t.Run(item.name, func(t *testing.T) {
			record := buildCompact(t)
			item.mutate(record["requirementCoverage"].([]any)[0].(map[string]any))
			if _, err := AdmitOutput(record); err == nil || !strings.Contains(err.Error(), item.want) {
				t.Fatalf("AdmitOutput() error=%v, want %q", err, item.want)
			}
		})
	}
}

func TestAdmitOutputRequiresEveryCompactScenarioAndRouteField(t *testing.T) {
	compactRecord := func(t *testing.T) map[string]any {
		t.Helper()
		input := validCoverageInput(t).(map[string]any)
		input["requirementProofBinding"] = nil
		input["compactProofContract"] = validCompactCoverageContract()
		input["localEnvironmentPolicy"] = map[string]any{
			"authority": "caller_provided", "localEnvironmentClasses": []any{"local-go"},
		}
		inventoryEntry(input)["witnessRefs"] = []any{}
		view, _, err := BuildJSON(input, Options{})
		if err != nil {
			t.Fatalf("BuildJSON() error=%v", err)
		}
		return view.(map[string]any)
	}
	scenarioKeys := []string{"bindingRecordId", "bindingVerifyCommands", "declaredWitnessRoutes", "environmentClasses", "requiredEnvironmentClasses", "requirementId", "scenarioId", "surfaceId", "verifyCommands"}
	for _, field := range scenarioKeys {
		t.Run("scenario/"+field, func(t *testing.T) {
			record := compactRecord(t)
			scenario := record["requirementCoverage"].([]any)[0].(map[string]any)["scenarios"].([]any)[0].(map[string]any)
			delete(scenario, field)
			if _, err := AdmitOutput(record); err == nil {
				t.Fatalf("AdmitOutput() admitted compact scenario without %s", field)
			}
		})
	}
	for _, field := range compactWitnessRouteKeys() {
		t.Run("route/"+field, func(t *testing.T) {
			record := compactRecord(t)
			route := record["requirementCoverage"].([]any)[0].(map[string]any)["scenarios"].([]any)[0].(map[string]any)["declaredWitnessRoutes"].([]any)[0].(map[string]any)
			delete(route, field)
			if _, err := AdmitOutput(record); err == nil {
				t.Fatalf("AdmitOutput() admitted compact route without %s", field)
			}
		})
	}
}

func TestAdmitOutputRequiresEveryDeclaredRootField(t *testing.T) {
	for _, field := range outputKeys {
		t.Run(field, func(t *testing.T) {
			view, _, err := BuildJSON(validCoverageInput(t), Options{})
			if err != nil {
				t.Fatalf("BuildJSON() error=%v", err)
			}
			record := view.(map[string]any)
			delete(record, field)
			if _, err := AdmitOutput(record); err == nil || !strings.Contains(err.Error(), "missing required field "+field) {
				t.Fatalf("AdmitOutput() error=%v, want missing required field %s", err, field)
			}
		})
	}
}

func TestAdmitOutputRequiresEveryCoverageRowField(t *testing.T) {
	for _, descriptor := range coverageRowDescriptors {
		for _, field := range coverageRowKeys(descriptor.rowsKey, "structured") {
			t.Run(descriptor.rowsKey+"/"+field, func(t *testing.T) {
				record := coverageRecordWithOwnerInvariant(t)
				delete(record[descriptor.rowsKey].([]any)[0].(map[string]any), field)
				if _, err := AdmitOutput(record); err == nil || !strings.Contains(err.Error(), "missing required field "+field) {
					t.Fatalf("AdmitOutput() error=%v, want missing required field %s", err, field)
				}
			})
		}
	}
}

func TestAdmitOutputValidatesEveryCoverageRowMetadataField(t *testing.T) {
	tests := []struct {
		name    string
		rowsKey string
		field   string
		value   any
	}{
		{name: "requirement claim level", rowsKey: "requirementCoverage", field: "claimLevel", value: json.Number("7")},
		{name: "requirement invariant", rowsKey: "requirementCoverage", field: "invariant", value: json.Number("7")},
		{name: "requirement lifecycle", rowsKey: "requirementCoverage", field: "lifecycleState", value: "unknown"},
		{name: "requirement non claims", rowsKey: "requirementCoverage", field: "nonClaims", value: "not-an-array"},
		{name: "requirement owner", rowsKey: "requirementCoverage", field: "ownerId", value: json.Number("7")},
		{name: "requirement path", rowsKey: "requirementCoverage", field: "specPath", value: "docs/../outside.json"},
		{name: "owner invariant non claims", rowsKey: "ownerInvariantCoverage", field: "nonClaims", value: "not-an-array"},
		{name: "owner invariant owner", rowsKey: "ownerInvariantCoverage", field: "ownerId", value: json.Number("7")},
		{name: "owner invariant path", rowsKey: "ownerInvariantCoverage", field: "sourcePath", value: "docs/../outside.json"},
		{name: "owner invariant summary", rowsKey: "ownerInvariantCoverage", field: "summary", value: json.Number("7")},
	}
	for _, item := range tests {
		t.Run(item.name, func(t *testing.T) {
			record := coverageRecordWithOwnerInvariant(t)
			record[item.rowsKey].([]any)[0].(map[string]any)[item.field] = item.value
			if _, err := AdmitOutput(record); err == nil || !strings.Contains(err.Error(), item.field) {
				t.Fatalf("AdmitOutput() error=%v, want %s metadata rejection", err, item.field)
			}
		})
	}
}

func TestAdmitOutputRejectsNonCanonicalWireProjectionText(t *testing.T) {
	tests := []struct {
		name   string
		field  string
		mutate func(map[string]any)
	}{
		{
			name:  "requirement invariant",
			field: "invariant",
			mutate: func(record map[string]any) {
				row := record["requirementCoverage"].([]any)[0].(map[string]any)
				row["invariant"] = " " + row["invariant"].(string) + " "
			},
		},
		{
			name:  "test selector",
			field: "selector",
			mutate: func(record map[string]any) {
				row := record["requirementCoverage"].([]any)[0].(map[string]any)
				test := row["tests"].([]any)[0].(map[string]any)
				test["selector"] = " " + test["selector"].(string) + " "
			},
		},
		{
			name:  "test inventory digest",
			field: "testInventoryDigest",
			mutate: func(record map[string]any) {
				basis := record["coverageBasis"].(map[string]any)
				basis["testInventoryDigest"] = " " + basis["testInventoryDigest"].(string) + " "
			},
		},
	}
	for _, item := range tests {
		t.Run(item.name, func(t *testing.T) {
			record := coverageRecordWithOwnerInvariant(t)
			item.mutate(record)
			if _, err := AdmitOutput(record); err == nil || !strings.Contains(err.Error(), item.field) {
				t.Fatalf("AdmitOutput() error=%v, want non-canonical %s rejection", err, item.field)
			}
		})
	}
}

func TestAdmitOutputRequiresCanonicalCoverageRowOrder(t *testing.T) {
	secondIDs := map[string]string{
		"requirementCoverage":    "REQ-PROOFKIT-COVERAGE-000",
		"ownerInvariantCoverage": "invariant.coverage.alpha",
		"commandCoverage":        "proofkit.coverage.alpha",
	}
	for _, descriptor := range coverageRowDescriptors {
		t.Run(descriptor.rowsKey, func(t *testing.T) {
			record := coverageRecordWithOwnerInvariant(t)
			rows := record[descriptor.rowsKey].([]any)
			second := cloneCoverageJSONValue(rows[0]).(map[string]any)
			second[descriptor.idKey] = secondIDs[descriptor.rowsKey]
			record[descriptor.rowsKey] = append(rows, second)
			record[descriptor.countKey] = 2
			if err := admitCoverageOutputRows(record, descriptor.rowsKey, descriptor.countKey, descriptor.idKey, record["proofMode"].(string)); err == nil || !strings.Contains(err.Error(), "sorted and unique") {
				t.Fatalf("admitCoverageOutputRows() error=%v, want canonical-order rejection", err)
			}
		})
	}
}

func TestAdmitOutputRetainsCommandOwnedNonClaims(t *testing.T) {
	view, _, err := BuildJSON(validCoverageInput(t), Options{})
	if err != nil {
		t.Fatalf("BuildJSON() error=%v", err)
	}
	record := view.(map[string]any)
	record["nonClaims"] = []any{"Benign caller-owned non-claim."}
	if _, err := AdmitOutput(record); err == nil || !strings.Contains(err.Error(), "command-owned boundary") {
		t.Fatalf("AdmitOutput() error=%v, want command-owned non-claim rejection", err)
	}
}

func TestAdmitOutputReplaysMissingInventoryWarning(t *testing.T) {
	input := validCoverageInput(t).(map[string]any)
	input["testEvidenceInventory"] = nil
	view, _, err := BuildJSON(input, Options{})
	if err != nil {
		t.Fatalf("BuildJSON() error=%v", err)
	}
	record := view.(map[string]any)
	setCoverageAggregateDiagnostics(
		record,
		stringArray(record["failures"]),
		withoutDiagnostic(stringArray(record["warnings"]), "missing_test_inventory:input"),
	)
	if _, err := AdmitOutput(record); err == nil || !strings.Contains(err.Error(), "missing_test_inventory:input warning") {
		t.Fatalf("AdmitOutput() error=%v, want missing-inventory warning rejection", err)
	}
}

func TestAdmitOutputRejectsRemovedValidUnmappedInventoryEntry(t *testing.T) {
	input := validCoverageInput(t)
	entry := inventoryEntry(input)
	entry["evidenceClass"] = "helper_or_testkit"
	entry["commandRefs"] = []any{}
	entry["ownerInvariantRefs"] = []any{}
	entry["requirementRefs"] = []any{}
	entry["witnessRefs"] = []any{}
	delete(entry, "falsifier")
	delete(entry, "oracle")
	view, _, err := BuildJSON(input, Options{})
	if err != nil {
		t.Fatalf("BuildJSON() error=%v", err)
	}
	record := view.(map[string]any)
	if len(record["unmappedTests"].([]any)) != 1 {
		t.Fatalf("unmappedTests=%#v, want one valid helper entry", record["unmappedTests"])
	}
	record["unmappedTests"] = []any{}
	if _, err := AdmitOutput(record); err == nil || !strings.Contains(err.Error(), "testInventoryDigest") {
		t.Fatalf("AdmitOutput() error=%v, want inventory digest rejection", err)
	}
}

func TestAdmitOutputReplaysOwnerScopeFailures(t *testing.T) {
	input := validCoverageInput(t)
	inventoryEntry(input)["ownerId"] = "proofkit.other"
	view, _, err := BuildJSON(input, Options{})
	if err != nil {
		t.Fatalf("BuildJSON() error=%v", err)
	}
	record := view.(map[string]any)
	diagnostic := "inventory_entry_owner_outside_scope:test.coverage.semantic:proofkit.other"
	setCoverageAggregateDiagnostics(
		record,
		withoutDiagnostic(stringArray(record["failures"]), diagnostic),
		stringArray(record["warnings"]),
	)
	if _, err := AdmitOutput(record); err == nil || !strings.Contains(err.Error(), "owner-scope failures") {
		t.Fatalf("AdmitOutput() error=%v, want owner-scope diagnostic rejection", err)
	}
}

func TestAdmitOutputReplaysFullRepositorySourceOwnerScopeFailures(t *testing.T) {
	input := validCoverageInput(t).(map[string]any)
	universe := input["coverageUniverse"].(map[string]any)
	universe["completenessDeclaration"] = "full_repository"
	source := input["requirementSource"].(map[string]any)
	requirements := coverageSourceGroup(source)["members"].([]any)
	outOfScope := cloneCoverageJSONValue(requirements[0]).(map[string]any)
	outOfScope["requirementId"] = "REQ-PROOFKIT-COVERAGE-002"
	outOfScope["fields"].(map[string]any)["ownerId"] = "proofkit.other"
	outOfScope["fields"].(map[string]any)["updatePolicy"].(map[string]any)["reviewOwnerId"] = "proofkit.other"
	coverageSourceGroup(source)["members"] = append(requirements, outOfScope)

	view, _, err := BuildJSON(input, Options{})
	if err != nil {
		t.Fatalf("BuildJSON() error=%v", err)
	}
	record := view.(map[string]any)
	diagnostic := "full_repository_source_requirement_outside_owner_scope:REQ-PROOFKIT-COVERAGE-002"
	setCoverageAggregateDiagnostics(
		record,
		withoutDiagnostic(stringArray(record["failures"]), diagnostic),
		stringArray(record["warnings"]),
	)
	if _, err := AdmitOutput(record); err == nil || !strings.Contains(err.Error(), "owner-scope failures") {
		t.Fatalf("AdmitOutput() error=%v, want full-repository owner-scope rejection", err)
	}
}

func TestAdmitOutputRequiresEveryCoverageBasisField(t *testing.T) {
	for _, field := range coverageBasisKeys {
		t.Run(field, func(t *testing.T) {
			view, _, err := BuildJSON(validCoverageInput(t), Options{})
			if err != nil {
				t.Fatalf("BuildJSON() error=%v", err)
			}
			record := view.(map[string]any)
			delete(record["coverageBasis"].(map[string]any), field)
			if _, err := AdmitOutput(record); err == nil || !strings.Contains(err.Error(), "missing required field "+field) {
				t.Fatalf("AdmitOutput() error=%v, want missing coverageBasis field %s", err, field)
			}
		})
	}
}

func TestAdmitOutputRequiresModeOwnedIdentity(t *testing.T) {
	const contractID = "requirement-proof-route-declarations/v2"
	structured, _, err := BuildJSON(validCoverageInput(t), Options{})
	if err != nil {
		t.Fatalf("BuildJSON(structured) error=%v", err)
	}
	compactInput := validCoverageInput(t).(map[string]any)
	compactInput["requirementProofBinding"] = nil
	contract := validCompactCoverageContract()
	contract["contract_id"] = contractID
	compactInput["compactProofContract"] = contract
	compactInput["localEnvironmentPolicy"] = map[string]any{
		"authority": "caller_provided", "localEnvironmentClasses": []any{"local-go"},
	}
	inventoryEntry(compactInput)["witnessRefs"] = []any{}
	compact, _, err := BuildJSON(compactInput, Options{})
	if err != nil {
		t.Fatalf("BuildJSON(compact) error=%v", err)
	}
	if replayed, err := AdmitOutput(compact); err != nil || replayed["contractId"] != contractID {
		t.Fatalf("compact contract identity changed: got %v, error %v", replayed["contractId"], err)
	}
	for _, item := range []struct {
		name   string
		record map[string]any
		mutate func(map[string]any)
		want   string
	}{
		{name: "structured binding id", record: structured.(map[string]any), mutate: func(record map[string]any) { record["bindingId"] = "" }, want: "bindingId"},
		{name: "structured binding grammar", record: structured.(map[string]any), mutate: func(record map[string]any) { record["bindingId"] = contractID }, want: "bindingId"},
		{name: "structured contract id", record: structured.(map[string]any), mutate: func(record map[string]any) { record["contractId"] = "proofkit.coverage.contract" }, want: "contractId must be empty"},
		{name: "compact binding id", record: compact.(map[string]any), mutate: func(record map[string]any) { record["bindingId"] = "proofkit.coverage.binding" }, want: "bindingId must be empty"},
		{name: "compact contract id", record: compact.(map[string]any), mutate: func(record map[string]any) { record["contractId"] = "" }, want: "contractId"},
		{name: "noncanonical compact id", record: compact.(map[string]any), mutate: func(record map[string]any) { record["contractId"] = contractID + " " }, want: "contractId"},
	} {
		t.Run(item.name, func(t *testing.T) {
			encoded, err := json.Marshal(item.record)
			if err != nil {
				t.Fatalf("json.Marshal() error=%v", err)
			}
			copy := map[string]any{}
			decoder := json.NewDecoder(strings.NewReader(string(encoded)))
			decoder.UseNumber()
			if err := decoder.Decode(&copy); err != nil {
				t.Fatalf("json.Decode() error=%v", err)
			}
			item.mutate(copy)
			if _, err := AdmitOutput(copy); err == nil || !strings.Contains(err.Error(), item.want) {
				t.Fatalf("AdmitOutput() error=%v, want %q", err, item.want)
			}
		})
	}
}

func TestAdmitOutputReplaysFailedInventoryQualitySemantics(t *testing.T) {
	input := validCoverageInput(t)
	inventoryEntry(input)["qualityFindings"] = []any{map[string]any{
		"class": "implementation_mirror", "evidenceRefs": []any{"test.coverage.semantic"},
		"findingId":        "finding.coverage.implementation-mirror",
		"nonClaims":        []any{"Caller-owned finding does not prove native execution."},
		"ownerReviewState": "confirmed", "severity": "failure",
	}}
	view, exitCode, err := BuildJSON(input, Options{})
	if err != nil {
		t.Fatalf("BuildJSON() error=%v", err)
	}
	if exitCode == 0 {
		t.Fatal("failure-severity quality finding must fail coverage output")
	}
	record := view.(map[string]any)
	setCoverageAggregateDiagnostics(
		record,
		withoutDiagnostic(stringArray(record["failures"]), "test_inventory_failed:proofkit.coverage.inventory"),
		stringArray(record["warnings"]),
	)
	if _, err := AdmitOutput(record); err == nil || !strings.Contains(err.Error(), "test-inventory failures") {
		t.Fatalf("AdmitOutput() error=%v, want retained inventory-failure rejection", err)
	}
}

func TestAdmitOutputRetainsFailedInventoryEntriesWithoutProjectedParents(t *testing.T) {
	input := validCoverageInput(t)
	entry := inventoryEntry(input)
	entry["commandRefs"] = []any{}
	entry["ownerInvariantRefs"] = []any{}
	entry["requirementRefs"] = []any{}
	entry["witnessRefs"] = []any{}
	view, exitCode, err := BuildJSON(input, Options{})
	if err != nil {
		t.Fatalf("BuildJSON() error=%v", err)
	}
	if exitCode == 0 {
		t.Fatal("unanchored inventory entry must fail coverage output")
	}
	record := view.(map[string]any)
	unmapped := record["unmappedTests"].([]any)
	if len(unmapped) != 1 || unmapped[0].(map[string]any)["testId"] != "test.coverage.semantic" {
		t.Fatalf("unmappedTests=%#v, want exact failed inventory entry", unmapped)
	}
	if _, err := AdmitOutput(record); err != nil {
		t.Fatalf("AdmitOutput(valid failed output) error=%v", err)
	}
	record["unmappedTests"] = []any{}
	if _, err := AdmitOutput(record); err == nil || !strings.Contains(err.Error(), "testInventoryDigest") {
		t.Fatalf("AdmitOutput() error=%v, want removed unmapped-entry rejection", err)
	}
}

func coverageRecordWithOwnerInvariant(t *testing.T) map[string]any {
	t.Helper()
	input := validCoverageInput(t).(map[string]any)
	input["ownerInvariantRegistry"] = map[string]any{
		"schemaVersion": json.Number("1"), "registryId": "proofkit.coverage.owner-invariants",
		"invariants": []any{map[string]any{
			"ownerInvariantId": "invariant.coverage.semantic", "ownerId": "proofkit.coverage",
			"sourcePath": "docs/specs/proofkit-coverage/requirements.v2.json",
			"summary":    "Coverage owner invariant fixture.", "nonClaims": []any{"Fixture does not claim execution."},
		}},
		"nonClaims": []any{"Registry fixture is caller-owned."},
	}
	inventoryEntry(input)["ownerInvariantRefs"] = []any{"invariant.coverage.semantic"}
	view, _, err := BuildJSON(input, Options{})
	if err != nil {
		t.Fatalf("BuildJSON() error=%v", err)
	}
	return view.(map[string]any)
}

func TestBuildJSONTreatsNonWitnessProofStateAsMissingRoute(t *testing.T) {
	input := validCoverageInput(t)
	record := input.(map[string]any)
	proof := record["requirementProofBinding"].(map[string]any)
	proofRequirement := proof["requirements"].([]any)[0].(map[string]any)
	proofRequirement["claimLevel"] = "advisory"
	proofRequirement["proofState"] = "not_bound"
	proof["bindings"] = []any{}
	proof["witnessCommands"] = []any{}
	sourceRequirement(input)["claimLevel"] = "advisory"
	inventoryEntry(input)["witnessRefs"] = []any{}

	view, exitCode, err := BuildJSON(input, Options{})
	if err != nil {
		t.Fatalf("BuildJSON() error=%v", err)
	}
	if exitCode != 0 {
		t.Fatalf("advisory non-witness route should remain a warning: %#v", view)
	}
	requirement := view.(map[string]any)["requirementCoverage"].([]any)[0].(map[string]any)
	if requirement["proofState"] != "not_bound" || requirement["coverageState"] != "missing_proof_binding_route" {
		t.Fatalf("non-witness proof state was not retained as a missing route: %#v", requirement)
	}
}

func TestAdmitOutputRejectsRemovedRetainedUnknownReferenceDiagnostics(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(map[string]any)
		want   string
	}{
		{
			name: "requirement",
			mutate: func(entry map[string]any) {
				entry["requirementRefs"] = []any{"REQ-PROOFKIT-COVERAGE-999"}
			},
			want: "unknown_requirement_ref:test.coverage.semantic:REQ-PROOFKIT-COVERAGE-999",
		},
		{
			name: "owner invariant",
			mutate: func(entry map[string]any) {
				entry["ownerInvariantRefs"] = []any{"invariant.coverage.unknown"}
			},
			want: "unknown_owner_invariant_ref:test.coverage.semantic:invariant.coverage.unknown",
		},
		{
			name: "command",
			mutate: func(entry map[string]any) {
				entry["commandRefs"] = []any{"proofkit.coverage.unknown"}
			},
			want: "unknown_command_or_witness_ref:test.coverage.semantic:proofkit.coverage.unknown",
		},
		{
			name: "witness",
			mutate: func(entry map[string]any) {
				entry["witnessRefs"] = []any{"proofkit.coverage.unknown-witness"}
			},
			want: "unknown_command_or_witness_ref:test.coverage.semantic:proofkit.coverage.unknown-witness",
		},
	}
	for _, item := range tests {
		t.Run(item.name, func(t *testing.T) {
			input := validCoverageInput(t)
			item.mutate(inventoryEntry(input))
			view, _, err := BuildJSON(input, Options{})
			if err != nil {
				t.Fatalf("BuildJSON() error=%v", err)
			}
			record := view.(map[string]any)
			setCoverageAggregateDiagnostics(
				record,
				withoutDiagnostic(stringArray(record["failures"]), item.want),
				stringArray(record["warnings"]),
			)
			if _, err := AdmitOutput(record); err == nil || !strings.Contains(err.Error(), "unknown-reference diagnostics are inconsistent") {
				t.Fatalf("AdmitOutput() error=%v, want retained unknown-reference rejection", err)
			}
		})
	}
}

func TestAdmitOutputDerivesCommandStateFromCommandLocalTests(t *testing.T) {
	input := validCoverageInput(t)
	entry := inventoryEntry(input)
	entry["evidenceClass"] = "routing_smoke_nonclaim"
	entry["requirementRefs"] = []any{}
	entry["witnessRefs"] = []any{}
	entry["falsifier"] = nil
	entry["oracle"] = nil
	entry["nonClaims"] = []any{"Route-only fixture does not prove command behavior."}

	view, _, err := BuildJSON(input, Options{})
	if err != nil {
		t.Fatalf("BuildJSON() error=%v", err)
	}
	record := view.(map[string]any)
	command := record["commandCoverage"].([]any)[0].(map[string]any)
	if len(command["tests"].([]any)) != 1 {
		t.Fatalf("command-local test projection missing: %#v", command)
	}
	command["coverageState"] = "command_declared_semantic_falsifier_route_present"
	command["failures"] = []any{}
	setCoverageAggregateDiagnostics(record, stringArray(record["failures"]), withoutDiagnostic(stringArray(record["warnings"]), "command_route_only_nonclaim:proofkit.coverage.command"))

	if _, err := AdmitOutput(record); err == nil || !strings.Contains(err.Error(), "coverageState is not derived from projected tests") {
		t.Fatalf("AdmitOutput() error=%v, want command-local state rejection", err)
	}
}

func mutateProjectedTestCopies(t *testing.T, record map[string]any, testID string, mutate func(map[string]any)) {
	t.Helper()
	count := 0
	for _, rowsKey := range []string{"requirementCoverage", "ownerInvariantCoverage", "commandCoverage"} {
		for _, rawRow := range record[rowsKey].([]any) {
			for _, rawTest := range rawRow.(map[string]any)["tests"].([]any) {
				test := rawTest.(map[string]any)
				if test["testId"] == testID {
					mutate(test)
					count++
				}
			}
		}
	}
	if count == 0 {
		t.Fatalf("projected test %s not found", testID)
	}
}

func refreshCoverageBasisInventoryDigest(t *testing.T, record map[string]any) {
	t.Helper()
	registry, err := admitCoverageProjectedTestRegistry(record)
	if err != nil {
		t.Fatalf("admitCoverageProjectedTestRegistry() error=%v", err)
	}
	value, err := testInventoryProjectionDigest(projectedRegistryEntries(registry))
	if err != nil {
		t.Fatalf("testInventoryProjectionDigest() error=%v", err)
	}
	record["coverageBasis"].(map[string]any)["testInventoryDigest"] = value
}
