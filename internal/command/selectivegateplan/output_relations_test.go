package selectivegateplan

import (
	"maps"
	"slices"
	"strings"
	"testing"
)

func TestPlanFailureReadmissionPreservesPathMessages(t *testing.T) {
	const prefix = "proof-like path changed without requirement witness binding: "
	for _, path := range []string{"docs/a.go ", "docs/risk-assessment.md"} {
		t.Run(path, func(t *testing.T) {
			input := validPlanInput()
			input["proofLikePathPatterns"] = []any{"docs/**"}
			input["changedPaths"] = []any{"docs/a.go", path}
			plan, code, err := Build(input)
			if err != nil || code != 1 || plan["planState"] != "fail_closed" {
				t.Fatalf("unbound proof-like paths: %v, %d, %v", plan, code, err)
			}
			wire := jsonRoundTrip(t, plan)
			projection, err := AdmitEvidencePlan(wire)
			want := []string{prefix + "docs/a.go", prefix + path}
			if err != nil || projection.PlanState != "fail_closed" || !slices.Equal(projection.Failures, want) {
				t.Fatalf("readmission: %q, %v", projection.Failures, err)
			}
			wire["failures"] = []any{want[1], want[1]}
			if _, err := AdmitEvidencePlan(wire); err == nil {
				t.Fatal("duplicate failure was accepted")
			}
			wire["failures"] = []any{prefix + "inputs/task-validation.json"}
			if _, err := AdmitEvidencePlan(wire); err == nil {
				t.Fatal("unbound caller failure bypassed prose admission")
			}
			input["changedPaths"] = []any{}
			clean, code, err := Build(input)
			if err != nil || code != 0 {
				t.Fatalf("control: %d, %v", code, err)
			}
			if admitted, err := AdmitEvidencePlan(jsonRoundTrip(t, clean)); err != nil || admitted.PlanState != "ok" || len(admitted.Failures) != 0 {
				t.Fatalf("control readmission: %v, %v", admitted, err)
			}
		})
	}
}

func TestOutputRelationsPreserveNativeSuccessfulAndFailedPlans(t *testing.T) {
	for _, kind := range []string{"minimal", "covered", "uncovered", "preexisting", "scan-collision", "fallback-collision"} {
		t.Run(kind, func(t *testing.T) {
			input := relationPlanInput(kind)
			output, exitCode, err := Build(input)
			if err != nil {
				t.Fatal(err)
			}
			want := "fail_closed"
			if kind == "minimal" || kind == "covered" {
				want = "ok"
			}
			if output["planState"] != want || (exitCode == 0) != (want == "ok") {
				t.Fatalf("native state=%v exit=%d, want %s", output["planState"], exitCode, want)
			}
			projection, err := AdmitEvidencePlan(jsonRoundTrip(t, output))
			if err != nil || projection.PlanState != want {
				t.Fatalf("native wire output not closed: %v %v", projection.PlanState, err)
			}
		})
	}
}

func TestSharedGeneratedPathKeepsEachRuleCommand(t *testing.T) {
	const output, sourceA, sourceB = "docs/combined.md", "schemas/a.json", "schemas/b.json"
	const sourceReason, outputReason = "generated_artifact_source_changed", "generated_artifact_generated_artifact_changed"
	for _, tc := range []struct {
		name  string
		paths []any
		want  map[string]string
		exit  int
	}{
		{"unrelated", []any{"README.md"}, map[string]string{}, 0},
		{"first", []any{sourceA}, map[string]string{"build a": sourceReason}, 0},
		{"second", []any{sourceB}, map[string]string{"build b": sourceReason}, 0},
		{"both", []any{sourceA, sourceB}, map[string]string{"build a": sourceReason, "build b": sourceReason}, 0},
		{"output", []any{output}, map[string]string{"build a": outputReason, "build b": outputReason}, 1},
		{"partial", []any{output, sourceA}, map[string]string{"build a": sourceReason, "build b": outputReason}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := validPlanInput()
			input["changedPaths"] = tc.paths
			input["generatedArtifactRules"] = []any{
				map[string]any{"command": "build a", "generator": "first", "path": output, "sourceOfTruthPatterns": []any{sourceA}},
				map[string]any{"command": "build b", "generator": "second", "path": output, "sourceOfTruthPatterns": []any{sourceB}},
			}
			plan, code, err := Build(input)
			if err != nil || code != tc.exit {
				t.Fatalf("plan failed: %v, %d", err, code)
			}
			admitted, err := AdmitEvidencePlan(jsonRoundTrip(t, plan))
			if err != nil || len(admitted.Generated) != len(tc.want) {
				t.Fatalf("generated obligations: %v, %v", admitted.Generated, err)
			}
			got := map[string]string{}
			for _, cmd := range admitted.RequiredCommands {
				if cmd["id"] == "generated-artifact" {
					got[cmd["command"].(string)] = cmd["reason"].(string)
				}
			}
			if !maps.Equal(got, tc.want) {
				t.Fatalf("generated commands: %v, want %v", got, tc.want)
			}
			if code != 0 && !slices.Equal(admitted.Failures, []string{"changed generated artifact without source change: " + output}) {
				t.Fatalf("unexpected failures: %v", admitted.Failures)
			}
		})
	}
}

func TestGeneratedArtifactRequiresAnIndependentSource(t *testing.T) {
	const output = "docs/generated.md "
	for _, tc := range []struct {
		name, pattern string
		changed       []any
		wantExit      int
	}{
		{"exact-output", "src/**", []any{output}, 1},
		{"self", "docs/**", []any{output}, 1},
		{"independent", "docs/**", []any{output, "docs/source.md"}, 0},
		{"different-path", "docs/**", []any{output, "docs/generated.md"}, 0},
		{"source-only", "docs/**", []any{"docs/source.md"}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := validPlanInput()
			input["changedPaths"] = tc.changed
			input["generatedArtifactRules"] = []any{map[string]any{
				"command": "npm run generate", "generator": "builder", "path": output, "sourceOfTruthPatterns": []any{tc.pattern},
			}}
			plan, code, err := Build(input)
			if err != nil || code != tc.wantExit || !commandIDExists(plan["requiredCommands"], "generated-artifact") {
				t.Fatalf("generated output lost: exit=%d err=%v plan=%v", code, err, plan)
			}
			wire := jsonRoundTrip(t, plan)
			projection, err := AdmitEvidencePlan(wire)
			if err != nil || len(projection.Generated) != 1 || projection.Generated[0].(map[string]any)["path"] != output {
				t.Fatalf("native generated obligation did not round trip: %v %v", projection.Generated, err)
			}
			if code == 0 {
				return
			}
			if !stringArrayContains(plan["failures"], "changed generated artifact without source change: "+output) {
				t.Fatalf("wrong failure: %v", plan["failures"])
			}
			wire["planState"], wire["failures"] = "ok", []any{}
			if _, err := AdmitEvidencePlan(wire); err == nil {
				t.Fatal("clearing failures admitted the output as its own source")
			}
			wire["generatedArtifacts"].([]any)[0].(map[string]any)["reason"] = "source_changed"
			for _, raw := range wire["requiredCommands"].([]any) {
				if cmd := raw.(map[string]any); cmd["id"] == "generated-artifact" {
					cmd["reason"] = "generated_artifact_source_changed"
				}
			}
			if _, err := AdmitEvidencePlan(wire); err == nil {
				t.Fatal("relabeling both reasons replaced the missing source")
			}
		})
	}
}

func TestProofLikePathRequiresAnExactBindingOnReadmission(t *testing.T) {
	input := validPlanInput()
	input["changedPaths"] = []any{"tests/a.go ", "tests/b.go"}
	input["proofLikePathPatterns"] = []any{"tests/**"}
	input["touchedRequirementWitnesses"] = []any{
		map[string]any{"commands": []any{"go test ./a"}, "path": "tests/a.go ", "requirementIds": []any{"REQ-A"}},
		map[string]any{"commands": []any{"go test ./b"}, "path": "tests/b.go", "requirementIds": []any{"REQ-B"}},
	}
	plan, code, err := Build(input)
	if err != nil || code != 0 {
		t.Fatalf("valid exact bindings failed: %v %v", plan, err)
	}
	valid := jsonRoundTrip(t, plan)
	if _, err := AdmitEvidencePlan(valid); err != nil {
		t.Fatal(err)
	}
	valid["touchedRequirementWitnesses"].([]any)[0].(map[string]any)["requirementIds"] = []any{}
	if _, err := AdmitEvidencePlan(valid); err == nil {
		t.Fatal("empty requirement list counted as a proof binding")
	}
	input["touchedRequirementWitnesses"] = input["touchedRequirementWitnesses"].([]any)[1:]
	plan, code, err = Build(input)
	if err != nil || code != 1 || plan["planState"] != "fail_closed" {
		t.Fatalf("missing witness accepted: %v %v", plan, err)
	}
	wire := jsonRoundTrip(t, plan)
	if _, err := AdmitEvidencePlan(wire); err != nil {
		t.Fatalf("failed plan must remain reportable: %v", err)
	}
	wire["planState"], wire["failures"] = "ok", []any{}
	if _, err := AdmitEvidencePlan(wire); err == nil {
		t.Fatal("successful plan admitted an unbound proof-like path")
	}
	wire["touchedRequirementWitnesses"] = append(wire["touchedRequirementWitnesses"].([]any),
		map[string]any{"path": "tests/a.go ", "requirementIds": []any{"REQ-A"}, "commands": []any{}})
	if _, err := AdmitEvidencePlan(wire); err == nil {
		t.Fatal("empty command list counted as a proof binding")
	}
	wire["proofLikePaths"] = []any{"tests/b.go"}
	if _, err := AdmitEvidencePlan(wire); err != nil {
		t.Fatalf("unrelated caller-authored witness lists must remain admissible: %v", err)
	}
}

func TestOutputRelationsRejectIndependentContradictions(t *testing.T) {
	tests := []struct {
		name   string
		cause  string
		mutate func(map[string]any)
	}{
		{"state-without-failure", "planState contradicts", func(p map[string]any) { p["planState"] = "fail_closed" }},
		{"success-with-failure", "planState contradicts", func(p map[string]any) { p["failures"] = []any{"Rejected fact."} }},
		{"scan-missing", "scan obligation", func(p map[string]any) {
			var kept []any
			for _, raw := range p["requiredCommands"].([]any) {
				if raw.(map[string]any)["id"] != "secret-scan" {
					kept = append(kept, raw)
				}
			}
			p["requiredCommands"] = kept
		}},
		{"scan-command", "scan obligation", func(p map[string]any) {
			p["scanObligation"].(map[string]any)["command"] = "agentic-proofkit secret-scan --input artifacts/other.json"
		}},
		{"scan-ownership", "scan obligation", func(p map[string]any) {
			for _, raw := range p["requiredCommands"].([]any) {
				item := raw.(map[string]any)
				if item["id"] == "secret-scan" {
					item["commandOwnership"] = "caller_owned_external"
				}
			}
		}},
		{"scan-source", "scan obligation", func(p map[string]any) {
			for _, raw := range p["requiredCommands"].([]any) {
				item := raw.(map[string]any)
				if item["id"] == "secret-scan" {
					item["sourcePath"] = "other.json"
				}
			}
		}},
		{"fallback-command", "fallback is missing", func(p map[string]any) {
			p["fallbackCoverage"].([]any)[0].(map[string]any)["command"].(map[string]any)["command"] = "npm run other"
		}},
		{"fallback-source", "fallback is missing", func(p map[string]any) {
			p["fallbackCoverage"].([]any)[0].(map[string]any)["command"].(map[string]any)["sourcePath"] = "other.json"
		}},
		{"fallback-ownership", "fallback is missing", func(p map[string]any) {
			p["fallbackCoverage"].([]any)[0].(map[string]any)["command"].(map[string]any)["commandOwnership"] = "caller_owned_external"
		}},
		{"uncovered-success", "successful state contains uncovered", func(p map[string]any) {
			p["fallbackCoverage"] = []any{}
			edge := p["unknownEdges"].([]any)[0].(map[string]any)
			edge["coverageState"] = "uncovered"
			edge["fallbackCommandIds"] = []any{}
		}},
		{"edge-state", "fallback relation", func(p map[string]any) { p["unknownEdges"].([]any)[0].(map[string]any)["coverageState"] = "uncovered" }},
		{"edge-ids", "fallback relation", func(p map[string]any) {
			p["unknownEdges"].([]any)[0].(map[string]any)["fallbackCommandIds"] = []any{"other.fallback"}
		}},
		{"edge-class", "fallback relation", func(p map[string]any) {
			p["unknownEdges"].([]any)[0].(map[string]any)["edgeClass"] = "generated_source"
		}},
		{"duplicate-command", "command keys must be unique", func(p map[string]any) {
			p["requiredCommands"] = append(p["requiredCommands"].([]any), p["requiredCommands"].([]any)[0])
		}},
		{"duplicate-fallback", "fallback command ids must be unique", func(p map[string]any) {
			p["fallbackCoverage"] = append(p["fallbackCoverage"].([]any), p["fallbackCoverage"].([]any)[0])
		}},
		{"duplicate-edge", "edge ids must be unique", func(p map[string]any) {
			p["unknownEdges"] = append(p["unknownEdges"].([]any), p["unknownEdges"].([]any)[0])
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			output, code, err := Build(relationPlanInput("covered"))
			if err != nil || code != 0 {
				t.Fatalf("control build: %d %v", code, err)
			}
			wire := jsonRoundTrip(t, output)
			if _, err := AdmitEvidencePlan(wire); err != nil {
				t.Fatalf("control admission: %v", err)
			}
			test.mutate(wire)
			if _, err := AdmitEvidencePlan(wire); err == nil || !strings.Contains(err.Error(), test.cause) {
				t.Fatalf("contradiction not rejected by %q: %v", test.cause, err)
			}
		})
	}
}

func relationPlanInput(kind string) map[string]any {
	input := validPlanInput()
	if kind == "covered" || kind == "fallback-collision" || kind == "uncovered" {
		input["unknownEdges"] = []any{unknownEdgeInput("edge.dynamic", "dynamic_or_unknown")}
	}
	if kind == "covered" || kind == "fallback-collision" {
		input["fallbackCoverage"] = []any{map[string]any{"command": planCommand("full.workspace", "npm run check", "full_workspace"), "edgeClasses": []any{"dynamic_or_unknown"}, "reason": "Full workspace checks this edge."}}
	}
	if kind == "preexisting" {
		input["preexistingFailures"] = []any{"Prior obligation failed."}
	}
	if kind == "scan-collision" {
		input["baseCommands"] = []any{planCommand("secret-scan", "agentic-proofkit secret-scan --input artifacts/secret-scan.json", "other_reason")}
	}
	if kind == "fallback-collision" {
		input["baseCommands"] = []any{planCommand("full.workspace", "npm run check", "other_reason")}
	}
	return input
}
