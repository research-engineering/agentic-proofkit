package selectivegateevidence

import "testing"

func TestEvidenceRejectsContradictoryPlansInBothEvidenceClasses(t *testing.T) {
	for _, class := range []string{"advisory", "merge_satisfying"} {
		for _, contradiction := range []string{"scan", "uncovered", "fallback-command", "unbound", "self-generated"} {
			t.Run(class+"/"+contradiction, func(t *testing.T) {
				input := validEvidenceInput()
				input["evidenceClass"] = class
				control, err := Build(input)
				if err != nil || control.ExitCode != 0 || control.Report.State != "passed" {
					t.Fatalf("control: %#v %v", control, err)
				}
				plan := evidencePlan(input)
				switch contradiction {
				case "scan":
					plan["scanObligation"].(map[string]any)["commandId"] = "missing.scan"
				case "uncovered":
					edge := unknownEdgeRecord("dynamic_or_unknown", "uncovered")
					edge["fallbackCommandIds"] = []any{}
					plan["unknownEdges"] = []any{edge}
				case "fallback-command":
					fallback := plannedCommand()
					fallback["command"] = "go test ./other"
					plan["unknownEdges"] = []any{unknownEdgeRecord("dynamic_or_unknown", "covered_by_declared_fallback")}
					plan["fallbackCoverage"] = []any{map[string]any{"command": fallback, "edgeClasses": []any{"dynamic_or_unknown"}, "reason": "Synthetic edge coverage."}}
				case "unbound":
					plan["proofLikePaths"] = plan["changedPaths"]
					plan["requiredCommands"] = append(plan["requiredCommands"].([]any), map[string]any{
						"id": "requirement-impact", "command": "npm test", "reason": "changed_requirement_or_proof_surface",
					})
				case "self-generated":
					plan["generatedArtifacts"] = []any{map[string]any{
						"path": "internal/test.go", "sourceOfTruth": []any{"internal/**"}, "generator": "builder", "reason": "source_changed",
					}}
					plan["requiredCommands"] = append(plan["requiredCommands"].([]any), map[string]any{
						"id": "generated-artifact", "command": "npm test", "sourcePath": "internal/test.go", "reason": "generated_artifact_source_changed",
					})
				}
				if result, err := Build(input); err == nil {
					t.Fatalf("contradictory plan was admitted: %#v", result)
				}
			})
		}
	}
}
