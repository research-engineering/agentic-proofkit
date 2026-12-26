package gradualadoption

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/research-engineering/agentic-proofkit/internal/kernel/admit"
)

func TestGuidanceSourcePartitionsSurviveActionConstruction(t *testing.T) {
	for _, count := range []int{1, 2, 3, 4, 5, 7, 8, 9} {
		for _, reverse := range []bool{false, true} {
			for _, carrier := range []string{"report", "envelope"} {
				t.Run(fmt.Sprintf("%d/reverse=%t/%s", count, reverse, carrier), func(t *testing.T) {
					input := guidanceInput("observe")
					failed := make([]string, count)
					rules := []any{map[string]any{"ruleId": "rule.a", "status": "warning"}}
					for index := range count {
						failed[index] = fmt.Sprintf("rule.%c", 'b'+index)
						rules = append(rules, map[string]any{"ruleId": failed[index], "status": "failed"})
					}
					if reverse {
						slices.Reverse(rules)
					}
					source := input["sourceReport"].(map[string]any)
					source["state"], source["ruleResults"] = "failed", rules
					input["agentGuidance"].(map[string]any)["requiredNextActions"] = []any{"Inspect failed source rules."}
					input = g1WireInput(t, input)
					var output map[string]any
					var code int
					var err error
					if carrier == "report" {
						output, code, err = BuildGuidance(input, GuidanceOptions{})
					} else {
						output, code, err = BuildGuidanceEnvelope(input, GuidanceOptions{})
					}
					if err != nil || code != 0 {
						t.Fatalf("observe failed: exit=%d err=%v", code, err)
					}
					if carrier == "report" {
						guidance := diagnosticValue(t, output, "guidance").(map[string]any)
						if !reflect.DeepEqual(guidance["sourceFailedRuleIds"], admit.StringSliceToAny(failed)) || !reflect.DeepEqual(guidance["sourceWarningRuleIds"], []any{"rule.a"}) {
							t.Fatalf("source partitions changed: failed=%v warning=%v want failed=%v warning=[rule.a]", guidance["sourceFailedRuleIds"], guidance["sourceWarningRuleIds"], failed)
						}
						for _, raw := range guidance["agentActionPlan"].([]any) {
							action := raw.(map[string]any)
							if action["phase"] == "verify" && !reflect.DeepEqual(action["evidenceRefs"], admit.StringSliceToAny(append([]string{"rule.a"}, failed...))) {
								t.Fatal("verify evidence lost a source rule")
							}
						}
					} else {
						if got := g1EnvelopeRuleRefs(output, "source-failure"); !reflect.DeepEqual(got, failed) {
							t.Fatalf("failure contexts=%v want %v", got, failed)
						}
						if got := g1EnvelopeRuleRefs(output, "source-warning"); !reflect.DeepEqual(got, []string{"rule.a"}) {
							t.Fatalf("warning contexts=%v", got)
						}
					}
				})
			}
		}
	}
}

func TestGuidanceUnattributedFailureIsNotARule(t *testing.T) {
	for _, mode := range []string{"observe", "warn", "enforce-touched", "enforce-all"} {
		for _, touched := range [][]string{{}, {"rule.real"}, {"report.parent"}} {
			t.Run(mode+"/"+strings.Join(touched, ","), func(t *testing.T) {
				input := guidanceInput(mode)
				source := input["sourceReport"].(map[string]any)
				source["state"], source["reportId"] = "failed", "report.parent"
				// The report ID may coincide with a real touched warning rule, not a failed rule.
				source["ruleResults"] = []any{map[string]any{"ruleId": "report.parent", "status": "warning"}}
				scope := input["scopeEvidence"].(map[string]any)
				scope["touchedRuleIds"] = admit.StringSliceToAny(touched)
				if mode == "enforce-touched" {
					scope["checkedScope"] = "touched"
				}
				input["agentGuidance"].(map[string]any)["requiredNextActions"] = []any{"Inspect the unattributed source report failure."}
				output, code, err := BuildGuidance(g1WireInput(t, input), GuidanceOptions{})
				wantCode := 0
				if strings.HasPrefix(mode, "enforce-") {
					wantCode = 1
				}
				if err != nil || code != wantCode {
					t.Fatalf("report policy exit=%d err=%v want=%d", code, err, wantCode)
				}
				guidance := diagnosticValue(t, output, "guidance").(map[string]any)
				if got := guidance["sourceFailedRuleIds"].([]any); len(got) != 0 {
					t.Errorf("invented failed rule: %v", got)
				}
				summary := output["summary"].(map[string]any)
				if summary["sourceFailedRuleCount"] != 0 || summary["sourceReportState"] != "failed" {
					t.Errorf("report state/failed count lost: %v", summary)
				}
				envelope, envelopeCode, err := BuildGuidanceEnvelope(g1WireInput(t, input), GuidanceOptions{})
				if err != nil || envelopeCode != wantCode || len(g1EnvelopeRuleRefs(envelope, "source-failure")) != 0 {
					t.Errorf("phantom failure context or wrong envelope policy: exit=%d err=%v refs=%v", envelopeCode, err, g1EnvelopeRuleRefs(envelope, "source-failure"))
				}
			})
		}
	}
	for _, touched := range []string{"rule.inside", "rule.outside"} {
		input := guidanceInput("enforce-touched")
		input["scopeEvidence"].(map[string]any)["checkedScope"] = "touched"
		input["scopeEvidence"].(map[string]any)["touchedRuleIds"] = []any{touched}
		source := input["sourceReport"].(map[string]any)
		source["state"] = "failed"
		source["ruleResults"] = []any{map[string]any{"ruleId": "rule.inside", "status": "failed"}}
		input["agentGuidance"].(map[string]any)["requiredNextActions"] = []any{"Inspect attributed failure."}
		_, code, err := BuildGuidance(input, GuidanceOptions{})
		wantCode := 0
		if touched == "rule.inside" {
			wantCode = 1
		}
		if err != nil || code != wantCode {
			t.Fatalf("attributed touched-scope policy changed: %s exit=%d err=%v", touched, code, err)
		}
	}
}

func TestPositionalFailureNamespaceBelongsToSource(t *testing.T) {
	const kind = "proofkit.gradual-adoption"
	for _, tc := range []struct {
		id         string
		positional bool
	}{
		{kind + ".failure.001", true},
		{kind + ".failure.1001", true},
		{"proofkit.adoption-checklist.failure.001", false},
		{kind + ".failure.binding-requirements", false},
	} {
		if usesPositionalFailure(kind, nil, []string{tc.id}) != tc.positional || usesPositionalFailure(kind, []string{tc.id}, nil) != tc.positional {
			t.Fatalf("wrong source namespace for %q", tc.id)
		}
	}
}

func TestGuidancePositionalFailureIDsCannotDefineTouchedScope(t *testing.T) {
	for _, row := range []struct {
		mode, scope, kind, failure, selector string
		wantCode                             int
	}{
		{"observe", "touched", "proofkit.gradual-adoption", "001", "002", 0},
		{"warn", "touched", "proofkit.gradual-adoption", "001", "002", 0},
		{"enforce-all", "all", "proofkit.gradual-adoption", "001", "002", 1},
		{"enforce-touched", "all", "proofkit.gradual-adoption", "001", "002", 1},
		{"enforce-touched", "touched", "proofkit.gradual-adoption", "001", "002", 1},
		{"enforce-touched", "touched", "proofkit.gradual-adoption", "001", "binding-requirements", 1},
		{"enforce-touched", "touched", "proofkit.gradual-adoption", "binding-requirements", "002", 1},
		{"enforce-touched", "touched", "proofkit.gradual-adoption", "binding-requirements", "copied-verifier", 0},
		{"enforce-touched", "touched", "proofkit.adoption-checklist", "001", "002", 1},
		{"enforce-touched", "touched", "consumer.external", "001", "002", 0},
		{"enforce-touched", "touched", "consumer.external", "001", "001", 1},
	} {
		input := guidanceInput(row.mode)
		scope := input["scopeEvidence"].(map[string]any)
		prefix := row.kind + ".failure."
		scope["checkedScope"], scope["touchedRuleIds"] = row.scope, []any{prefix + row.selector}
		source := input["sourceReport"].(map[string]any)
		source["reportKind"], source["state"] = row.kind, "failed"
		source["ruleResults"] = []any{map[string]any{"ruleId": prefix + row.failure, "status": "failed"}}
		input["agentGuidance"].(map[string]any)["requiredNextActions"] = []any{"Review source failures."}
		result, code, err := BuildGuidance(g1WireInput(t, input), GuidanceOptions{})
		if err != nil || code != row.wantCode || (result["state"] == "failed") != (row.wantCode == 1) {
			t.Errorf("%+v: exit=%d err=%v state=%v", row, code, err, result["state"])
			continue
		}
		values := diagnosticValue(t, result, "guidance").(map[string]any)
		if !reflect.DeepEqual(values["sourceFailedRuleIds"], []any{prefix + row.failure}) {
			t.Fatalf("rewrote source failure: %+v", row)
		}
	}
}

func TestGuidanceRetainsBlockedRulesDespitePassingSource(t *testing.T) {
	for _, row := range []struct {
		mode, scope, state, ruleStatus string
		touched                        []any
		want                           []string
	}{
		{"observe", "none", "passed", "skipped", []any{}, []string{"rule.a", "rule.b"}},
		{"warn", "none", "passed", "warning", []any{}, []string{"rule.a", "rule.b"}},
		{"enforce-all", "all", "blocked", "blocked", []any{}, []string{"rule.a", "rule.b"}},
		{"enforce-touched", "all", "blocked", "blocked", []any{}, []string{"rule.a", "rule.b"}},
		{"enforce-touched", "touched", "blocked", "blocked", []any{"rule.a"}, []string{"rule.a"}},
		{"enforce-touched", "touched", "passed", "", []any{"rule.other"}, []string{}},
	} {
		t.Run(row.mode+"/"+row.scope+"/"+row.state, func(t *testing.T) {
			input := guidanceInput(row.mode)
			scope := input["scopeEvidence"].(map[string]any)
			scope["checkedScope"], scope["touchedRuleIds"] = row.scope, row.touched
			input["sourceReport"].(map[string]any)["ruleResults"] = []any{
				map[string]any{"ruleId": "rule.b", "status": "blocked"},
				map[string]any{"ruleId": "rule.a", "status": "blocked"},
				map[string]any{"ruleId": "rule.c", "status": "skipped"},
			}
			output, code, err := BuildGuidance(input, GuidanceOptions{})
			if err != nil || output["state"] != row.state || (code == 1) != (row.state == "blocked") {
				t.Fatalf("exit=%d err=%v state=%v", code, err, output["state"])
			}
			if row.ruleStatus != "" {
				assertRuleStatus(t, output, "proofkit.gradual-adoption-guidance.blocked-preconditions", row.ruleStatus)
			}
			guidance := diagnosticValue(t, output, "guidance").(map[string]any)
			if !reflect.DeepEqual(guidance["blockedPreconditions"], admit.StringSliceToAny(row.want)) || len(guidance["sourceFailedRuleIds"].([]any)) != 0 {
				t.Fatalf("source identities changed: %v", guidance)
			}
			envelope, envelopeCode, err := BuildGuidanceEnvelope(input, GuidanceOptions{})
			if err != nil || code != envelopeCode || len(envelope["blockedPreconditions"].([]any)) != len(row.want) ||
				!slices.Equal(g1EnvelopeRuleRefs(envelope, "blocked-precondition"), row.want) {
				t.Fatalf("envelope dropped blocked source rules: exit=%d err=%v envelope=%v", envelopeCode, err, envelope)
			}
		})
	}
}

func TestGuidanceSkippedReportRequiresExplicitExclusion(t *testing.T) {
	for _, row := range []struct {
		name, source, scope string
		skipped             []string
		exit                int
	}{
		{"unattributed", "skipped", "touched", nil, 1},
		{"inside", "skipped", "touched", []string{"rule.a"}, 1},
		{"mixed", "skipped", "touched", []string{"rule.a", "rule.b"}, 1},
		{"outside", "skipped", "touched", []string{"rule.b"}, 0},
		{"all", "skipped", "all", []string{"rule.b"}, 1},
		{"individual skip", "passed", "touched", []string{"rule.a"}, 0},
	} {
		t.Run(row.name, func(t *testing.T) {
			input := guidanceInput("enforce-touched")
			scope := input["scopeEvidence"].(map[string]any)
			scope["checkedScope"], scope["touchedRuleIds"] = row.scope, []any{"rule.a"}
			source := input["sourceReport"].(map[string]any)
			source["state"] = row.source
			for _, id := range row.skipped {
				source["ruleResults"] = append(source["ruleResults"].([]any), map[string]any{"ruleId": id, "status": "skipped"})
			}
			input["agentGuidance"].(map[string]any)["requiredNextActions"] = []any{"Inspect skipped source."}
			output, exit, err := BuildGuidance(input, GuidanceOptions{})
			if err != nil || exit != row.exit {
				t.Fatalf("exit=%d err=%v want exit=%d", exit, err, row.exit)
			}
			if exit != 0 {
				assertFailureContains(t, output, "skipped source reports")
			}
		})
	}
}

func TestGuidanceOptionsAndJSONShareRuleIDAdmission(t *testing.T) {
	for _, ids := range [][]string{{"not a rule id"}, {"rule.valid"}, {"rule.z", "rule.a"}, {"rule.same", "rule.same"}} {
		t.Run(strings.Join(ids, ","), func(t *testing.T) {
			input := guidanceInput("observe")
			input["scopeEvidence"].(map[string]any)["checkedScope"] = "touched"
			input["scopeEvidence"].(map[string]any)["touchedRuleIds"] = admit.StringSliceToAny(ids)
			fromJSON, jsonCode, err := BuildGuidance(g1WireInput(t, input), GuidanceOptions{})
			if err != nil {
				t.Fatal(err)
			}
			input["scopeEvidence"].(map[string]any)["touchedRuleIds"] = []any{}
			before := slices.Clone(ids)
			fromOptions, optionsCode, err := BuildGuidance(input, GuidanceOptions{TouchedRuleIDs: ids})
			if err != nil || jsonCode != optionsCode || !reflect.DeepEqual(fromJSON, fromOptions) {
				t.Errorf("source-dependent admission: JSON exit=%d options exit=%d err=%v", jsonCode, optionsCode, err)
			}
			if !reflect.DeepEqual(ids, before) {
				t.Error("options slice mutated during admission")
			}
		})
	}
}

func TestGuidanceEmptyFailedReportRetainsReportPolicy(t *testing.T) {
	for _, mode := range []string{"observe", "warn", "enforce-touched", "enforce-all"} {
		for _, scope := range []string{"all", "touched", "none"} {
			for _, hasAction := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/action=%t", mode, scope, hasAction), func(t *testing.T) {
					input := guidanceInput(mode)
					input["sourceReport"].(map[string]any)["state"] = "failed"
					input["scopeEvidence"].(map[string]any)["checkedScope"] = scope
					if hasAction {
						input["agentGuidance"].(map[string]any)["requiredNextActions"] = []any{"Inspect the failed report."}
					}
					output, code, err := BuildGuidance(g1WireInput(t, input), GuidanceOptions{})
					wantCode := 0
					if !hasAction || strings.HasPrefix(mode, "enforce-") {
						wantCode = 1
					}
					if err != nil || code != wantCode {
						t.Fatalf("unattributed report policy exit=%d err=%v want=%d", code, err, wantCode)
					}
					guidance := diagnosticValue(t, output, "guidance").(map[string]any)
					if len(guidance["sourceFailedRuleIds"].([]any)) != 0 || output["summary"].(map[string]any)["sourceFailedRuleCount"] != 0 {
						t.Fatal("empty ruleResults invented a failed rule")
					}
					if diagnosticValue(t, output, "sourceReport").(map[string]any)["state"] != "failed" {
						t.Fatal("unattributed source failure disappeared")
					}
				})
			}
		}
	}
}

func g1WireInput(t *testing.T, input map[string]any) map[string]any {
	t.Helper()
	encoded, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.UseNumber()
	var result map[string]any
	if err := decoder.Decode(&result); err != nil {
		t.Fatal(err)
	}
	return result
}

func g1EnvelopeRuleRefs(output map[string]any, namespace string) []string {
	refs := []string{}
	for _, raw := range output["contextRefs"].([]any) {
		ref := raw.(map[string]any)
		if strings.HasPrefix(ref["refId"].(string), "proofkit.agent.context."+namespace+".") {
			refs = append(refs, ref["ref"].(string))
		}
	}
	return refs
}
