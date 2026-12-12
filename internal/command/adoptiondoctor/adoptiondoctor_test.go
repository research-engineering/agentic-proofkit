package adoptiondoctor

import (
	"encoding/json"
	"github.com/research-engineering/agentic-proofkit/internal/testsupport/commandcoverage"
	"strings"
	"testing"
)

func TestBuildReportsObserveAndWarnWithoutBlockingAdvisoryGaps(t *testing.T) {
	for _, mode := range []string{"observe", "warn"} {
		t.Run(mode, func(t *testing.T) {
			wantRuleStatus := "skipped"
			if mode == "warn" {
				wantRuleStatus = "warning"
			}
			input := baseInput()
			input["mode"] = mode
			input["checkedScope"] = "touched"
			report, exitCode, err := Build(decodeInput(t, input))
			if err != nil {
				t.Fatalf("Build() error=%v", err)
			}
			if exitCode != 0 || report["state"] != "passed" {
				t.Fatalf("state=%v exit=%d, want passed/0", report["state"], exitCode)
			}
			summary := report["summary"].(map[string]any)
			if summary["gapCount"].(int) == 0 {
				t.Fatalf("summary=%#v, want advisory gap count", summary)
			}
			rules := report["ruleResults"].([]any)
			if len(rules) == 0 {
				t.Fatal("ruleResults is empty, want advisory rule results")
			}
			for _, rawRule := range rules {
				rule := rawRule.(map[string]any)
				if rule["status"] != wantRuleStatus {
					t.Fatalf("rule=%#v, want status %q", rule, wantRuleStatus)
				}
			}
		})
	}
}

func TestBuildEnforceTouchedSkipsGapsOutsideTouchedSelection(t *testing.T) {
	input := completeInput()
	input["mode"] = "enforce-touched"
	input["checkedScope"] = "touched"
	input["ownerRoutes"] = append(input["ownerRoutes"].([]any), map[string]any{
		"commands":          []any{},
		"nativeWitnessRefs": []any{},
		"nonClaims":         []any{"Owner route evidence is caller-provided."},
		"owner":             "consumer.repository",
		"proofBindingPaths": []any{},
		"routeId":           "consumer.untouched-route",
		"specPaths":         []any{"docs/specs/untouched/requirements.v1.json"},
		"touchedRuleIds":    []any{"REQ-CONSUMER-OTHER"},
	})

	report, exitCode, err := Build(decodeInput(t, input))
	if err != nil {
		t.Fatalf("Build() error=%v", err)
	}
	if exitCode != 0 || report["state"] != "passed" {
		t.Fatalf("state=%v exit=%d, want passed/0", report["state"], exitCode)
	}
	rules := report["ruleResults"].([]any)
	if len(rules) == 0 {
		t.Fatal("ruleResults is empty, want non-enforced advisory rule results")
	}
	for _, rawRule := range rules {
		rule := rawRule.(map[string]any)
		if rule["status"] != "skipped" {
			t.Fatalf("rule=%#v, want skipped outside touched selection", rule)
		}
	}
}

func TestEnforceTouchedRequiresAttributionBeforeExcludingGaps(t *testing.T) {
	for _, origin := range []string{"candidate", "route", "child", "stale"} {
		for _, scope := range []struct {
			name    string
			refs    []any
			touched bool
			status  string
		}{
			{"absent", nil, false, "failed"},
			{"empty", []any{}, false, "failed"},
			{"inside", []any{"REQ-CONSUMER-001"}, true, "failed"},
			{"outside", []any{"REQ-CONSUMER-OTHER"}, false, "skipped"},
		} {
			t.Run(origin+"/"+scope.name, func(t *testing.T) {
				input := completeInput()
				input["mode"] = "enforce-touched"
				field := "touchedRuleIds"
				var source map[string]any
				switch origin {
				case "candidate":
					source = map[string]any{
						"admissionState": "advisory", "boundaryId": "consumer.pending", "candidateOwner": "owner",
						"affectedPaths": input["ownerRoutes"].([]any)[0].(map[string]any)["nativeWitnessRefs"],
					}
					input["modernization"] = map[string]any{"candidateBoundaries": []any{source}}
					field = "requirementRefs"
				case "route":
					source = map[string]any{
						"routeId": "consumer.pending", "owner": "owner", "proofBindingPaths": []any{"bindings.json"},
						"nativeWitnessRefs": []any{"test.go"},
					}
					input["ownerRoutes"] = append(input["ownerRoutes"].([]any), source)
				case "child":
					source = input["childReports"].([]any)[0].(map[string]any)
					source["state"] = "failed"
				case "stale":
					policy := staleAuthorityInput("current", "docs/active.md", "")
					input["staleAuthority"] = policy
					source = policy["authoritySurfaces"].([]any)[0].(map[string]any)
				}
				if scope.refs == nil {
					delete(source, field)
				} else {
					source[field] = scope.refs
				}
				result, err := BuildResult(decodeInput(t, input))
				if err != nil {
					t.Fatal(err)
				}
				failed := scope.status == "failed"
				if len(result.Gaps) != 1 || result.Gaps[0].Touched != scope.touched ||
					(result.ExitCode == 1) != failed || result.Record.RuleResults[0].Status != scope.status {
					t.Fatalf("scope lost: exit=%d gaps=%v rules=%v", result.ExitCode, result.Gaps, result.Record.RuleResults)
				}
				question := AgentEnvelope(result)["clarificationQuestions"].([]any)[0].(map[string]any)
				if question["blocking"] != failed || strings.Contains(question["question"].(string), "rule IDs") != (len(scope.refs) == 0) {
					t.Fatalf("wrong scope clarification: %v", question)
				}
			})
		}
	}
}

func TestBuildFailsEnforcementForCandidateBoundaryAndMissingRoutes(t *testing.T) {
	commandcoverage.SemanticRoute(t, "proofkit.command_coverage.source_oracle.v1.019121161710258748465811401750561144787409810075600633401815903137990004014878")
	input := baseInput()
	input["mode"] = "enforce-all"
	input["checkedScope"] = "all"
	report, exitCode, err := Build(decodeInput(t, input))
	if err != nil {
		t.Fatalf("Build() error=%v", err)
	}
	if exitCode != 1 || report["state"] != "failed" {
		t.Fatalf("state=%v exit=%d, want failed/1", report["state"], exitCode)
	}
	if !hasRuleStatus(report, "failed") {
		t.Fatalf("report has no failed rule: %#v", report["ruleResults"])
	}
}

func TestBuildRejectsInvalidModeAndScopePairs(t *testing.T) {
	cases := []struct {
		name         string
		mode         any
		checkedScope any
		wantError    string
	}{
		{
			name:         "unknown mode",
			mode:         "audit",
			checkedScope: "all",
			wantError:    "adoption doctor mode must be one of",
		},
		{
			name:         "unknown scope",
			mode:         "observe",
			checkedScope: "partial",
			wantError:    "adoption doctor checkedScope must be one of",
		},
		{
			name:         "enforce all without full scope",
			mode:         "enforce-all",
			checkedScope: "touched",
			wantError:    "adoption doctor enforce-all requires checkedScope all",
		},
		{
			name:         "enforce touched without checked scope",
			mode:         "enforce-touched",
			checkedScope: "none",
			wantError:    "adoption doctor enforce-touched requires checkedScope touched or all",
		},
	}
	for _, item := range cases {
		t.Run(item.name, func(t *testing.T) {
			input := baseInput()
			input["mode"] = item.mode
			input["checkedScope"] = item.checkedScope

			_, _, err := Build(decodeInput(t, input))
			if err == nil || !strings.Contains(err.Error(), item.wantError) {
				t.Fatalf("Build() error=%v, want %q", err, item.wantError)
			}
		})
	}
}

func TestBuildFailsEnforceAllWhenOwnerRouteInventoryIsEmpty(t *testing.T) {
	input := baseInput()
	input["mode"] = "enforce-all"
	input["checkedScope"] = "all"
	input["ownerRoutes"] = []any{}
	input["modernization"] = map[string]any{"candidateBoundaries": []any{}}
	input["childReports"] = []any{}
	input["touchedRuleIds"] = []any{}
	report, exitCode, err := Build(decodeInput(t, input))
	if err != nil {
		t.Fatalf("Build() error=%v", err)
	}
	if exitCode != 1 || report["state"] != "failed" {
		t.Fatalf("state=%v exit=%d, want failed/1", report["state"], exitCode)
	}
	if !hasRule(report, "proofkit.adoption-doctor.missing_owner_route", "failed") {
		t.Fatalf("report has no failed missing_owner_route rule: %#v", report["ruleResults"])
	}
	readiness := diagnosticMap(t, report, "promotionReadiness")
	if readiness["route"] != "blocked_missing_owner_route" || readiness["promote"] != "not_ready" {
		t.Fatalf("promotionReadiness=%#v, want blocked route and no promotion", readiness)
	}
}

func TestBuildFailsEnforceTouchedWhenTouchedRequirementHasNoOwnerRoute(t *testing.T) {
	input := baseInput()
	input["mode"] = "enforce-touched"
	input["checkedScope"] = "touched"
	input["modernization"] = map[string]any{"candidateBoundaries": []any{}}
	input["childReports"] = []any{}
	input["touchedRuleIds"] = []any{"REQ-CONSUMER-MISSING"}
	routes := input["ownerRoutes"].([]any)
	route := routes[0].(map[string]any)
	route["touchedRuleIds"] = []any{"REQ-CONSUMER-OTHER"}
	route["commands"] = []any{"go test ./..."}
	route["nativeWitnessRefs"] = []any{"internal/command/adoptiondoctor/adoptiondoctor_test.go"}
	route["proofBindingPaths"] = []any{"proofkit/requirement-bindings.json"}

	report, exitCode, err := Build(decodeInput(t, input))
	if err != nil {
		t.Fatalf("Build() error=%v", err)
	}
	if exitCode != 1 || report["state"] != "failed" {
		t.Fatalf("state=%v exit=%d, want failed/1", report["state"], exitCode)
	}
	if !hasRule(report, "proofkit.adoption-doctor.missing_owner_route", "failed") {
		t.Fatalf("report has no failed missing_owner_route rule: %#v", report["ruleResults"])
	}
	gaps := diagnosticSlice(t, report, "gaps")
	if !gapHasRule(gaps, "REQ-CONSUMER-MISSING") {
		t.Fatalf("missing owner route gap does not name touched requirement: %#v", gaps)
	}
}

func TestBuildBlocksEnforcementForExternalPreconditions(t *testing.T) {
	input := baseInput()
	input["mode"] = "enforce-all"
	input["checkedScope"] = "all"
	input["blockedPreconditions"] = []any{
		map[string]any{
			"evidenceRefs":   []any{"docs/proofkit-contract-map.md"},
			"nonClaim":       "The blocked precondition is caller-owned.",
			"owner":          "consumer.repository",
			"preconditionId": "consumer.live-db-unavailable",
			"reason":         "Live database credentials are intentionally unavailable.",
			"touchedRuleIds": []any{"REQ-CONSUMER-001"},
		},
	}
	report, exitCode, err := Build(decodeInput(t, input))
	if err != nil {
		t.Fatalf("Build() error=%v", err)
	}
	if exitCode != 1 || report["state"] != "blocked" {
		t.Fatalf("state=%v exit=%d, want blocked/1", report["state"], exitCode)
	}
}

func TestBuildBlocksEveryModeForExternalPreconditions(t *testing.T) {
	for _, mode := range []string{"observe", "warn", "enforce-touched", "enforce-all"} {
		t.Run(mode, func(t *testing.T) {
			input := completeInput()
			input["mode"] = mode
			if mode == "observe" || mode == "warn" {
				input["checkedScope"] = "none"
			} else if mode == "enforce-touched" {
				input["checkedScope"] = "touched"
			} else {
				input["checkedScope"] = "all"
			}
			input["blockedPreconditions"] = []any{
				map[string]any{
					"evidenceRefs":   []any{"docs/external-evidence.md"},
					"nonClaim":       "Unavailable external evidence is not passed.",
					"owner":          "consumer.repository",
					"preconditionId": "consumer.external-evidence-unavailable",
					"reason":         "Required external evidence is unavailable.",
					"touchedRuleIds": []any{},
				},
			}
			report, exitCode, err := Build(decodeInput(t, input))
			if err != nil {
				t.Fatalf("Build() error=%v", err)
			}
			if exitCode != 1 || report["state"] != "blocked" {
				t.Fatalf("state=%v exit=%d, want blocked/1", report["state"], exitCode)
			}
			if !hasRule(report, "proofkit.adoption-doctor.blocked_precondition", "blocked") {
				t.Fatalf("blocked precondition rule = %#v", report["ruleResults"])
			}
			summary, ok := report["summary"].(map[string]any)
			if !ok {
				t.Fatalf("summary=%#v, want object", report["summary"])
			}
			if summary["blockedGapCount"] != 1 || summary["enforcedGapCount"] != 0 {
				t.Fatalf("summary counts=%#v, want blockedGapCount=1 enforcedGapCount=0", summary)
			}
		})
	}
}

func TestBuildFailsEnforcementForNonPassingChildReports(t *testing.T) {
	for _, mode := range []string{"enforce-all", "enforce-touched"} {
		for _, childState := range []string{"skipped", "warning"} {
			t.Run(mode+"/"+childState, func(t *testing.T) {
				input := completeInput()
				input["mode"] = mode
				input["checkedScope"] = "all"
				child := input["childReports"].([]any)[0].(map[string]any)
				child["state"] = childState
				child["summary"] = "Child report did not produce merge-satisfying evidence."

				report, exitCode, err := Build(decodeInput(t, input))
				if err != nil {
					t.Fatalf("Build() error=%v", err)
				}
				if exitCode != 1 || report["state"] != "failed" {
					t.Fatalf("state=%v exit=%d, want failed/1", report["state"], exitCode)
				}
				ruleID := "proofkit.adoption-doctor.child_report_" + childState
				if !hasRule(report, ruleID, "failed") {
					t.Fatalf("report has no failed %s rule: %#v", ruleID, report["ruleResults"])
				}
				readiness := diagnosticMap(t, report, "promotionReadiness")
				if readiness["promote"] != "not_ready" {
					t.Fatalf("promotionReadiness=%#v, want no promotion", readiness)
				}
			})
		}
	}
}

func TestBuildRejectsShellControlRouteCommand(t *testing.T) {
	input := baseInput()
	routes := input["ownerRoutes"].([]any)
	route := routes[0].(map[string]any)
	route["commands"] = []any{"npm run check && npm publish"}
	_, _, err := Build(decodeInput(t, input))
	if err == nil || !strings.Contains(err.Error(), "display-only command text without shell control tokens") {
		t.Fatalf("Build() error=%v, want shell-control rejection", err)
	}
}

func TestBuildFailsEnforcementForCurrentStaleAuthorityVocabulary(t *testing.T) {
	input := completeInput()
	input["mode"] = "enforce-all"
	input["checkedScope"] = "all"
	input["staleAuthority"] = staleAuthorityInput("current", "docs/adr/0002-proofkit-extraction-delivery-model.md", "")

	report, exitCode, err := Build(decodeInput(t, input))
	if err != nil {
		t.Fatalf("Build() error=%v", err)
	}
	if exitCode != 1 || report["state"] != "failed" {
		t.Fatalf("state=%v exit=%d, want failed/1", report["state"], exitCode)
	}
	if !hasRule(report, "proofkit.adoption-doctor.stale_authority_current_vocabulary", "failed") {
		t.Fatalf("report has no failed stale authority rule: %#v", report["ruleResults"])
	}
	summary := report["summary"].(map[string]any)
	if summary["staleAuthoritySurfaceCount"].(int) != 1 || summary["forbiddenVocabularyCount"].(int) != 1 {
		t.Fatalf("summary=%#v, want stale authority counts", summary)
	}
	gaps := diagnosticSlice(t, report, "gaps")
	if !gapHasRule(gaps, "REQ-PROOFKIT-RETIRE-008") {
		t.Fatalf("stale authority gap does not preserve touched rule: %#v", gaps)
	}
}

func TestBuildAdmitsRetiredStaleAuthorityVocabularyInsideHistoricalScope(t *testing.T) {
	input := completeInput()
	input["mode"] = "enforce-all"
	input["checkedScope"] = "all"
	input["staleAuthority"] = staleAuthorityInput("retired", "docs/archive/proofkit-extraction-history.md", "consumer.historical-proofkit")

	report, exitCode, err := Build(decodeInput(t, input))
	if err != nil {
		t.Fatalf("Build() error=%v", err)
	}
	if exitCode != 0 || report["state"] != "passed" {
		t.Fatalf("state=%v exit=%d, want passed/0", report["state"], exitCode)
	}
	readiness := diagnosticMap(t, report, "promotionReadiness")
	if readiness["retire-stale-authority"] == "blocked" {
		t.Fatalf("promotionReadiness=%#v, want retired scoped vocabulary admitted", readiness)
	}
}

func TestBuildFailsRetiredStaleAuthorityVocabularyOutsideHistoricalScope(t *testing.T) {
	input := completeInput()
	input["mode"] = "enforce-all"
	input["checkedScope"] = "all"
	input["staleAuthority"] = staleAuthorityInput("retired", "docs/adr/0002-proofkit-extraction-delivery-model.md", "consumer.historical-proofkit")

	report, exitCode, err := Build(decodeInput(t, input))
	if err != nil {
		t.Fatalf("Build() error=%v", err)
	}
	if exitCode != 1 || report["state"] != "failed" {
		t.Fatalf("state=%v exit=%d, want failed/1", report["state"], exitCode)
	}
	if !hasRule(report, "proofkit.adoption-doctor.stale_authority_retired_scope", "failed") {
		t.Fatalf("report has no failed retired-scope rule: %#v", report["ruleResults"])
	}
}

func TestBuildRejectsStaleAuthoritySurfaceWithUnknownVocabulary(t *testing.T) {
	input := completeInput()
	input["staleAuthority"] = staleAuthorityInput("current", "docs/adr/0002-proofkit-extraction-delivery-model.md", "")
	surface := input["staleAuthority"].(map[string]any)["authoritySurfaces"].([]any)[0].(map[string]any)
	surface["matchedVocabularyIds"] = []any{"legacy.unknown-proofkit"}

	_, _, err := Build(decodeInput(t, input))
	if err == nil || !strings.Contains(err.Error(), "must reference declared forbidden vocabulary ids") {
		t.Fatalf("Build() error=%v, want unknown stale vocabulary rejection", err)
	}
}

func TestBuildAgentEnvelopeRoutesBoundedActionPlan(t *testing.T) {
	input := baseInput()
	envelope, exitCode, err := BuildEnvelope(decodeInput(t, input))
	if err != nil {
		t.Fatalf("BuildEnvelope() error=%v", err)
	}
	if exitCode != 0 {
		t.Fatalf("exit=%d, want 0 for advisory envelope", exitCode)
	}
	actions := envelope["actionPlan"].([]any)
	if len(actions) == 0 {
		t.Fatalf("action plan must contain owner-specific guidance")
	}
	bounds := envelope["bounds"].(map[string]any)
	if bounds["fanout"] != "bounded" {
		t.Fatalf("bounds=%#v, want bounded fanout", bounds)
	}
	if !strings.Contains(envelope["sourceReport"].(map[string]any)["reportKind"].(string), "adoption-doctor") {
		t.Fatalf("unexpected source report: %#v", envelope["sourceReport"])
	}
	candidateAction := findAction(t, actions, "consumer.example-boundary.candidate-boundary-not-admitted")
	if candidateAction["owner"] != "consumer.repository" || candidateAction["phase"] != "modernize-boundary" {
		t.Fatalf("candidate action lost owner/phase: %#v", candidateAction)
	}
	assertStringSliceContains(t, candidateAction["observedFacts"], "A cohesive module candidate was observed.")
	assertStringSliceContains(t, candidateAction["uncertainties"], "Proof ownership still needs owner review.")
	assertStringSliceContains(t, candidateAction["ownerQuestions"], "Should this candidate become a stable requirement owner?")
	selectors := candidateAction["selectors"].(map[string]any)
	if selectors["candidateBoundaryId"] != "consumer.example-boundary" {
		t.Fatalf("candidate selector lost source identity: %#v", selectors)
	}
	assertActionContext(t, envelope, candidateAction, "affected_path", "packages/example/src/index.ts")
	if candidateAction["missingWitness"] != "candidate_witness_not_admitted" {
		t.Fatalf("candidate action missing witness diagnostic: %#v", candidateAction["missingWitness"])
	}
	if !strings.Contains(candidateAction["candidateAction"].(string), "admitted semantic owner") {
		t.Fatalf("candidate action is not owner-specific: %#v", candidateAction["candidateAction"])
	}
	routeAction := findAction(t, actions, "consumer.example-route.missing_proof_binding")
	routeSelectors := routeAction["selectors"].(map[string]any)
	if routeSelectors["ownerRouteId"] != "consumer.example-route" {
		t.Fatalf("route selector lost source identity: %#v", routeSelectors)
	}
	assertActionContext(t, envelope, routeAction, "spec_path", "docs/specs/example/requirements.v1.json")
	if routeAction["proofCommand"] != "missing_command_route" || routeAction["missingWitness"] != "missing_proof_binding" {
		t.Fatalf("route action lost proof/witness diagnostics: %#v", routeAction)
	}
}

func findAction(t *testing.T, actions []any, suffix string) map[string]any {
	t.Helper()
	for _, raw := range actions {
		action := raw.(map[string]any)
		if strings.HasSuffix(action["stepId"].(string), suffix) {
			return action
		}
	}
	t.Fatalf("missing action with suffix %s in %#v", suffix, actions)
	return nil
}

func assertStringSliceContains(t *testing.T, raw any, want string) {
	t.Helper()
	for _, value := range raw.([]any) {
		if value == want {
			return
		}
	}
	t.Fatalf("%#v does not contain %q", raw, want)
}

func hasRuleStatus(report map[string]any, status string) bool {
	rules := report["ruleResults"].([]any)
	for _, rawRule := range rules {
		rule := rawRule.(map[string]any)
		if rule["status"] == status {
			return true
		}
	}
	return false
}

func hasRule(report map[string]any, ruleID string, status string) bool {
	rules := report["ruleResults"].([]any)
	for _, rawRule := range rules {
		rule := rawRule.(map[string]any)
		if rule["ruleId"] == ruleID && rule["status"] == status {
			return true
		}
	}
	return false
}

func diagnosticMap(t *testing.T, report map[string]any, key string) map[string]any {
	t.Helper()
	for _, raw := range report["diagnostics"].([]any) {
		diagnostic := raw.(map[string]any)
		if diagnostic["key"] == key {
			return diagnostic["value"].(map[string]any)
		}
	}
	t.Fatalf("missing diagnostic %s", key)
	return nil
}

func diagnosticSlice(t *testing.T, report map[string]any, key string) []any {
	t.Helper()
	for _, raw := range report["diagnostics"].([]any) {
		diagnostic := raw.(map[string]any)
		if diagnostic["key"] == key {
			return diagnostic["value"].([]any)
		}
	}
	t.Fatalf("missing diagnostic %s", key)
	return nil
}

func gapHasRule(gaps []any, ruleID string) bool {
	for _, raw := range gaps {
		gap := raw.(map[string]any)
		for _, rawRuleID := range gap["ruleRefs"].([]any) {
			if rawRuleID == ruleID {
				return true
			}
		}
	}
	return false
}

func baseInput() map[string]any {
	return map[string]any{
		"blockedPreconditions": []any{},
		"checkedScope":         "touched",
		"childReports": []any{
			map[string]any{
				"evidenceRefs":   []any{"docs/specs/proofkit-consumer-infra-retirement/requirements.v1.json"},
				"nonClaim":       "Child report state is caller-provided evidence only.",
				"reportId":       "consumer.source-admission",
				"reportKind":     "proofkit.requirement-source-admission",
				"state":          "passed",
				"summary":        "Requirement source admission passed.",
				"touchedRuleIds": []any{"REQ-CONSUMER-001"},
			},
		},
		"doctorId": "consumer.adoption-doctor",
		"mode":     "observe",
		"modernization": map[string]any{
			"candidateBoundaries": []any{
				map[string]any{
					"admissionState":       "advisory",
					"affectedPaths":        []any{"packages/example/src/index.ts"},
					"blockedPreconditions": []any{},
					"boundaryId":           "consumer.example-boundary",
					"candidateOwner":       "consumer.repository",
					"contractWitnessRefs":  []any{},
					"nativeWitnessRefs":    []any{},
					"nonClaims":            []any{"Candidate boundaries are advisory until owner admission."},
					"observedFacts":        []any{"A cohesive module candidate was observed."},
					"ownerQuestions":       []any{"Should this candidate become a stable requirement owner?"},
					"proofBindingRefs":     []any{},
					"requirementRefs":      []any{"REQ-CONSUMER-001"},
					"uncertainties":        []any{"Proof ownership still needs owner review."},
				},
			},
		},
		"nonClaims": []any{"The consuming repository owns native witness execution."},
		"ownerRoutes": []any{
			map[string]any{
				"commands":          []any{},
				"nativeWitnessRefs": []any{},
				"nonClaims":         []any{"Owner route evidence is caller-provided."},
				"owner":             "consumer.repository",
				"proofBindingPaths": []any{},
				"routeId":           "consumer.example-route",
				"specPaths":         []any{"docs/specs/example/requirements.v1.json"},
				"touchedRuleIds":    []any{"REQ-CONSUMER-001"},
			},
		},
		"schemaVersion":  1,
		"touchedRuleIds": []any{"REQ-CONSUMER-001"},
	}
}

func completeInput() map[string]any {
	input := baseInput()
	input["modernization"] = map[string]any{"candidateBoundaries": []any{}}
	routes := input["ownerRoutes"].([]any)
	route := routes[0].(map[string]any)
	route["commands"] = []any{"go test ./internal/command/adoptiondoctor"}
	route["nativeWitnessRefs"] = []any{"internal/command/adoptiondoctor/adoptiondoctor_test.go"}
	route["proofBindingPaths"] = []any{"proofkit/requirement-bindings.json"}
	return input
}

func staleAuthorityInput(authorityState string, path string, retiredScopeID string) map[string]any {
	surface := map[string]any{
		"authorityState":       authorityState,
		"evidenceRefs":         []any{},
		"matchedVocabularyIds": []any{"legacy.old-proofkit-package"},
		"nonClaims":            []any{"Stale vocabulary facts are caller-provided; Proofkit does not scan source files."},
		"owner":                "consumer.docs",
		"path":                 path,
		"surfaceId":            "consumer.proofkit-delivery-adr",
		"touchedRuleIds":       []any{"REQ-PROOFKIT-RETIRE-008"},
	}
	if retiredScopeID != "" {
		surface["retiredScopeId"] = retiredScopeID
	}
	return map[string]any{
		"currentPackage": map[string]any{
			"name":    "agentic-proofkit",
			"version": "0.1.133",
		},
		"forbiddenVocabulary": []any{
			map[string]any{
				"replacementText": "agentic-proofkit",
				"text":            "legacy-proofkit-package",
				"vocabularyId":    "legacy.old-proofkit-package",
			},
		},
		"authoritySurfaces": []any{surface},
		"retiredScopes": []any{
			map[string]any{
				"allowedVocabularyIds": []any{"legacy.old-proofkit-package"},
				"nonClaim":             "Retired scope admits historical evidence only.",
				"pathPrefixes":         []any{"docs/archive"},
				"scopeId":              "consumer.historical-proofkit",
			},
		},
	}
}

func decodeInput(t *testing.T, value map[string]any) any {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal input: %v", err)
	}
	var decoded any
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.UseNumber()
	if err := decoder.Decode(&decoded); err != nil {
		t.Fatalf("decode input: %v", err)
	}
	return decoded
}

func TestBuildAgentEnvelopeProjectsPrefixRelatedRecordsByExactIdentity(t *testing.T) {
	candidate := func(id string, owner string, label string, blockedPreconditions []any) map[string]any {
		return map[string]any{
			"admissionState": "advisory", "affectedPaths": []any{label + "/path.ts"}, "blockedPreconditions": blockedPreconditions,
			"boundaryId": id, "candidateOwner": owner, "contractWitnessRefs": []any{}, "nativeWitnessRefs": []any{},
			"nonClaims": []any{"Candidate boundaries are advisory."}, "observedFacts": []any{label + " fact."},
			"ownerQuestions": []any{label + " question?"}, "proofBindingRefs": []any{}, "requirementRefs": []any{"REQ-CONSUMER-001"},
			"uncertainties": []any{label + " uncertainty."},
		}
	}
	route := func(id string, owner string, label string, proofBindingPaths []any) map[string]any {
		return map[string]any{
			"commands": []any{"go test ./" + label}, "nativeWitnessRefs": []any{label + "_test.go"}, "nonClaims": []any{"Owner route evidence is caller-provided."},
			"owner": owner, "proofBindingPaths": proofBindingPaths, "routeId": id,
			"specPaths": []any{"docs/specs/" + label + ".json"}, "touchedRuleIds": []any{"REQ-CONSUMER-001"},
		}
	}
	input := baseInput()
	input["modernization"] = map[string]any{"candidateBoundaries": []any{
		candidate("consumer.example", "consumer.parent", "parent", []any{}),
		candidate("consumer.example.child", "consumer.child", "child", []any{"child precondition"}),
		candidate("consumer.unrelated", "consumer.unrelated", "unrelated", []any{}),
	}}
	input["ownerRoutes"] = []any{
		route("consumer.example.route", "consumer.example-route", "example-route", []any{}),
		route("consumer.route", "consumer.parent", "parent", []any{"proofkit/parent.json"}),
		route("consumer.route.child", "consumer.child", "child", []any{}),
	}
	envelope, _, err := BuildEnvelope(decodeInput(t, input))
	if err != nil {
		t.Fatalf("BuildEnvelope() error=%v", err)
	}
	actions := envelope["actionPlan"].([]any)

	routeAction := findAction(t, actions, "proofkit.adoption-doctor.consumer.route.child.missing_proof_binding")
	routeSelectors := routeAction["selectors"].(map[string]any)
	if routeAction["owner"] != "consumer.child" || routeAction["proofCommand"] != "go test ./child" || routeSelectors["ownerRouteId"] != "consumer.route.child" {
		t.Fatalf("nested route action projected another route: %#v", routeAction)
	}
	assertStringSliceContains(t, routeAction["commandIds"], "consumer.route.child.command.001")
	assertActionContext(t, envelope, routeAction, "spec_path", "docs/specs/child.json")
	assertActionContextCount(t, envelope, routeAction, "proof_binding", 0)

	for _, want := range []struct{ step, owner, label string }{
		{"consumer.example.child.candidate-boundary-not-admitted", "consumer.child", "child"},
		{"consumer.example.candidate-boundary-not-admitted", "consumer.parent", "parent"},
		{"consumer.unrelated.candidate-boundary-not-admitted", "consumer.unrelated", "unrelated"},
	} {
		action := findAction(t, actions, "proofkit.adoption-doctor."+want.step)
		selectors := action["selectors"].(map[string]any)
		if action["owner"] != want.owner || selectors["candidateBoundaryId"] != strings.TrimSuffix(want.step, ".candidate-boundary-not-admitted") {
			t.Fatalf("candidate action %s projected another candidate: %#v", want.step, action)
		}
		assertStringSliceContains(t, action["observedFacts"], want.label+" fact.")
		assertStringSliceContains(t, action["ownerQuestions"], want.label+" question?")
		assertActionContext(t, envelope, action, "affected_path", want.label+"/path.ts")
	}

	blockedAction := findAction(t, actions, "proofkit.adoption-doctor.consumer.example.child.blocked-precondition")
	blockedSelectors := blockedAction["selectors"].(map[string]any)
	if blockedAction["owner"] != "consumer.child" || blockedSelectors["candidateBoundaryId"] != "consumer.example.child" {
		t.Fatalf("blocked-precondition action projected another candidate: %#v", blockedAction)
	}
	assertStringSliceContains(t, blockedAction["ownerQuestions"], "child question?")
	assertStringSliceContains(t, blockedAction["observedFacts"], "child fact.")
	assertActionContext(t, envelope, blockedAction, "affected_path", "child/path.ts")

	extendingRouteAction := findAction(t, actions, "proofkit.adoption-doctor.consumer.example.route.missing_proof_binding")
	extendingRouteSelectors := extendingRouteAction["selectors"].(map[string]any)
	if _, ok := extendingRouteSelectors["candidateBoundaryId"]; ok || extendingRouteSelectors["ownerRouteId"] != "consumer.example.route" || len(extendingRouteAction["ownerQuestions"].([]any)) != 0 {
		t.Fatalf("route extending a candidate ID projected that candidate: %#v", extendingRouteAction)
	}
}
