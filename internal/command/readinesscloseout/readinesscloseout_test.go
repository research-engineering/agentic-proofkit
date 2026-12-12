package readinesscloseout

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/research-engineering/agentic-proofkit/internal/kernel/admit"
	"github.com/research-engineering/agentic-proofkit/internal/kernel/report"
	"github.com/research-engineering/agentic-proofkit/internal/testsupport/commandcoverage"
)

func TestBuildAdmitsClosedFrontierAndRejectsMissingClosedPhrase(t *testing.T) {
	markdown := strings.Join([]string{
		"### Production Readiness Roadmap",
		"| Status | ID | Owner scope | Completion condition |",
		"|---|---|---|---|",
		"| DONE | PROD-01 | Alpha input | Alpha phrase |",
		"| DONE | PROD-09 | Closeout | Frontier closed Closure gates: |",
	}, "\n")
	record, status, err := Build(minimalCloseoutInput(markdown))
	if err != nil {
		t.Fatalf("Build() error=%v", err)
	}
	if status != 0 || record.State != "passed" {
		t.Fatalf("Build() status=%d state=%s, want passed", status, record.State)
	}

	record, status, err = Build(minimalCloseoutInput(strings.ReplaceAll(markdown, "Closure gates:", "No closure text")))
	if err != nil {
		t.Fatalf("Build() missing phrase error=%v", err)
	}
	if status == 0 || record.State != "failed" {
		t.Fatalf("Build() accepted missing closed phrase: status=%d record=%#v", status, record)
	}
	for _, rule := range record.RuleResults {
		if rule.RuleID == "PROD-09.frontier.non_claims" && strings.Contains(rule.Message, "Closure gates:") {
			return
		}
	}
	t.Fatalf("missing frontier phrase failure: %#v", record.RuleResults)
}

func TestFrontierRequiresDistinctNormalizedStatuses(t *testing.T) {
	open := strings.Replace(closedFrontierMarkdown(), "DONE | PROD-09 | Closeout | Frontier closed Closure gates:", "NEXT | PROD-09 | Closeout | Frontier open", 1)
	if report, code, err := Build(minimalCloseoutInput(open)); err != nil || code != 0 || report.State != "passed" {
		t.Fatalf("valid open frontier rejected: exit=%d err=%v state=%s", code, err, report.State)
	}
	invalidClosure := strings.Replace(open, "NEXT | PROD-09", "DONE | PROD-09", 1)
	input := minimalCloseoutInput(invalidClosure)
	if report, code, err := Build(input); err != nil || code != 1 || report.State != "failed" {
		t.Fatalf("missing closure facts: exit=%d err=%v state=%s", code, err, report.State)
	}
	for _, alias := range []string{"DONE", "\u0085DONE\t"} {
		input["frontier"].(map[string]any)["openStatus"] = alias
		report, code, err := Build(input)
		if err == nil || !strings.Contains(err.Error(), "openStatus and closedStatus must differ") || code != 1 || report.ReportKind != "" {
			t.Fatalf("ambiguous policy was evaluated: exit=%d err=%v state=%s", code, err, report.State)
		}
	}
}

func TestBuildReportsDuplicateBacklogRowFailure(t *testing.T) {
	record, status, err := Build(minimalCloseoutInput(strings.Join([]string{
		"### Production Readiness Roadmap",
		"| Status | ID | Owner scope | Completion condition |",
		"|---|---|---|---|",
		"| DONE | PROD-01 | Alpha input | Alpha phrase |",
		"| DONE | PROD-09 | Closeout | Frontier closed Closure gates: |",
		"| DONE | PROD-01 | Duplicate input | Duplicate phrase |",
	}, "\n")))
	if err != nil {
		t.Fatalf("build closeout report: %v", err)
	}
	if status != 1 {
		t.Fatalf("expected duplicate row failure status, got %d", status)
	}
	if record.State != "failed" {
		t.Fatalf("expected failed state, got %s", record.State)
	}
	for _, rule := range record.RuleResults {
		if rule.RuleID == "PROD-09.backlog_rows.unique" {
			if rule.Status != "failed" {
				t.Fatalf("duplicate row rule status=%s want failed", rule.Status)
			}
			if !strings.Contains(rule.Message, "PROD-01 appears more than once in backlog tables") {
				t.Fatalf("duplicate row rule message lost failure detail: %q", rule.Message)
			}
			return
		}
	}
	t.Fatalf("missing duplicate row rule result: %#v", record.RuleResults)
}

func TestBuildRejectsShellControlExactCommand(t *testing.T) {
	input := minimalCloseoutInput("### Production Readiness Roadmap\n")
	input["exactCommand"] = "proofkit readiness closeout && curl example.test"

	_, status, err := Build(input)
	if status != 1 || err == nil || !strings.Contains(err.Error(), "display-only command text") {
		t.Fatalf("Build() status=%d error=%v, want structural rejection", status, err)
	}
}

func TestBuildRejectsSecretLikeReportTextThroughCentralAdmission(t *testing.T) {
	secret := "Authorization: Bearer abcdefghijklmnop"
	input := minimalCloseoutInput(closedFrontierMarkdown())
	input["nonClaims"] = []any{secret}

	_, status, err := Build(input)
	if status != 1 || err == nil || !strings.Contains(err.Error(), "secret-like values") {
		t.Fatalf("Build() status=%d error=%v, want structural rejection", status, err)
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("readiness error leaked secret-shaped caller text: %s", err)
	}
}

func TestBuildRejectsCallerControlledReportKind(t *testing.T) {
	input := minimalCloseoutInput(closedFrontierMarkdown())
	input["reportKind"] = "caller.controlled.kind"

	_, status, err := Build(input)
	if status != 1 || err == nil || !strings.Contains(err.Error(), "unsupported field") {
		t.Fatalf("Build() status=%d error=%v, want structural rejection", status, err)
	}
}

func TestBuildAdmitsMarkdownDerivedReportTextBeforeProjection(t *testing.T) {
	id := "GL" + "PAT" + "-EXAMPLE-01"
	statusText := "GL" + "PAT" + "-EXAMPLE"
	if !rowIDPattern.MatchString(id) || !statusPattern.MatchString(statusText) ||
		!admit.ContainsSecretLikeValue(id) || !admit.ContainsSecretLikeValue(statusText) {
		t.Fatal("synthetic values must satisfy row/status grammar and shared sensitive-data predicate")
	}
	base := closedFrontierMarkdown()
	if record, code, err := Build(minimalCloseoutInput(base)); err != nil || code != 0 || record.State != "passed" {
		t.Fatal("legitimate prerequisite must pass before the isolated derived-text corruptions")
	}
	for name, markdown := range map[string]string{
		"out-of-scope":      base + "\n| DONE | " + id + " | Note | Synthetic text |",
		"duplicate":         base + strings.Repeat("\n| DONE | "+id+" | Note | Synthetic text |", 2),
		"definition-status": strings.Replace(base, "| DONE | PROD-01", "| "+statusText+" | PROD-01", 1),
		"frontier-status":   strings.Replace(base, "| DONE | PROD-09", "| "+statusText+" | PROD-09", 1),
		"unrelated-section": base + "\n### Unrelated\n| Status | ID | Scope | Completion |\n|---|---|---|---|\n| DONE | " + id + " | Note | Synthetic text |",
	} {
		t.Run(name, func(t *testing.T) {
			record, code, err := Build(minimalCloseoutInput(markdown))
			if code != 1 || err == nil || !strings.Contains(err.Error(), "secret-like values") || record.ReportKind != "" {
				t.Fatalf("derived text did not fail admission before report construction: code=%d", code)
			}
			if strings.Contains(err.Error(), id) || strings.Contains(err.Error(), statusText) {
				t.Fatal("rejected derived value reached the error")
			}
		})
	}
}

func TestBuildPreservesSensitiveAnalysisOnlyMarkdown(t *testing.T) {
	synthetic := "GL" + "PAT" + "-EXAMPLE-01"
	for name, markdown := range map[string]string{
		"body":         closedFrontierMarkdown() + "\nSynthetic analysis: " + synthetic,
		"owner-text":   strings.Replace(closedFrontierMarkdown(), "Alpha input", "Alpha input "+synthetic, 1),
		"completion":   strings.Replace(closedFrontierMarkdown(), "Alpha phrase", "Alpha phrase "+synthetic, 1),
		"ignored-row":  closedFrontierMarkdown("| mixed-case | " + synthetic + " | Note | Synthetic text |"),
		"ordinary-row": closedFrontierMarkdown("| DONE | NOTE-01 | Note | Synthetic text |"),
	} {
		t.Run(name, func(t *testing.T) {
			record, code, err := Build(minimalCloseoutInput(markdown))
			if err != nil || code != 0 || record.State != "passed" {
				t.Fatalf("analysis-only content changed: code=%d error=%v", code, err)
			}
			wire, err := json.Marshal(record.JSONValue())
			if err != nil || strings.Contains(string(wire), synthetic) {
				t.Fatal("analysis-only content reached the report")
			}
		})
	}
}

func TestBuildRejectsWhitespaceOnlyReason(t *testing.T) {
	input := minimalCloseoutInput(closedFrontierMarkdown())
	input["inputDefinitions"].([]any)[0].(map[string]any)["reason"] = " \t "

	_, status, err := Build(input)
	if status != 1 || err == nil || !strings.Contains(err.Error(), "must be non-empty text") {
		t.Fatalf("Build() status=%d error=%v, want whitespace-only reason rejection", status, err)
	}
}

func TestBuildRejectsPassedClassificationForBlockedOwnerRow(t *testing.T) {
	markdown := strings.Join([]string{
		"### Production Readiness Roadmap",
		"| Status | ID | Owner scope | Completion condition |",
		"|---|---|---|---|",
		"| BLOCKED | PROD-01 | Alpha input | Alpha phrase |",
		"| DONE | PROD-09 | Closeout | Frontier closed Closure gates: |",
	}, "\n")
	input := minimalCloseoutInput(markdown)
	input["inputDefinitions"] = []any{
		map[string]any{
			"rowId":          "PROD-01",
			"expectedStatus": "BLOCKED",
			"classification": "passed",
			"evidenceClass":  "local_contract_gate",
			"reason":         "test input",
			"requiredText":   []any{"Alpha phrase"},
		},
	}

	record, status, err := Build(input)
	if err != nil {
		t.Fatalf("Build() error=%v", err)
	}
	if status == 0 || record.State != "failed" {
		t.Fatalf("Build() status=%d state=%s, want failed", status, record.State)
	}
	assertRuleMessageContains(t, record, "PROD-09.PROD-01.classification", "passed classification requires DONE owner status")
	// Declaration counters preserve the caller label, even when validation
	// rejects it. Only state and rule results carry the validation outcome.
	if record.Summary["passed"] != 1 || record.Summary["failed"] != 1 ||
		record.Diagnostics[2].Key != "passedRowIds" || !slices.Equal(record.Diagnostics[2].Value.([]any), []any{"PROD-01"}) {
		t.Fatalf("lost distinction between declaration and validation: %v %v", record.Summary, record.Diagnostics)
	}
}

func TestBuildAddsMandatoryBoundaryNonClaims(t *testing.T) {
	record, status, err := Build(minimalCloseoutInput(closedFrontierMarkdown()))
	if err != nil {
		t.Fatalf("Build() error=%v", err)
	}
	if status != 0 || record.State != "passed" {
		t.Fatalf("Build() status=%d state=%s, want passed", status, record.State)
	}
	if !recordNonClaimContains(record, "Readiness closeout reports do not execute gates, authenticate receipts, publish artifacts, approve merge, or prove deployment readiness.") {
		t.Fatalf("NonClaims missing command-owned boundary denial: %#v", record.NonClaims)
	}
}

func TestBuildRejectsBroadNegationAndFrontierOverclaim(t *testing.T) {
	commandcoverage.SemanticRoute(t, "proofkit.command_coverage.source_oracle.v1.048421647577729214004736192002007757083539948611403437630859589578986203239714")
	markdown := closedFrontierMarkdown(
		"Future authoring rows must not require separate owner proof before merge authority is established.",
	)
	input := minimalCloseoutInput(markdown)
	input["phraseRules"] = []any{frontierAuthorityPhraseRule()}
	input["negatedNonClaimPhrases"] = []any{"must not"}

	_, status, err := Build(input)
	if status != 1 || err == nil || !strings.Contains(err.Error(), "scoped non-claim predicate") {
		t.Fatalf("Build() broad negation status=%d error=%v", status, err)
	}

	input = minimalCloseoutInput(markdown)
	input["phraseRules"] = []any{frontierAuthorityPhraseRule()}
	input["negatedNonClaimPhrases"] = []any{"must not claim"}

	record, status, err := Build(input)
	if err != nil {
		t.Fatalf("Build() scoped negation error=%v", err)
	}
	if status == 0 || record.State != "failed" {
		t.Fatalf("Build() accepted frontier overclaim: status=%d record=%#v", status, record)
	}
	assertRuleMessageContains(t, record, "PROD-09.frontier.non_claims", "live authority claim")

	safeInput := minimalCloseoutInput(closedFrontierMarkdown(
		"Future authoring rows must not claim merge authority is established.",
	))
	safeInput["phraseRules"] = []any{frontierAuthorityPhraseRule()}
	safeInput["negatedNonClaimPhrases"] = []any{"must not claim"}

	record, status, err = Build(safeInput)
	if err != nil {
		t.Fatalf("Build() safe scoped non-claim error=%v", err)
	}
	if status != 0 || record.State != "passed" {
		t.Fatalf("Build() rejected safe scoped non-claim: status=%d record=%#v", status, record)
	}
}

func TestFrontierNegationBindsOnlyOneSubjectAndPredicate(t *testing.T) {
	for _, tc := range []struct {
		text string
		pass bool
	}{
		{"Future authoring rows must not claim merge authority is established.", true},
		{"Future authoring rows must not claim that merge authority\nis established.", true},
		{"Future authoring rows must not claim m&#101;rge authority is established.", true},
		{"We must not claim rollout, but future authoring rows prove merge authority is established.", false},
		{"We must not claim rollout\nbut future authoring rows prove merge authority is established.", false},
		{"Future authoring rows must not claim rollout but prove merge authority is established.", false},
		{"Future authoring rows prove merge authority is established, but must not claim rollout.", false},
		{"Future authoring rows prove merge authority\nis established.", false},
		{"Future authoring rows must not claim merge authority is established, but merge authority is established.", false},
		{"Future authoring rows must not claim merge authority is established and prove it is established.", false},
	} {
		t.Run(tc.text, func(t *testing.T) {
			input := minimalCloseoutInput(closedFrontierMarkdown("", tc.text))
			input["phraseRules"] = []any{frontierAuthorityPhraseRule()}
			input["negatedNonClaimPhrases"] = []any{"must not claim"}
			record, code, err := Build(input)
			if err != nil || (code == 0) != tc.pass || (record.State == "passed") != tc.pass {
				t.Fatalf("wrong scope: exit=%d err=%v state=%s", code, err, record.State)
			}
			if !tc.pass {
				assertRuleMessageContains(t, record, "PROD-09.frontier.non_claims", "live authority claim")
			}
		})
	}
}

func TestFrontierDenialCanNegateTheRulePredicateItself(t *testing.T) {
	rule := frontierAuthorityPhraseRule()
	rule["predicatePhrases"] = []any{"prove"}
	input := minimalCloseoutInput(closedFrontierMarkdown("", "Future authoring rows do not prove merge authority."))
	input["phraseRules"] = []any{rule}
	input["negatedNonClaimPhrases"] = []any{"do not prove merge authority"}
	report, code, err := Build(input)
	if err != nil || code != 0 || report.State != "passed" {
		t.Fatalf("valid denial rejected: exit=%d err=%v state=%s", code, err, report.State)
	}
}

func TestFrontierDenialIsCheckedForEachMatchedRule(t *testing.T) {
	input := minimalCloseoutInput(closedFrontierMarkdown("", "Future authoring rows must not claim merge authority is established."))
	first := frontierAuthorityPhraseRule()
	first["predicatePhrases"] = []any{}
	first["directClaimPhrases"] = []any{"merge authority is established"}
	input["phraseRules"] = []any{first}
	input["negatedNonClaimPhrases"] = []any{"must not claim"}
	if result, code, err := Build(input); err != nil || code != 0 || result.State != "passed" {
		t.Fatalf("direct claim denial not recognized: exit=%d err=%v state=%s", code, err, result.State)
	}
	second := frontierAuthorityPhraseRule()
	second["ruleId"] = "distinct.claim"
	second["subjectPhrases"] = []any{"authoring"}
	second["failureMessage"] = "unresolved scope"
	input["phraseRules"] = []any{first, second}
	result, code, err := Build(input)
	if err != nil || code != 1 || result.State != "failed" || result.Summary["failed"] != 1 {
		t.Fatalf("suppression crossed rule boundaries: exit=%d err=%v summary=%v", code, err, result.Summary)
	}
	assertRuleMessageContains(t, result, "PROD-09.frontier.non_claims", "unresolved scope")
}

func TestPhraseScanDecodesOneStrictCharacterReference(t *testing.T) {
	for _, item := range []struct {
		name       string
		text       string
		wantFailed bool
	}{
		{
			name:       "single semicolon entity",
			text:       "Future authoring rows require separate owner proof before m&#101;rge authority is established.",
			wantFailed: true,
		},
		{
			name:       "encoded structural delimiter remains text",
			text:       "Future authoring rows require separate owner proof before m&#101;rge&#124; authority is established.",
			wantFailed: true,
		},
		{
			name: "double encoded entity is decoded once",
			text: "Future authoring rows require separate owner proof before m&amp;#101;rge authority is established.",
		},
		{
			name: "missing semicolon is not admitted",
			text: "Future authoring rows require separate owner proof before m&#101rge authority is established.",
		},
	} {
		t.Run(item.name, func(t *testing.T) {
			input := minimalCloseoutInput(closedFrontierMarkdown(item.text))
			input["phraseRules"] = []any{frontierAuthorityPhraseRule()}
			input["negatedNonClaimPhrases"] = []any{"must not claim"}
			record, status, err := Build(input)
			if err != nil {
				t.Fatalf("Build() error=%v", err)
			}
			if item.wantFailed {
				if status != 1 || record.State != "failed" {
					t.Fatalf("Build() status=%d state=%s, want failed", status, record.State)
				}
				assertRuleMessageContains(t, record, "PROD-09.frontier.non_claims", "live authority claim")
				return
			}
			if status != 0 || record.State != "passed" {
				t.Fatalf("Build() status=%d state=%s, want passed", status, record.State)
			}
		})
	}
}

func TestBuildRejectsScopeFreeNegatedNonClaimPhrases(t *testing.T) {
	for _, phrase := range []string{
		"must not", "do not", "does not", "not", "no", "non claim", "later row", "is blocked",
		"blocked on later rows", "blocked until later row", "remains blocked on later rows",
		"not only claim", "not only prove", "does not only claim", "claims no", "not only cl&#97;im",
		"must not claim rollout but prove deployment", "remain blocked on rollout and prove deployment",
	} {
		t.Run(phrase, func(t *testing.T) {
			input := minimalCloseoutInput(closedFrontierMarkdown())
			input["negatedNonClaimPhrases"] = []any{phrase}

			_, status, err := Build(input)
			if status != 1 || err == nil || !strings.Contains(err.Error(), "scoped non-claim predicate") {
				t.Fatalf("Build() broad phrase %q status=%d error=%v", phrase, status, err)
			}
		})
	}
}

func TestBuildAdmitsConcreteBlockedScopeNonClaimPhrase(t *testing.T) {
	input := minimalCloseoutInput(closedFrontierMarkdown(
		"Future authoring rows remain blocked on public-source tag release.",
	))
	rule := frontierAuthorityPhraseRule()
	rule["predicatePhrases"] = []any{"blocked"}
	rule["evidencePhrases"] = []any{"public source tag release"}
	input["phraseRules"] = []any{rule}
	input["negatedNonClaimPhrases"] = []any{"remain blocked on public source tag release"}

	record, status, err := Build(input)
	if err != nil {
		t.Fatalf("Build() concrete blocked scope error=%v", err)
	}
	if status != 0 || record.State != "passed" {
		t.Fatalf("Build() rejected concrete blocked scope: status=%d record=%#v", status, record)
	}
	input["negatedNonClaimPhrases"] = []any{}
	record, status, err = Build(input)
	if err != nil || status != 1 || record.State != "failed" {
		t.Fatalf("control without blocked-scope declaration: status=%d err=%v record=%#v", status, err, record)
	}
}

func minimalCloseoutInput(markdown string) map[string]any {
	return map[string]any{
		"schemaVersion": json.Number("1"),
		"markdownText":  markdown,
		"reportId":      "PROD-09.closeout",
		"exactCommand":  "proofkit readiness closeout",
		"runIdentity":   "test_run",
		"environmentPreconditions": []any{
			"local",
		},
		"readinessSections": []any{
			"Production Readiness Roadmap",
		},
		"readinessRowPrefixes": []any{
			"PROD-",
		},
		"inputDefinitions": []any{
			map[string]any{
				"rowId":          "PROD-01",
				"expectedStatus": "DONE",
				"classification": "passed",
				"evidenceClass":  "local_contract_gate",
				"reason":         "test input",
				"requiredText": []any{
					"Alpha phrase",
				},
			},
		},
		"frontier": map[string]any{
			"rowId":        "PROD-09",
			"openStatus":   "NEXT",
			"closedStatus": "DONE",
			"openRequiredText": []any{
				"Frontier open",
			},
			"closedRequiredText": []any{
				"Frontier closed",
			},
			"closedRowRequiredText": []any{
				"Closure gates:",
			},
		},
		"phraseRules":            []any{},
		"negatedNonClaimPhrases": []any{},
		"nonClaims": []any{
			"test non-claim",
		},
	}
}

func closedFrontierMarkdown(extraLines ...string) string {
	lines := []string{
		"### Production Readiness Roadmap",
		"| Status | ID | Owner scope | Completion condition |",
		"|---|---|---|---|",
		"| DONE | PROD-01 | Alpha input | Alpha phrase |",
		"| DONE | PROD-09 | Closeout | Frontier closed Closure gates: |",
	}
	lines = append(lines, extraLines...)
	return strings.Join(lines, "\n")
}

func TestBuildPreservesPolicyRowsWithOptionalTableEdges(t *testing.T) {
	for _, leading := range []string{"", "| "} {
		for _, trailing := range []string{"", " |"} {
			t.Run(leading+"row"+trailing, func(t *testing.T) {
				row := leading + "NEXT | PROD-77 | Pending review | Still open" + trailing
				record, code, err := Build(minimalCloseoutInput(closedFrontierMarkdown(row)))
				if err != nil || code != 1 || record.State != "failed" {
					t.Fatalf("open row disappeared: exit=%d state=%s err=%v", code, record.State, err)
				}
				closed := strings.Join([]string{
					"### Production Readiness Roadmap",
					leading + "Status | ID | Owner scope | Completion condition" + trailing,
					leading + "--- | --- | --- | ---" + trailing,
					leading + "DONE | PROD-01 | Alpha input | Alpha phrase" + trailing,
					leading + "DONE | PROD-09 | Closeout | Frontier closed Closure gates:" + trailing,
				}, "\n")
				record, code, err = Build(minimalCloseoutInput(closed))
				if err != nil || code != 0 || record.State != "passed" {
					t.Fatalf("closed rows refused: exit=%d state=%s err=%v", code, record.State, err)
				}
				record, code, err = Build(minimalCloseoutInput(closed + "\n" + leading + "DONE | PROD-01 | Duplicate | Alpha phrase" + trailing))
				if err != nil || code != 1 || record.State != "failed" {
					t.Fatalf("duplicate row disappeared: exit=%d state=%s err=%v", code, record.State, err)
				}
			})
		}
	}
}

func TestBuildKeepsReadinessRowsWithEmptyDescriptionCells(t *testing.T) {
	for _, row := range []string{"NEXT | PROD-77", "| NEXT | PROD-77 |", "| NEXT | PROD-77 | Pending review |"} {
		record, code, err := Build(minimalCloseoutInput(closedFrontierMarkdown(row)))
		if err != nil || code != 1 || record.State != "failed" {
			t.Fatalf("incomplete policy row disappeared: exit=%d state=%s err=%v", code, record.State, err)
		}
	}
}

func frontierAuthorityPhraseRule() map[string]any {
	return map[string]any{
		"ruleId":             "live-authority-claim",
		"subjectPhrases":     []any{"future authoring rows"},
		"evidencePhrases":    []any{"merge authority"},
		"predicatePhrases":   []any{"established"},
		"directClaimPhrases": []any{},
		"failureMessage":     "live authority claim",
	}
}

func assertRuleMessageContains(t *testing.T, record report.Record, ruleID string, messagePart string) {
	t.Helper()
	for _, rule := range record.RuleResults {
		if rule.RuleID == ruleID && strings.Contains(rule.Message, messagePart) {
			return
		}
	}
	t.Fatalf("missing %s rule message containing %q: %#v", ruleID, messagePart, record.RuleResults)
}

func recordNonClaimContains(record report.Record, want string) bool {
	for _, value := range record.NonClaims {
		if text, ok := value.(string); ok && text == want {
			return true
		}
	}
	return false
}
