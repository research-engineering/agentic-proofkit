package requirementcoverageview

import (
	"reflect"
	"strings"
	"testing"

	"github.com/research-engineering/agentic-proofkit/internal/command/requirementbinding"
)

func TestCoverageFilterSeparatesUnspecifiedEvidenceFromAll(t *testing.T) {
	input := validCoverageInput(t).(map[string]any)
	group := coverageSourceGroup(input["requirementSource"].(map[string]any))
	members := group["members"].([]any)
	second := cloneCoverageJSONValue(members[0]).(map[string]any)
	second["requirementId"] = "REQ-PROOFKIT-COVERAGE-002"
	second["fields"].(map[string]any)["claimLevel"] = "advisory"
	group["members"] = append(members, second)
	document, exit, err := BuildHTML(input)
	if err != nil || exit != 0 {
		t.Fatalf("mixed coverage: %v exit=%d", err, exit)
	}
	_, tail, _ := strings.Cut(document, `<select id="proofkit-filter-evidence-class"`)
	options, _, _ := strings.Cut(tail, "</select>")
	if strings.Count(options, `value=""`) != 1 || !strings.Contains(options, `<option value="">All</option>`) {
		t.Fatal("only All may have an empty filter value")
	}
	for _, class := range []string{"Unspecified", "declared_semantic_falsifier_route"} {
		if !strings.Contains(options, `<option value="`+class+`">`+class+`</option>`) ||
			strings.Count(document, `data-filter-evidence-class="[&#34;`+class+`&#34;]"`) != 2 {
			t.Errorf("class %q must have a named option, one card and one row", class)
		}
	}
	if !strings.Contains(document, "<summary>Report warnings</summary>") || !strings.Contains(document, "missing_proof_binding_route:REQ-PROOFKIT-COVERAGE-002") {
		t.Fatal("the advisory warning is missing from the report")
	}
}

func TestCoverageHTMLKeepsReportDiagnosticsAndTestBoundariesScoped(t *testing.T) {
	input := validCoverageInput(t)
	entry := inventoryEntry(input)
	entry["witnessRefs"] = []any{"proofkit.coverage.unknown", "proofkit.coverage.witness"}
	entry["nonClaims"] = []any{"This test excludes <print> mode."}
	document, exit, err := BuildHTML(input)
	if err != nil || exit != 1 {
		t.Fatalf("unknown witness: %v exit=%d", err, exit)
	}
	report, cards, _ := strings.Cut(document, "<article ")
	const diagnostic = "unknown_command_or_witness_ref:test.coverage.semantic:proofkit.coverage.unknown"
	if !strings.Contains(report, "<summary>Report failures</summary>") || !strings.Contains(report, diagnostic) || strings.Contains(cards, diagnostic) {
		t.Fatal("report failure is missing or attributed to a requirement")
	}
	_, testSection, _ := strings.Cut(cards, "<h3>test.coverage.semantic</h3>")
	fields, _, _ := strings.Cut(testSection, "</section>")
	const boundary = "This test excludes &lt;print&gt; mode."
	if strings.Count(document, boundary) != 1 || !strings.Contains(fields, "<dt>Oracle</dt>") || !strings.Contains(fields, boundary) {
		t.Fatal("test boundary must accompany its oracle exactly once")
	}
}

func TestCoverageProofStateMatchesProjectionMode(t *testing.T) {
	for _, mode := range []string{"compact", "sparse"} {
		input := relationParityInput(t, mode)
		md, code, err := BuildMarkdown(input)
		if err != nil || code != 0 {
			t.Fatalf("%s Markdown: %v exit=%d", mode, err, code)
		}
		document, code, err := BuildHTML(input)
		if err != nil || code != 0 {
			t.Fatalf("%s HTML: %v exit=%d", mode, err, code)
		}
		if strings.Contains(md, "- Proof state:") != (mode != "compact") ||
			strings.Contains(document, "<dt>Proof state</dt>") != (mode != "compact") {
			t.Errorf("%s proof state must be shown only when projected", mode)
		}
	}
}

func TestStructuredRenderingsDoNotInferAbsentBindingSelectors(t *testing.T) {
	baseline, exit, err := BuildJSON(validCoverageInput(t), Options{})
	if err != nil || exit != 0 {
		t.Fatalf("baseline JSON: %v exit=%d", err, exit)
	}
	input := validCoverageInput(t).(map[string]any)
	binding := input["requirementProofBinding"].(map[string]any)
	selectors := []any{map[string]any{
		"command":  "go test ./internal/command/requirementcoverageview -run TestCoverage",
		"selector": "TestCoverage",
	}}
	binding["bindings"].([]any)[0].(map[string]any)["witnessSelectors"] = selectors
	graph, exit, err := requirementbinding.BuildEvidenceGraph(binding)
	if err != nil || exit != 0 {
		t.Fatalf("binding owner: %v exit=%d", err, exit)
	}
	scenarios := graph.(map[string]any)["requirements"].([]any)[0].(map[string]any)["scenarios"].([]any)
	if !reflect.DeepEqual(scenarios[0].(map[string]any)["witnessSelectors"], selectors) {
		t.Fatal("binding fixture must retain its nonempty selectors")
	}
	view, exit, err := BuildJSON(input, Options{})
	if err != nil || exit != 0 {
		t.Fatalf("JSON: %v exit=%d", err, exit)
	}
	if !reflect.DeepEqual(view, baseline) {
		t.Fatal("unprojected binding selectors changed the exact coverage JSON")
	}
	if _, err := AdmitOutput(view); err != nil {
		t.Fatalf("JSON re-admission: %v", err)
	}
	md, exit, err := BuildMarkdown(input)
	if err != nil || exit != 0 {
		t.Fatalf("Markdown: %v exit=%d", err, exit)
	}
	document, exit, err := BuildHTML(input)
	if err != nil || exit != 0 {
		t.Fatalf("HTML: %v exit=%d", err, exit)
	}
	for _, output := range []struct {
		name, text, falseAbsence string
		retained                 []string
	}{
		{"Markdown", md, "- Witness selectors: none", []string{"test.coverage.semantic", "proofkit.coverage.witness"}},
		{"HTML", document, "<dt>Witness selectors</dt><dd>none</dd>", []string{"test.coverage.semantic", "proofkit.coverage.scenario", "TestCoverage"}},
	} {
		if strings.Contains(output.text, output.falseAbsence) {
			t.Errorf("%s infers absent selectors from an unprojected field", output.name)
		}
		for _, retained := range output.retained {
			if !strings.Contains(output.text, retained) {
				t.Errorf("%s lost retained test, scenario or inventory selector %s", output.name, retained)
			}
		}
	}
}
