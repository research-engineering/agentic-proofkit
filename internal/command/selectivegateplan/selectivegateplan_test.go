package selectivegateplan

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/research-engineering/agentic-proofkit/internal/kernel/proofvocab"
	"github.com/research-engineering/agentic-proofkit/internal/testsupport/commandcoverage"
)

func TestBuildRejectsUnknownRootPolicyFields(t *testing.T) {
	input := validPlanInput()
	input["skipSecretScan"] = true

	_, _, err := Build(input)
	if err == nil || !strings.Contains(err.Error(), "unsupported field") {
		t.Fatalf("Build() error = %v, want unsupported field rejection", err)
	}
}

func TestBuildRejectsUnknownNestedPolicyFields(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(map[string]any)
	}{
		{
			name: "scan obligation",
			mutate: func(input map[string]any) {
				input["scanObligation"].(map[string]any)["skipOnFork"] = true
			},
		},
		{
			name: "generated artifact rule",
			mutate: func(input map[string]any) {
				input["generatedArtifactRules"] = []any{map[string]any{
					"command":               "agentic-proofkit generated-artifact-freshness",
					"generator":             "scripts/generate.go",
					"path":                  "docs/generated.md",
					"sourceOfTruthPatterns": []any{"docs/specs/**/*.json"},
					"skipFreshness":         true,
				}}
			},
		},
		{
			name: "unknown edge",
			mutate: func(input map[string]any) {
				edge := unknownEdgeInput("edge.dynamic", "dynamic_or_unknown")
				edge["silentFallback"] = true
				input["unknownEdges"] = []any{edge}
			},
		},
	}

	for _, item := range cases {
		t.Run(item.name, func(t *testing.T) {
			input := validPlanInput()
			item.mutate(input)
			_, _, err := Build(input)
			if err == nil || !strings.Contains(err.Error(), "unsupported field") {
				t.Fatalf("Build() error=%v, want unsupported field rejection", err)
			}
		})
	}
}

func TestBuildRejectsDuplicateChangedPaths(t *testing.T) {
	input := validPlanInput()
	input["changedPaths"] = []any{"src/app.ts", "src/app.ts"}

	_, _, err := Build(input)
	if err == nil || err.Error() != "selective gate changedPaths must be sorted and unique" {
		t.Fatalf("Build() error = %v, want duplicate changedPaths refusal", err)
	}
}

func TestBuildAcceptsMinimalExplicitPlanInput(t *testing.T) {
	output, _, err := Build(validPlanInput())
	if err != nil {
		t.Fatalf("Build() error = %v", err)
	}
	if !stringArrayContains(output["nonClaims"], "Selective gate plans do not execute commands, authenticate receipts, approve merge, or prove proof freshness.") {
		t.Fatalf("nonClaims missing command-owned boundary denial: %#v", output["nonClaims"])
	}
}

func TestBuildRetainsCommandsTriggeredByUnicodePaths(t *testing.T) {
	input := validPlanInput()
	input["changedPaths"] = []any{"docs/\u00e9clair.md"}
	input["pathTriggeredCommands"] = []any{map[string]any{
		"command":      planCommand("docs.check", "npm run docs-check", "docs_changed"),
		"pathPatterns": []any{"docs/\u00e9*"},
	}}
	output, exitCode, err := Build(input)
	if err != nil || exitCode != 0 {
		t.Fatalf("Build() exit=%d error=%v", exitCode, err)
	}
	if !commandIDExists(output["requiredCommands"], "docs.check") {
		t.Fatalf("Unicode path dropped a required command: %#v", output["requiredCommands"])
	}
}

func TestArtifactIntegritySkipRequiresNoApplicablePaths(t *testing.T) {
	for _, tc := range []struct {
		path    string
		skipped bool
		exit    int
	}{
		{"data/first.zip", false, 1},
		{"published/second.zip", false, 0},
		{"data/readme.md", true, 0},
		{"private/third.zip", true, 0},
	} {
		t.Run(tc.path, func(t *testing.T) {
			input := validPlanInput()
			input["archiveOrBinaryPathPatterns"] = []any{"**/*.zip"}
			input["privatePathPrefixes"] = []any{"private/"}
			input["changedPaths"] = []any{tc.path}
			input["artifactIntegrityPolicies"] = []any{map[string]any{
				"pathPattern": "published/*.zip", "command": "npm run verify", "policy": "archive.hash",
			}}
			plan, code, err := Build(input)
			if err != nil || code != tc.exit {
				t.Fatalf("plan: %d, %v", code, err)
			}
			if skipped := commandIDExists(plan["skippedGates"], "artifact-integrity"); skipped != tc.skipped {
				t.Fatalf("contradictory skip: %v, failures: %v", plan["skippedGates"], plan["failures"])
			}
			if code != 0 && !stringArrayContains(plan["failures"], "changed archive or binary path has no artifact integrity policy: "+tc.path) {
				t.Fatalf("missing policy failure: %v", plan["failures"])
			}
		})
	}
}

func TestPrivatePrefixDoesNotExcludeADifferentDirectory(t *testing.T) {
	input := validPlanInput()
	input["changedPaths"] = []any{" docs/a.zip", "docs/a.zip"}
	input["privatePathPrefixes"] = []any{" docs/"}
	input["archiveOrBinaryPathPatterns"] = []any{"**/*.zip"}
	input["artifactIntegrityPolicies"] = []any{map[string]any{
		"pathPattern": "docs/*.zip", "command": "npm run verify", "policy": "archive.hash",
	}}
	plan, code, err := Build(input)
	if err != nil || code != 0 {
		t.Fatalf("private prefix changed the wrong directory: %v %v", plan, err)
	}
	projection, err := AdmitEvidencePlan(jsonRoundTrip(t, plan))
	if err != nil {
		t.Fatal(err)
	}
	checks := projection.Raw["artifactIntegrity"].([]any)
	prefixes := projection.Raw["privatePathExclusions"].(map[string]any)["pathPrefixes"].([]any)
	if len(checks) != 1 || checks[0].(map[string]any)["path"] != "docs/a.zip" || len(prefixes) != 1 || prefixes[0] != " docs/" {
		t.Fatalf("archive paths changed: checks=%v prefixes=%v", checks, prefixes)
	}
}

func TestFailedPlanEnvelopeRequiresRepairBeforeVerification(t *testing.T) {
	for _, wide := range []bool{false, true} {
		input := validPlanInput()
		paths := []any{"tests/unbound.go"}
		if wide {
			for i := range contextLimit {
				paths = append(paths, "src/"+string(rune('a'+i)))
			}
		}
		input["changedPaths"], input["proofLikePathPatterns"] = paths, []any{"tests/**"}
		plan, code, err := Build(input)
		if err != nil || code != 1 {
			t.Fatalf("unbound proof-like path: exit=%d err=%v", code, err)
		}
		packet := AgentEnvelope(plan)
		bounds, cost := packet["bounds"].(map[string]any), packet["costContract"].(map[string]any)
		verify := packet["actionPlan"].([]any)[1].(map[string]any)
		if cost["stopReason"] != "blocked_precondition" || cost["escalation"] != bounds["escalation"] ||
			!strings.Contains(bounds["escalation"].(string), "Repair") || len(verify["commandIds"].([]any)) != 0 ||
			!strings.Contains(verify["instruction"].(string), "Repair") {
			t.Fatalf("failed plan gave positive guidance: bounds=%v cost=%v verify=%v", bounds, cost, verify)
		}
	}
	plan, code, err := Build(validPlanInput())
	if err != nil || code != 0 {
		t.Fatal("invalid positive control")
	}
	verify := AgentEnvelope(plan)["actionPlan"].([]any)[1].(map[string]any)
	if len(verify["commandIds"].([]any)) == 0 || !strings.Contains(verify["instruction"].(string), "Run the listed") {
		t.Fatalf("successful plan lost verification guidance: %v", verify)
	}
}

func TestPlanEnvelopeDoesNotPromiseSufficiencyAfterIdentityPruning(t *testing.T) {
	input := validPlanInput()
	input["baseCommands"] = []any{planCommand("secret-scan", "go test ./other", "other")}
	plan, code, err := Build(input)
	if err != nil || code != 0 {
		t.Fatalf("plan must retain two distinct command tuples: %v %v", plan, err)
	}
	packet := AgentEnvelope(plan)
	bounds := packet["bounds"].(map[string]any)
	cost := packet["costContract"].(map[string]any)
	if len(packet["commands"].([]any)) != 0 || bounds["truncated"] != true ||
		cost["stopReason"] != "wide_or_full_gate_required" || cost["escalation"] != bounds["escalation"] ||
		!strings.Contains(bounds["escalation"].(string), "complete source plan") {
		t.Fatalf("missing escalation after ambiguous command identities: %v %v", bounds, cost)
	}
}

func TestBuildEmitsOwnerMarkedScanObligation(t *testing.T) {
	input := validPlanInput()
	input["scanObligation"] = map[string]any{
		"command":          "agentic-proofkit text-policy --input artifacts/text-policy.json",
		"commandId":        "text-policy",
		"commandOwnership": "proofkit_text_policy",
		"mode":             "diff-scoped",
		"reason":           "text_policy",
		"required":         true,
	}
	output, exitCode, err := Build(input)
	if err != nil {
		t.Fatalf("Build() error = %v", err)
	}
	if exitCode != 0 || output["planState"] != "ok" {
		t.Fatalf("Build() exitCode=%d planState=%v, want ok", exitCode, output["planState"])
	}
	projection, err := AdmitEvidencePlan(jsonRoundTrip(t, output))
	if err != nil {
		t.Fatalf("AdmitEvidencePlan() error = %v", err)
	}
	scan := projection.Raw["scanObligation"].(map[string]any)
	if scan["commandId"] != "text-policy" || scan["commandOwnership"] != "proofkit_text_policy" || scan["reason"] != "text_policy" {
		t.Fatalf("scanObligation lost ownership semantics: %#v", scan)
	}
	if !commandOwnershipExists(projection.RequiredCommands, "text-policy", "proofkit_text_policy") {
		t.Fatalf("requiredCommands missing text-policy ownership: %#v", projection.RequiredCommands)
	}
}

func TestBuildEmitsProofkitSecretScanObligation(t *testing.T) {
	input := validPlanInput()
	input["scanObligation"] = map[string]any{
		"command":          "agentic-proofkit secret-scan --input artifacts/secret-scan.json",
		"commandId":        "secret-scan",
		"commandOwnership": "proofkit_secret_scan",
		"mode":             "diff-scoped",
		"reason":           "secret_scan",
		"required":         true,
	}
	output, exitCode, err := Build(input)
	if err != nil {
		t.Fatalf("Build() error = %v", err)
	}
	if exitCode != 0 || output["planState"] != "ok" {
		t.Fatalf("Build() exitCode=%d planState=%v, want ok", exitCode, output["planState"])
	}
	projection, err := AdmitEvidencePlan(jsonRoundTrip(t, output))
	if err != nil {
		t.Fatalf("AdmitEvidencePlan() error = %v", err)
	}
	scan := projection.Raw["scanObligation"].(map[string]any)
	if scan["commandId"] != "secret-scan" || scan["commandOwnership"] != "proofkit_secret_scan" || scan["reason"] != "secret_scan" {
		t.Fatalf("scanObligation lost secret scan ownership semantics: %#v", scan)
	}
}

func TestBuildRejectsLegacySecretScanAlias(t *testing.T) {
	input := validPlanInput()
	input["secretScan"] = map[string]any{"command": "agentic-proofkit secret-scan", "mode": "diff-scoped", "required": true}
	_, _, err := Build(input)
	if err == nil || !strings.Contains(err.Error(), "unsupported field") {
		t.Fatalf("Build() error=%v, want legacy secretScan rejection", err)
	}
}

func TestBuildRejectsImpossibleScanObligationRelation(t *testing.T) {
	input := validPlanInput()
	input["scanObligation"] = map[string]any{
		"command":          "agentic-proofkit secret-scan --input artifacts/secret-scan.json",
		"commandId":        "secret-scan",
		"commandOwnership": "proofkit_text_policy",
		"mode":             "diff-scoped",
		"reason":           "text_policy",
		"required":         true,
	}
	_, _, err := Build(input)
	if err == nil || !strings.Contains(err.Error(), "proofkit_text_policy requires commandId text-policy") {
		t.Fatalf("Build() error=%v, want impossible scan relation rejection", err)
	}
}

func jsonRoundTrip(t *testing.T, value any) map[string]any {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal JSON round trip: %v", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.UseNumber()
	var decoded map[string]any
	if err := decoder.Decode(&decoded); err != nil {
		t.Fatalf("decode JSON round trip: %v", err)
	}
	return decoded
}

func TestBuildRejectsDisplayOnlyCommandShellControlTokens(t *testing.T) {
	input := validPlanInput()
	input["baseCommands"] = []any{planCommand("proofkit.base", "npm run check && curl example.test", "base")}
	_, _, err := Build(input)
	if err == nil || !strings.Contains(err.Error(), "display-only command text") {
		t.Fatalf("Build() error = %v, want display-only command rejection", err)
	}
}

func TestBuildFailsClosedForUncoveredUnknownEdge(t *testing.T) {
	commandcoverage.SemanticRoute(t, "proofkit.command_coverage.source_oracle.v1.021216979417723937319190282666772611980004038696116294692928111604113772494057")
	input := validPlanInput()
	input["unknownEdges"] = []any{unknownEdgeInput("edge.dynamic", "dynamic_or_unknown")}

	output, exitCode, err := Build(input)
	if err != nil {
		t.Fatalf("Build() error = %v", err)
	}
	if exitCode != 1 || output["planState"] != "fail_closed" {
		t.Fatalf("Build() exitCode=%d planState=%v, want fail_closed", exitCode, output["planState"])
	}
	if !stringArrayContains(output["failures"], "unknown selective planner edge lacks declared fallback coverage: edge.dynamic (dynamic_or_unknown)") {
		t.Fatalf("failures do not include unknown-edge coverage failure: %#v", output["failures"])
	}
	edges := output["unknownEdges"].([]any)
	edge := edges[0].(map[string]any)
	if edge["coverageState"] != "uncovered" {
		t.Fatalf("coverageState=%v want uncovered", edge["coverageState"])
	}
}

func TestBuildUsesDeclaredFallbackForCoveredUnknownEdge(t *testing.T) {
	input := validPlanInput()
	input["unknownEdges"] = []any{unknownEdgeInput("edge.dynamic", "dynamic_or_unknown")}
	input["fallbackCoverage"] = []any{
		map[string]any{
			"command":     planCommand("full.workspace", "npm run check", "full_workspace"),
			"edgeClasses": []any{"dynamic_or_unknown"},
			"reason":      "Full workspace gate covers dynamic edges.",
		},
	}

	output, exitCode, err := Build(input)
	if err != nil {
		t.Fatalf("Build() error = %v", err)
	}
	if exitCode != 0 || output["planState"] != "ok" {
		t.Fatalf("Build() exitCode=%d planState=%v, want ok", exitCode, output["planState"])
	}
	if !commandIDExists(output["requiredCommands"], "full.workspace") {
		t.Fatalf("requiredCommands missing fallback command: %#v", output["requiredCommands"])
	}
	edges := output["unknownEdges"].([]any)
	edge := edges[0].(map[string]any)
	if edge["coverageState"] != "covered_by_declared_fallback" {
		t.Fatalf("coverageState=%v want covered_by_declared_fallback", edge["coverageState"])
	}
	if !stringArrayContains(edge["fallbackCommandIds"], "full.workspace") {
		t.Fatalf("fallbackCommandIds missing full.workspace: %#v", edge["fallbackCommandIds"])
	}
}

func TestBuildRejectsInvalidFallbackCoverage(t *testing.T) {
	cases := []struct {
		name     string
		coverage []any
		want     string
	}{
		{
			name: "empty edge classes",
			coverage: []any{map[string]any{
				"command":     planCommand("full.workspace", "npm run check", "full_workspace"),
				"edgeClasses": []any{},
				"reason":      "Full workspace gate covers dynamic edges.",
			}},
			want: "fallbackCoverage edgeClasses must not be empty",
		},
		{
			name: "unknown edge class",
			coverage: []any{map[string]any{
				"command":     planCommand("full.workspace", "npm run check", "full_workspace"),
				"edgeClasses": []any{"unknown_edge_class"},
				"reason":      "Full workspace gate covers dynamic edges.",
			}},
			want: "full.workspace fallbackCoverage edgeClasses must be one of",
		},
		{
			name: "duplicate command id",
			coverage: []any{
				map[string]any{"command": planCommand("full.workspace", "npm run check", "full_workspace"), "edgeClasses": []any{"dynamic_or_unknown"}, "reason": "First."},
				map[string]any{"command": planCommand("full.workspace", "npm run test", "full_workspace"), "edgeClasses": []any{"generated_source"}, "reason": "Second."},
			},
			want: "fallbackCoverage command id must be unique",
		},
	}
	for _, item := range cases {
		t.Run(item.name, func(t *testing.T) {
			input := validPlanInput()
			input["fallbackCoverage"] = item.coverage
			_, exitCode, err := Build(input)
			if exitCode != 1 || err == nil || !strings.Contains(err.Error(), item.want) {
				t.Fatalf("Build() exitCode=%d error=%v, want %q", exitCode, err, item.want)
			}
		})
	}
}

func TestBuildRejectsUnknownEdgeClass(t *testing.T) {
	input := validPlanInput()
	input["unknownEdges"] = []any{unknownEdgeInput("edge.unknown", "unknown_edge_class")}

	_, _, err := Build(input)
	if err == nil || !strings.Contains(err.Error(), "selective gate unknown edge edge.unknown edgeClass must be one of") {
		t.Fatalf("Build() error=%v, want unknown edge-class rejection", err)
	}
}

func TestBuildAdmitsEveryProofVocabularySelectiveEdgeClass(t *testing.T) {
	for _, class := range proofvocab.SelectiveEdgeClasses() {
		t.Run(class, func(t *testing.T) {
			input := validPlanInput()
			input["unknownEdges"] = []any{unknownEdgeInput("edge."+class, class)}
			input["fallbackCoverage"] = []any{
				map[string]any{
					"command":     planCommand("full.workspace", "npm run check", "full_workspace"),
					"edgeClasses": []any{class},
					"reason":      "Full workspace gate covers this unknown edge class.",
				},
			}

			_, _, err := Build(input)
			if err != nil {
				t.Fatalf("Build() rejected owner selective edge class %q: %v", class, err)
			}
		})
	}
}

func validPlanInput() map[string]any {
	return map[string]any{
		"schemaVersion":               json.Number("1"),
		"archiveOrBinaryPathPatterns": []any{},
		"artifactIntegrityPolicies":   []any{},
		"baseCommands":                []any{planCommand("proofkit.base", "npm run check", "base")},
		"changedPaths":                []any{},
		"dependencyFreshness":         map[string]any{"command": "npm install --package-lock-only", "paths": []any{}},
		"fallbackCoverage":            []any{},
		"generatedArtifactRules":      []any{},
		"ignoredProofLikePaths":       []any{},
		"nonClaims":                   []any{"Selective gate plan test input does not claim command execution."},
		"packageCommands":             []any{},
		"pathTriggeredCommands":       []any{},
		"preexistingFailures":         []any{},
		"privatePathPrefixes":         []any{},
		"proofLikePathPatterns":       []any{},
		"publicApi":                   map[string]any{"command": "agentic-proofkit public-api", "touched": false},
		"requirementImpact":           map[string]any{"command": "agentic-proofkit requirement-bindings", "touched": false},
		"scanObligation":              map[string]any{"command": "agentic-proofkit secret-scan --input artifacts/secret-scan.json", "commandId": "secret-scan", "commandOwnership": "proofkit_secret_scan", "mode": "diff-scoped", "reason": "secret_scan", "required": true},
		"touchedRequirementWitnesses": []any{},
		"unknownEdges":                []any{},
	}
}

func planCommand(id string, command string, reason string) map[string]any {
	return map[string]any{"id": id, "command": command, "reason": reason}
}

func unknownEdgeInput(id string, class string) map[string]any {
	return map[string]any{"edgeClass": class, "edgeId": id, "path": "src/app.ts", "reason": "Caller reports unresolved planner edge."}
}

func commandIDExists(raw any, id string) bool {
	values, ok := raw.([]any)
	if !ok {
		return false
	}
	for _, value := range values {
		record, ok := value.(map[string]any)
		if ok && record["id"] == id {
			return true
		}
	}
	return false
}

func commandOwnershipExists(values []map[string]any, id string, ownership string) bool {
	for _, value := range values {
		if value["id"] == id && value["commandOwnership"] == ownership {
			return true
		}
	}
	return false
}

func stringArrayContains(raw any, needle string) bool {
	values, ok := raw.([]any)
	if !ok {
		return false
	}
	for _, value := range values {
		if value == needle {
			return true
		}
	}
	return false
}
