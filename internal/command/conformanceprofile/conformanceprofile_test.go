package conformanceprofile

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/research-engineering/agentic-proofkit/internal/kernel/compactproofcontract"
	"github.com/research-engineering/agentic-proofkit/internal/kernel/report"
	"github.com/research-engineering/agentic-proofkit/internal/testsupport/commandcoverage"
)

func TestBuildProfileResolvesRequiredSurfaceAndRejectsMissingSurface(t *testing.T) {
	commandcoverage.SemanticRoute(t, "proofkit.command_coverage.source_oracle.v1.017521924525350696937249995164410482366782574304425862200993353758269414126866")
	result, err := BuildProfile(validConformanceProfileInput(), "local")
	if err != nil {
		t.Fatalf("BuildProfile() error=%v", err)
	}
	if result.ExitCode != 0 || result.Report.State != "passed" || result.ProfileReport.ProfileResolutionState != "resolved" {
		t.Fatalf("BuildProfile() exit=%d state=%s profileState=%s", result.ExitCode, result.Report.State, result.ProfileReport.ProfileResolutionState)
	}
	if result.ProfileReport.BindingCount != 1 || result.ProfileReport.RequirementCount != 1 || result.ProfileReport.WitnessMappingCount != 2 {
		t.Fatalf("profile counts=%#v, want one binding, one requirement, and two witness routes", result.ProfileReport)
	}

	input := validConformanceProfileInput()
	manifestProfile := input["manifest"].(map[string]any)["profiles"].([]any)[0].(map[string]any)
	manifestProfile["requiredSurfaceIds"] = []any{"surface.missing"}
	result, err = BuildProfile(input, "local")
	if err != nil {
		t.Fatalf("BuildProfile() missing surface error=%v", err)
	}
	if result.ExitCode == 0 || result.Report.State != "failed" {
		t.Fatalf("BuildProfile() accepted missing surface: exit=%d report=%#v", result.ExitCode, result.Report)
	}
	if !strings.Contains(strings.Join(result.ProfileReport.Failures, "\n"), "surface.missing") {
		t.Fatalf("failures=%#v, want missing surface", result.ProfileReport.Failures)
	}
}

func TestBuildProfileEnforcesSelectedSurfaceRequiredEnvironments(t *testing.T) {
	for _, test := range []struct {
		name, policy, want string
		allowRemote        bool
		optionalUnbound    bool
		optionalBound      bool
		failOnUnused       bool
	}{
		{name: "unallowed", policy: "allow_preconditioned", want: "requires unallowed environment remote-ci"},
		{name: "non-local", policy: "local_only", allowRemote: true, want: "requiring non-local environment remote-ci"},
		{name: "admitted remote", policy: "allow_preconditioned", allowRemote: true},
		{name: "unselected optional", policy: "local_only", optionalUnbound: true},
		{name: "selected optional", policy: "allow_preconditioned", optionalBound: true, want: "surface surface.remote requires unallowed environment remote-ci"},
		{name: "declarations are not used witness environments", policy: "allow_preconditioned", allowRemote: true, failOnUnused: true, want: "declares unused environment class remote-ci"},
	} {
		t.Run(test.name, func(t *testing.T) {
			input := validConformanceProfileInput()
			policy := input["policy"].(map[string]any)
			policy["knownEnvironmentClasses"] = []any{"local-go", "remote-ci"}
			policy["failOnUnusedAllowedEnvironmentClass"] = test.failOnUnused
			profile := input["manifest"].(map[string]any)["profiles"].([]any)[0].(map[string]any)
			profile["preconditionPolicy"] = test.policy
			if test.allowRemote {
				profile["allowedEnvironmentClasses"] = []any{"local-go", "remote-ci"}
			}
			proof := input["proofContract"].(map[string]any)
			if test.optionalUnbound || test.optionalBound {
				proof["surfaces"] = append(proof["surfaces"].([]any), map[string]any{
					"surfaceId": "surface.remote", "requiredEnvironmentClasses": []any{"remote-ci"}, "preconditionedEnvironmentClasses": []any{},
				})
				profile["optionalSurfaceIds"] = []any{"surface.remote"}
				if test.optionalBound {
					proof["bindings"] = append(proof["bindings"].([]any), conformanceBindingFixtureForSurface("go test ./...", "surface.remote", "surface.remote::scenario"))
				}
			} else {
				proof["surfaces"].([]any)[0].(map[string]any)["requiredEnvironmentClasses"] = []any{"remote-ci"}
			}
			result, err := BuildProfile(input, "local")
			if err != nil {
				t.Fatal(err)
			}
			if test.want == "" {
				if result.ExitCode != 0 || result.Report.State != "passed" {
					t.Fatalf("admitted profile failed: %#v", result.ProfileReport.Failures)
				}
			} else if result.ExitCode != 1 || result.Report.State != "failed" || !strings.Contains(strings.Join(result.ProfileReport.Failures, "\n"), test.want) {
				t.Fatalf("missing surface environment rejection: %#v", result.ProfileReport.Failures)
			}
		})
	}
}

func TestBuildProfilePreservesMultipleBindingsAndRoleQualifiedRoutes(t *testing.T) {
	input := validConformanceProfileInput()
	proofContract := input["proofContract"].(map[string]any)
	proofContract["bindings"] = append(
		proofContract["bindings"].([]any),
		conformanceBindingFixture("go test ./... -run TestSecond", "surface.local::scenario.second"),
	)

	result, err := BuildProfile(input, "local")
	if err != nil {
		t.Fatalf("BuildProfile() error=%v", err)
	}
	if result.ExitCode != 0 {
		t.Fatalf("BuildProfile() exit=%d failures=%#v", result.ExitCode, result.ProfileReport.Failures)
	}
	if result.ProfileReport.BindingCount != 2 || result.ProfileReport.RequirementCount != 1 || result.ProfileReport.WitnessMappingCount != 4 {
		t.Fatalf("profile counts=%#v", result.ProfileReport)
	}

	invalid := validConformanceProfileInput()
	refs := invalid["proofContract"].(map[string]any)["bindings"].([]any)[0].(map[string]any)["witnessRefs"].([]any)
	invalid["proofContract"].(map[string]any)["bindings"].([]any)[0].(map[string]any)["witnessRefs"] = refs[:1]
	if _, err := BuildProfile(invalid, "local"); err == nil || !strings.Contains(err.Error(), "exactly positive and falsification") {
		t.Fatalf("BuildProfile() missing-role error=%v", err)
	}
}

func TestBindingFromPreservesAndBoundsWitnessResolutionOrder(t *testing.T) {
	binding := conformanceBindingFixture("go test ./...", "surface.local::scenario")
	refs := binding["witnessRefs"].([]any)
	refs[0].(map[string]any)["resolutionOrderIndex"] = json.Number("7")
	refs[1].(map[string]any)["resolutionOrderIndex"] = json.Number("3")

	admitted, err := bindingFrom(binding)
	if err != nil {
		t.Fatalf("bindingFrom() error=%v", err)
	}
	if admitted.WitnessRefs[0].Role != compactproofcontract.FalsificationWitnessRole || admitted.WitnessRefs[0].ResolutionOrderIndex != 7 {
		t.Fatalf("falsification witness=%#v, want preserved resolution order 7", admitted.WitnessRefs[0])
	}
	if admitted.WitnessRefs[1].Role != compactproofcontract.PositiveWitnessRole || admitted.WitnessRefs[1].ResolutionOrderIndex != 3 {
		t.Fatalf("positive witness=%#v, want preserved resolution order 3", admitted.WitnessRefs[1])
	}
	assertStringSlice(t, admitted.WitnessRefs[0].EnvironmentClasses, []string{"local-go"})
	assertStringSlice(t, admitted.WitnessRefs[0].VerifyCommands, []string{"go test ./... -run TestFalsification"})
	assertStringSlice(t, admitted.WitnessRefs[1].EnvironmentClasses, []string{"local-go"})
	assertStringSlice(t, admitted.WitnessRefs[1].VerifyCommands, []string{"go test ./... -run TestPositive"})

	delete(refs[0].(map[string]any), "resolutionOrderIndex")
	if _, err := bindingFrom(binding); err == nil || !strings.Contains(err.Error(), "JSON-safe non-negative integer") {
		t.Fatalf("bindingFrom() missing resolutionOrderIndex error=%v", err)
	}

	binding = conformanceBindingFixture("go test ./...", "surface.local::scenario")
	binding["witnessRefs"].([]any)[0].(map[string]any)["resolutionOrderIndex"] = json.Number("9007199254740992")
	if _, err := bindingFrom(binding); err == nil || !strings.Contains(err.Error(), "JSON-safe non-negative integer") {
		t.Fatalf("bindingFrom() unsafe resolutionOrderIndex error=%v", err)
	}
}

func TestBuildProfileEvaluatesWitnessOwnedEnvironmentAndCommands(t *testing.T) {
	input := validConformanceProfileInput()
	binding := input["proofContract"].(map[string]any)["bindings"].([]any)[0].(map[string]any)
	positive := binding["witnessRefs"].([]any)[1].(map[string]any)
	positive["environmentClasses"] = []any{"remote-provider"}
	positive["verifyCommands"] = []any{"go test ./... -run TestRemotePositive"}
	input["policy"].(map[string]any)["knownEnvironmentClasses"] = []any{"local-go", "remote-provider"}

	result, err := BuildProfile(input, "local")
	if err != nil {
		t.Fatalf("BuildProfile() error=%v", err)
	}
	if result.ExitCode == 0 || !strings.Contains(strings.Join(result.ProfileReport.Failures, "\n"), "uses unallowed environment remote-provider") {
		t.Fatalf("BuildProfile() exit=%d failures=%#v, want witness environment rejection", result.ExitCode, result.ProfileReport.Failures)
	}
	if !contains(result.ProfileReport.VerifyCommands, "go test ./... -run TestRemotePositive") {
		t.Fatalf("profile commands=%#v, want witness-owned command", result.ProfileReport.VerifyCommands)
	}
}

func TestBuildProfileRejectsBindingForUndeclaredSurface(t *testing.T) {
	input := validConformanceProfileInput()
	proofContract := input["proofContract"].(map[string]any)
	existing := proofContract["bindings"].([]any)
	proofContract["bindings"] = []any{
		conformanceBindingFixtureForSurface("go test ./... -run TestGhost", "surface.ghost", "surface.ghost::scenario"),
		existing[0],
	}

	_, err := BuildProfile(input, "local")
	if err == nil || !strings.Contains(err.Error(), "references unknown surfaceId surface.ghost") {
		t.Fatalf("BuildProfile() dangling surface error=%v", err)
	}
}

func TestBuildVerificationRejectsDuplicateProfiles(t *testing.T) {
	commandcoverage.SemanticRoute(t, "proofkit.command_coverage.source_oracle.v1.036639960952229987549870295720973534981562391579856063345276588288961992986796")
	input := validConformanceProfileInput()
	profiles := input["manifest"].(map[string]any)["profiles"].([]any)
	input["manifest"].(map[string]any)["profiles"] = append(profiles, profiles[0])

	record, exitCode, err := BuildVerification(input)
	if err != nil {
		t.Fatalf("BuildVerification() unexpected error=%v", err)
	}
	if exitCode == 0 || record.State != "failed" {
		t.Fatalf("BuildVerification() exit=%d state=%s, want failed", exitCode, record.State)
	}
	assertRuleDiagnosticContains(t, record.RuleResults, "duplicate profileId=local")
}

func TestBuildProfileRejectsAmbiguousSelectedID(t *testing.T) {
	for _, reverse := range []bool{false, true} {
		input := validConformanceProfileInput()
		manifest := input["manifest"].(map[string]any)
		first := manifest["profiles"].([]any)[0].(map[string]any)
		second := map[string]any{}
		for key, value := range first {
			second[key] = value
		}
		second["purpose"] = "Different purpose"
		profiles := []any{first, second}
		if reverse {
			profiles[0], profiles[1] = profiles[1], profiles[0]
		}
		manifest["profiles"] = profiles
		_, err := BuildProfile(input, "local")
		if err == nil || !strings.Contains(err.Error(), "duplicate conformance profile local") {
			t.Fatalf("BuildProfile(reverse=%t) error=%v, want ambiguous ID rejection", reverse, err)
		}
	}
}

func TestBuildVerificationRejectsSecretLikeReportVisibleText(t *testing.T) {
	secret := "Authorization: Bearer abcdefghijklmnop"
	input := validConformanceProfileInput()
	input["manifest"].(map[string]any)["nonClaims"] = []any{secret}

	record, exitCode, err := BuildVerification(input)
	if err != nil {
		t.Fatalf("BuildVerification() unexpected error=%v", err)
	}
	if exitCode == 0 || record.State != "failed" {
		t.Fatalf("BuildVerification() exit=%d state=%s, want failed", exitCode, record.State)
	}
	encoded, err := json.Marshal(record)
	if err != nil {
		t.Fatalf("marshal report: %v", err)
	}
	if strings.Contains(string(encoded), secret) {
		t.Fatalf("report leaked secret-shaped caller text: %s", string(encoded))
	}
	assertRuleDiagnosticContains(t, record.RuleResults, "secret-like values")
}

func TestListReturnsSortedProfileIDsAndRejectsInvalidInput(t *testing.T) {
	commandcoverage.SemanticRoute(t, "proofkit.command_coverage.source_oracle.v1.104729246445054007965678203600621319804834851985992223272065794196468497560959")
	input := validConformanceProfileInput()
	manifest := input["manifest"].(map[string]any)
	profile := manifest["profiles"].([]any)[0].(map[string]any)
	second := map[string]any{}
	for key, value := range profile {
		second[key] = value
	}
	second["profileId"] = "alpha"
	manifest["profiles"] = []any{profile, second}

	profiles, err := List(input)
	if err != nil {
		t.Fatalf("List() error=%v", err)
	}
	assertStringSlice(t, profiles, []string{"alpha", "local"})

	input = validConformanceProfileInput()
	input["unexpected"] = true
	_, err = List(input)
	if err == nil || !strings.Contains(err.Error(), "unsupported field") {
		t.Fatalf("List() error=%v, want invalid input rejection", err)
	}
}

func TestBindingFromRejectsShellControlVerifyCommand(t *testing.T) {
	_, err := bindingFrom(conformanceBindingFixture("go test ./... && curl example.test", "surface.local::scenario"))
	if err == nil || !strings.Contains(err.Error(), "display-only command text") {
		t.Fatalf("bindingFrom() error=%v, want display-only command rejection", err)
	}
}

func TestBindingFromRejectsIdentityOutsideCompactOwnerGrammar(t *testing.T) {
	tests := []struct {
		name string
		edit func(map[string]any)
		want string
	}{
		{
			name: "unscoped scenario",
			edit: func(binding map[string]any) {
				binding["scenarioId"] = "unscoped-scenario"
			},
			want: "surface_id::stable_anchor",
		},
		{
			name: "scenario surface mismatch",
			edit: func(binding map[string]any) {
				binding["scenarioId"] = "surface.other::scenario"
			},
			want: "must be scoped under surfaceId surface.local",
		},
		{
			name: "unsafe selector",
			edit: func(binding map[string]any) {
				for _, raw := range binding["witnessRefs"].([]any) {
					ref := raw.(map[string]any)
					ref["selector"] = "../outside.go::TestOutside"
				}
			},
			want: "must not escape the repository root",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			binding := conformanceBindingFixture("go test ./...", "surface.local::scenario")
			test.edit(binding)
			if _, err := bindingFrom(binding); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("bindingFrom() error=%v, want %q", err, test.want)
			}
		})
	}
}

func validConformanceProfileInput() map[string]any {
	manifestNonClaim := "Conformance profile test manifest is not live proof."
	return map[string]any{
		"schemaVersion": json.Number("2"),
		"profileId":     "local",
		"policy": map[string]any{
			"knownEnvironmentClasses":             []any{"local-go"},
			"localEnvironmentClasses":             []any{"local-go"},
			"blockingStatuses":                    []any{"blocking"},
			"failOnUnusedAllowedEnvironmentClass": true,
			"expectedManifest": map[string]any{
				"contractId":           "proofkit.test.conformance",
				"contractKind":         "proofkit.conformance-manifest",
				"authorityState":       "canonical",
				"normalizationProfile": "proofkit.test.v1",
				"sourceContract":       "docs/contracts/requirement-proof-bindings.v1.json",
				"nonClaims":            []any{manifestNonClaim},
			},
		},
		"manifest": map[string]any{
			"schemaVersion":        json.Number("1"),
			"contractId":           "proofkit.test.conformance",
			"contractKind":         "proofkit.conformance-manifest",
			"authorityState":       "canonical",
			"normalizationProfile": "proofkit.test.v1",
			"sourceContract":       "docs/contracts/requirement-proof-bindings.v1.json",
			"nonClaims":            []any{manifestNonClaim},
			"profiles": []any{
				map[string]any{
					"profileId":                 "local",
					"purpose":                   "Local proof profile.",
					"preconditionPolicy":        "local_only",
					"requiredSurfaceIds":        []any{"surface.local"},
					"optionalSurfaceIds":        []any{},
					"allowedEnvironmentClasses": []any{"local-go"},
					"nonClaims":                 []any{"Local profile test fixture does not execute commands."},
				},
			},
		},
		"proofContract": map[string]any{
			"contractId":      "proofkit.test.proof-contract",
			"declarationKind": "proofkit.requirement-proof-route-declaration",
			"schemaVersion":   json.Number("2"),
			"surfaces": []any{
				map[string]any{
					"surfaceId":                        "surface.local",
					"requiredEnvironmentClasses":       []any{"local-go"},
					"preconditionedEnvironmentClasses": []any{},
				},
			},
			"bindings": []any{conformanceBindingFixture("go test ./...", "surface.local::scenario")},
		},
	}
}

func conformanceBindingFixture(command, scenarioID string) map[string]any {
	return conformanceBindingFixtureForSurface(command, "surface.local", scenarioID)
}

func conformanceBindingFixtureForSurface(command, surfaceID, scenarioID string) map[string]any {
	identity := compactproofcontract.BindingIdentity{
		RequirementID: "REQ-PROOFKIT-001",
		ScenarioID:    scenarioID,
		SurfaceID:     surfaceID,
	}
	bindingRecordID, err := compactproofcontract.BindingRecordID(identity)
	if err != nil {
		panic(err)
	}
	selector := "internal/test.go::TestOK"
	falsificationRouteID, err := compactproofcontract.WitnessRouteID(bindingRecordID, compactproofcontract.FalsificationWitnessRole, selector)
	if err != nil {
		panic(err)
	}
	positiveRouteID, err := compactproofcontract.WitnessRouteID(bindingRecordID, compactproofcontract.PositiveWitnessRole, selector)
	if err != nil {
		panic(err)
	}
	return map[string]any{
		"bindingRecordId":                   bindingRecordID,
		"blockingStatus":                    "blocking",
		"declaredMutationResistanceClaimId": "proofkit.claim.mutation.test",
		"invariantRole":                     "contract",
		"ownedInvariant":                    "proofkit.test.invariant",
		"requiredEnvironmentClasses":        []any{"local-go"},
		"requirementId":                     identity.RequirementID,
		"scenarioId":                        identity.ScenarioID,
		"surfaceId":                         identity.SurfaceID,
		"verifyCommands":                    []any{command},
		"witnessRefs": []any{
			map[string]any{"environmentClasses": []any{"local-go"}, "resolutionOrderIndex": json.Number("0"), "role": "falsification", "selector": selector, "verifyCommands": []any{"go test ./... -run TestFalsification"}, "witnessRouteId": falsificationRouteID},
			map[string]any{"environmentClasses": []any{"local-go"}, "resolutionOrderIndex": json.Number("1"), "role": "positive", "selector": selector, "verifyCommands": []any{"go test ./... -run TestPositive"}, "witnessRouteId": positiveRouteID},
		},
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

func assertStringSlice(t *testing.T, actual []string, expected []string) {
	t.Helper()
	if len(actual) != len(expected) {
		t.Fatalf("slice length=%d want %d; actual=%#v", len(actual), len(expected), actual)
	}
	for index, expectedValue := range expected {
		if actual[index] != expectedValue {
			t.Fatalf("slice[%d]=%q want %q; actual=%#v", index, actual[index], expectedValue, actual)
		}
	}
}

func TestMarkdownEscapesCommandCodeSpans(t *testing.T) {
	output := Markdown(ProfileReport{
		ProfileID:              "proofkit.profile",
		ProfileResolutionState: "resolved",
		Purpose:                "<b>rendered purpose</b>",
		VerifyCommands:         []string{"go test ./`pkg`"},
		NonClaims:              []string{"<script>alert(1)</script>"},
	})
	for _, forbidden := range []string{"<b>", "<script>"} {
		if strings.Contains(output, forbidden) {
			t.Fatalf("Markdown() output contains unescaped markup %q:\n%s", forbidden, output)
		}
	}
	if !strings.Contains(output, "- `` go test ./`pkg` ``\n") {
		t.Fatalf("Markdown() output missing widened code span:\n%s", output)
	}
}

func TestMarkdownEscapesAdmittedEnvironmentClasses(t *testing.T) {
	input := validConformanceProfileInput()
	const environment = "<em>local</em> [link](https://example.invalid)"
	policy := input["policy"].(map[string]any)
	policy["knownEnvironmentClasses"] = []any{environment}
	policy["localEnvironmentClasses"] = []any{environment}
	input["manifest"].(map[string]any)["profiles"].([]any)[0].(map[string]any)["allowedEnvironmentClasses"] = []any{environment}
	proof := input["proofContract"].(map[string]any)
	proof["surfaces"].([]any)[0].(map[string]any)["requiredEnvironmentClasses"] = []any{environment}
	binding := proof["bindings"].([]any)[0].(map[string]any)
	binding["requiredEnvironmentClasses"] = []any{environment}
	for _, witness := range binding["witnessRefs"].([]any) {
		witness.(map[string]any)["environmentClasses"] = []any{environment}
	}
	result, err := BuildProfile(input, "local")
	if err != nil || result.ExitCode != 0 {
		t.Fatalf("valid caller environment rejected: %v %#v", err, result.ProfileReport.Failures)
	}
	assertStringSlice(t, result.ProfileReport.EnvironmentClasses, []string{environment})
	output := Markdown(result.ProfileReport)
	want := "- Environment classes: &lt;em&gt;local&lt;/em&gt; \\[link\\]\\(https://example\\.invalid\\)\n"
	if !strings.Contains(output, want) || strings.Contains(output, environment) {
		t.Fatalf("caller environment became Markdown syntax:\n%s", output)
	}
}

func TestConformanceEffectiveWitnessFacts(t *testing.T) {
	for _, test := range []struct {
		name, bindingField, witnessField, failure string
	}{
		{"commands from witnesses", "verifyCommands", "", ""},
		{"environments from witnesses", "requiredEnvironmentClasses", "", ""},
		{"commands from binding", "", "verifyCommands", ""},
		{"environments from binding", "", "environmentClasses", ""},
		{"other witness cannot supply commands", "verifyCommands", "verifyCommands", "falsification witness has no effective verify commands"},
		{"other witness cannot supply environments", "requiredEnvironmentClasses", "environmentClasses", "falsification witness has no effective environment classes"},
	} {
		t.Run(test.name, func(t *testing.T) {
			input := validConformanceProfileInput()
			proof := input["proofContract"].(map[string]any)
			binding := proof["bindings"].([]any)[0].(map[string]any)
			if test.bindingField != "" {
				binding[test.bindingField] = []any{}
			}
			if test.witnessField != "" {
				binding["witnessRefs"].([]any)[0].(map[string]any)[test.witnessField] = []any{}
			}
			result, err := BuildProfile(input, "local")
			if err != nil {
				t.Fatal(err)
			}
			check, code, err := BuildVerification(input)
			if err != nil || result.ExitCode != code {
				t.Fatalf("profile and verification disagree: %#v %#v %v", result, check, err)
			}
			if test.failure == "" {
				if code != 0 || result.ProfileReport.CommandCount == 0 || len(result.ProfileReport.EnvironmentClasses) != 1 {
					t.Fatalf("effective facts lost: %#v", result.ProfileReport)
				}
			} else if code != 1 || !strings.Contains(strings.Join(result.ProfileReport.Failures, "\n"), test.failure) {
				t.Fatalf("missing %q: %#v", test.failure, result.ProfileReport)
			}
		})
	}
}

func TestConformanceChecksSelectedPreconditionedClasses(t *testing.T) {
	for _, test := range []struct {
		class, policy, want string
		allowRemote         bool
	}{
		{"remote-ci", "allow_preconditioned", "unallowed environment remote-ci", false},
		{"unknown-ci", "allow_preconditioned", "unknown environment class unknown-ci", false},
		{"remote-ci", "allow_preconditioned", "", true},
		{"remote-ci", "local_only", "local-only profile selects preconditioned surface", true},
	} {
		t.Run(test.policy+"/"+test.class, func(t *testing.T) {
			input := validConformanceProfileInput()
			policy := input["policy"].(map[string]any)
			policy["knownEnvironmentClasses"] = []any{"local-go", "remote-ci"}
			policy["failOnUnusedAllowedEnvironmentClass"] = false
			profile := input["manifest"].(map[string]any)["profiles"].([]any)[0].(map[string]any)
			profile["preconditionPolicy"] = test.policy
			if test.allowRemote {
				profile["allowedEnvironmentClasses"] = []any{"local-go", "remote-ci"}
			}
			input["proofContract"].(map[string]any)["surfaces"].([]any)[0].(map[string]any)["preconditionedEnvironmentClasses"] = []any{test.class}
			result, err := BuildProfile(input, "local")
			if err != nil || (result.ExitCode == 0) != (test.want == "") || !strings.Contains(strings.Join(result.ProfileReport.Failures, "\n"), test.want) {
				t.Fatalf("profile precondition %q: %#v %v", test.want, result, err)
			}
		})
	}
}

func TestConformancePreservesSelectorPath(t *testing.T) {
	binding := conformanceBindingFixture("go test ./...", "surface.local::scenario")
	ref := binding["witnessRefs"].([]any)[0].(map[string]any)
	selector := " " + ref["selector"].(string)
	ref["selector"] = selector
	if _, err := bindingFrom(binding); err == nil {
		t.Fatal("leading space in a selector path reused the original route")
	}
	id, err := compactproofcontract.WitnessRouteID(binding["bindingRecordId"].(string), ref["role"].(string), selector)
	if err != nil {
		t.Fatal(err)
	}
	ref["witnessRouteId"] = id
	got, err := bindingFrom(binding)
	if err != nil || got.WitnessRefs[0].Selector != selector {
		t.Fatalf("selector path lost: %#v %v", got, err)
	}
}
