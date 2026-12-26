package repoprofileadmission

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/research-engineering/agentic-proofkit/internal/testsupport/commandcoverage"
)

func TestFactIndexesRequireUnambiguousValues(t *testing.T) {
	input := validRepoProfileInput()
	profile := input["profile"].(map[string]any)
	facts := input["facts"].(map[string]any)
	matcher := profile["commandMatchers"].([]any)[0].(map[string]any)
	delete(matcher, "allowedArgv")
	matcher["kind"], matcher["allowedScripts"] = "bun_workspace_package_script", []any{"test"}
	facts["commandEnvironmentPairs"].([]any)[0].(map[string]any)["command"] = "bun run --filter demo test"
	facts["trackedFiles"] = append(facts["trackedFiles"].([]any), "gen.go", "other.go", "out.md")
	artifact := func(path, generator, source string) map[string]any {
		return map[string]any{"path": path, "generator": generator, "sourceOfTruth": []any{source}}
	}
	good := artifact("out.md", "gen.go", "docs/INDEX.md")
	profile["documents"].(map[string]any)["generatedArtifacts"] = []any{good}
	scripts := map[string]any{"packageName": "demo", "scripts": []any{"check", "test"}}
	facts["docsPolicyGeneratedArtifacts"] = []any{good, good, artifact(" out.md ", "other.go", "docs/INDEX.md")}
	facts["packageScripts"] = []any{scripts, map[string]any{"packageName": " demo ", "scripts": []any{"test", "check"}}}
	if report, exit, err := Build(input); err != nil || exit != 0 {
		t.Fatalf("equivalent repeated facts: exit=%d err=%v rules=%v", exit, err, report.RuleResults)
	}
	for _, row := range []struct {
		name, field, reason string
		valid, conflict     any
	}{
		{"generator", "docsPolicyGeneratedArtifacts", "conflicting generated artifact", good, artifact("out.md", "other.go", "docs/INDEX.md")},
		{"source", "docsPolicyGeneratedArtifacts", "conflicting generated artifact", good, artifact("out.md", "gen.go", "docs/docs-policy.yaml")},
		{"package", "packageScripts", "conflicting script sets", scripts, map[string]any{"packageName": " demo ", "scripts": []any{"check"}}},
	} {
		t.Run(row.name, func(t *testing.T) {
			original := facts[row.field]
			defer func() { facts[row.field] = original }()
			var reason string
			for _, records := range [][]any{{row.valid, row.conflict}, {row.conflict, row.valid}, {row.valid, row.conflict, row.valid}} {
				facts[row.field] = records
				_, exit, err := Build(input)
				if exit != 1 || err == nil || !strings.Contains(err.Error(), row.reason) || reason != "" && reason != err.Error() {
					t.Fatalf("inconsistent refusal: exit=%d err=%v", exit, err)
				}
				reason = err.Error()
			}
		})
	}
}

func TestBuildAdmitsValidRepoProfileAndRejectsRootPackageMismatch(t *testing.T) {
	commandcoverage.SemanticRoute(t, "proofkit.command_coverage.source_oracle.v1.027996698767714019826017834835995643014194594460281065828476658982639257237081")
	record, exitCode, err := Build(validRepoProfileInput())
	if err != nil {
		t.Fatalf("Build() error = %v", err)
	}
	if exitCode != 0 || record.State != "passed" {
		encoded, _ := json.Marshal(record)
		t.Fatalf("Build() exit=%d record=%s, want passed", exitCode, string(encoded))
	}
	if !strings.Contains(strings.Join(admitNonClaims(record.NonClaims), "\n"), "Repo profile test input does not read repository state.") {
		t.Fatalf("Build() dropped caller nonClaims: %#v", record.NonClaims)
	}
	record.NonClaims[0] = "mutated by caller"
	second, secondExit, secondErr := Build(validRepoProfileInput())
	if secondErr != nil || secondExit != 0 {
		t.Fatalf("second Build() exit=%d error=%v", secondExit, secondErr)
	}
	if strings.Contains(strings.Join(admitNonClaims(second.NonClaims), "\n"), "mutated by caller") {
		t.Fatalf("Build() leaked prior report mutation: %#v", second.NonClaims)
	}

	input := validRepoProfileInput()
	input["facts"].(map[string]any)["rootPackageName"] = "other-root"
	record, exitCode, err = Build(input)
	if err != nil {
		t.Fatalf("Build() mismatch error = %v", err)
	}
	if exitCode == 0 || record.State != "failed" {
		t.Fatalf("Build() accepted rootPackageName mismatch: exit=%d state=%s", exitCode, record.State)
	}
	assertRecordContains(t, record.JSONValue(), "rootPackageName must match")
}

func TestBuildMatchesUnicodePytestPath(t *testing.T) {
	input := validRepoProfileInput()
	profile := input["profile"].(map[string]any)
	profile["repository"].(map[string]any)["primaryLanguages"] = []any{"python"}
	profile["proofs"].(map[string]any)["environmentClasses"] = []any{"local-python"}
	profile["commandMatchers"] = []any{map[string]any{
		"id": "proofkit.test.python", "kind": "python_pytest_contract",
		"allowedTestPathGlobs": []any{"tests/\u00e9*.py"},
		"credentialClass":      "none", "networkPolicy": "none", "parallelGroup": "local",
	}}
	facts := input["facts"].(map[string]any)
	facts["commandEnvironmentPairs"] = []any{map[string]any{
		"command":            "python3 -m pytest tests/\u00e9preuve.py -q",
		"environmentClasses": []any{"local-python"},
	}}
	facts["trackedFiles"] = append(facts["trackedFiles"].([]any), "tests/\u00e9preuve.py")
	record, exitCode, err := Build(input)
	if err != nil || exitCode != 0 || record.State != "passed" {
		t.Fatalf("Build() exit=%d error=%v record=%#v", exitCode, err, record)
	}
}

func TestProfilePathJoinsUseExactNames(t *testing.T) {
	for _, row := range []struct {
		name   string
		change func(map[string]any)
	}{
		{"policy", func(x map[string]any) { repoPath(x, "profile", "documents")["policyPath"] = " docs/docs-policy.yaml" }},
		{"router", func(x map[string]any) { repoPath(x, "profile", "documents")["routerPath"] = "docs/INDEX.md " }},
		{"spec", func(x map[string]any) {
			repoPath(x, "profile", "requirements")["specGlobs"] = []any{"docs/specs/**/*.json "}
		}},
		{"proof", func(x map[string]any) {
			repoPath(x, "profile", "proofs")["proofLikePaths"] = []any{" docs/contracts/*.json"}
		}},
		{"tracked", func(x map[string]any) { repoPath(x, "facts")["trackedFiles"].([]any)[0] = "docs/INDEX.md " }},
		{"artifact", func(x map[string]any) {
			repoPath(x, "profile", "documents")["generatedArtifacts"] = []any{map[string]any{"path": "docs/INDEX.md", "generator": "docs/docs-policy.yaml", "sourceOfTruth": []any{"docs/contracts/bindings.json"}}}
			repoPath(x, "facts")["docsPolicyGeneratedArtifacts"] = []any{map[string]any{"path": "docs/INDEX.md ", "generator": "docs/docs-policy.yaml", "sourceOfTruth": []any{"docs/contracts/bindings.json"}}}
		}},
	} {
		t.Run(row.name, func(t *testing.T) {
			input := validRepoProfileInput()
			row.change(input)
			if record, code, err := Build(input); err != nil || code != 1 || record.State != "failed" {
				t.Fatalf("path alias: code=%d state=%s err=%v", code, record.State, err)
			}
		})
	}
	input := validRepoProfileInput()
	repoPath(input, "profile", "proofs")["retiredProofLikePaths"] = []any{"docs/INDEX.md "}
	if rec, code, err := Build(input); err != nil || code != 0 {
		t.Fatalf("distinct retired path: code=%d err=%v rules=%v", code, err, rec.RuleResults)
	}
}

func admitNonClaims(values []any) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		text, ok := value.(string)
		if ok {
			out = append(out, text)
		}
	}
	return out
}

func TestBuildAdmitsOptionalInputSchemaVersionOne(t *testing.T) {
	input := validRepoProfileInput()
	input["schemaVersion"] = json.Number("1")
	record, exitCode, err := Build(input)
	if err != nil {
		t.Fatalf("Build() error = %v", err)
	}
	if exitCode != 0 || record.State != "passed" {
		encoded, _ := json.Marshal(record)
		t.Fatalf("Build() exit=%d record=%s, want passed", exitCode, string(encoded))
	}

	input = validRepoProfileInput()
	input["schemaVersion"] = json.Number("2")
	_, exitCode, err = Build(input)
	if exitCode != 1 || err == nil || !strings.Contains(err.Error(), "schemaVersion must be 1") {
		t.Fatalf("Build() admitted invalid schemaVersion: exit=%d error=%v", exitCode, err)
	}
}

func TestBuildRejectsUnknownRepoProfileAdmissionFields(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(map[string]any)
	}{
		{
			name: "top level",
			mutate: func(input map[string]any) {
				input["ambientPolicy"] = true
			},
		},
		{
			name: "facts",
			mutate: func(input map[string]any) {
				input["facts"].(map[string]any)["ambientPolicy"] = true
			},
		},
		{
			name: "policy",
			mutate: func(input map[string]any) {
				input["policy"].(map[string]any)["ambientPolicy"] = true
			},
		},
		{
			name: "environment policy",
			mutate: func(input map[string]any) {
				policy := input["policy"].(map[string]any)
				policy["environmentPolicy"].(map[string]any)["ambientPolicy"] = true
			},
		},
	}
	for _, item := range cases {
		t.Run(item.name, func(t *testing.T) {
			input := validRepoProfileInput()
			item.mutate(input)
			_, exitCode, err := Build(input)
			if exitCode != 1 || err == nil || !strings.Contains(err.Error(), "unsupported field") {
				t.Fatalf("Build() exit=%d error=%v, want unsupported field", exitCode, err)
			}
		})
	}
}

func TestBuildRejectsSchemeAndDriveLikeRepoProfilePaths(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(map[string]any)
	}{
		{
			name: "tracked file scheme",
			mutate: func(input map[string]any) {
				input["facts"].(map[string]any)["trackedFiles"] = []any{"file:docs/INDEX.md"}
			},
		},
		{
			name: "tracked file drive",
			mutate: func(input map[string]any) {
				input["facts"].(map[string]any)["trackedFiles"] = []any{"C:/outside/INDEX.md"}
			},
		},
	}
	for _, item := range cases {
		t.Run(item.name, func(t *testing.T) {
			input := validRepoProfileInput()
			item.mutate(input)
			_, exitCode, err := Build(input)
			if exitCode != 1 || err == nil || !strings.Contains(err.Error(), "repository-relative POSIX path") {
				t.Fatalf("Build() exit=%d error=%v, want path rejection", exitCode, err)
			}
			if strings.Contains(err.Error(), "file:docs/INDEX.md") || strings.Contains(err.Error(), "C:/outside/INDEX.md") {
				t.Fatalf("Build() leaked rejected caller path: %s", err)
			}
		})
	}
}

func TestBuildRedactsCallerPathDiagnostics(t *testing.T) {
	input := validRepoProfileInput()
	profile := input["profile"].(map[string]any)
	documents := profile["documents"].(map[string]any)
	documents["policyPath"] = "docs/sk-proj-abcdefghijklmnop.md"

	_, exitCode, err := Build(input)
	if exitCode != 1 || err == nil || !strings.Contains(err.Error(), "secret-like values") {
		t.Fatalf("Build() exit=%d error=%v, want secret-like rejection", exitCode, err)
	}
	if strings.Contains(err.Error(), "abcdefghijklmnop") {
		t.Fatalf("Build() leaked caller path diagnostic: %s", err)
	}
}

func TestBuildRedactsGeneratedArtifactDiagnostics(t *testing.T) {
	input := validRepoProfileInput()
	profile := input["profile"].(map[string]any)
	documents := profile["documents"].(map[string]any)
	documents["generatedArtifacts"] = []any{
		map[string]any{
			"generator":     "scripts/generate-docs",
			"path":          "docs/ordinary-caller-path",
			"sourceOfTruth": []any{"docs/specs/example/requirements.v1.json"},
		},
	}

	record, exitCode, err := Build(input)
	if err != nil {
		t.Fatalf("Build() unexpected error = %v", err)
	}
	if exitCode == 0 || record.State != "failed" {
		t.Fatalf("Build() exit=%d state=%s, want failed", exitCode, record.State)
	}
	encoded, _ := json.Marshal(record.JSONValue())
	if strings.Contains(string(encoded), "ordinary-caller-path") {
		t.Fatalf("Build() leaked generated artifact path diagnostic: %s", encoded)
	}
	if !strings.Contains(string(encoded), "must be mirrored in docs policy") {
		t.Fatalf("Build() lost generated artifact diagnostic class: %s", encoded)
	}
}

func TestBuildMinimizesRejectedCallerPathDiagnostics(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(map[string]any)
		want   string
	}{
		{
			name: "profile path escape",
			mutate: func(input map[string]any) {
				input["profile"].(map[string]any)["documents"].(map[string]any)["policyPath"] = "../ordinary-caller-path"
			},
		},
		{
			name: "profile glob escape",
			mutate: func(input map[string]any) {
				input["profile"].(map[string]any)["requirements"].(map[string]any)["specGlobs"] = []any{"../ordinary-caller-path"}
			},
		},
		{
			name: "command matcher allowed test glob escape",
			mutate: func(input map[string]any) {
				matcher := input["profile"].(map[string]any)["commandMatchers"].([]any)[0].(map[string]any)
				matcher["allowedTestPathGlobs"] = []any{"../ordinary-caller-path"}
			},
		},
		{
			name: "unmatched valid spec glob",
			mutate: func(input map[string]any) {
				input["profile"].(map[string]any)["requirements"].(map[string]any)["specGlobs"] = []any{"docs/ordinary-caller-path/**/*.json"}
			},
			want: "matches no tracked files",
		},
		{
			name: "retired proof-like path still tracked",
			mutate: func(input map[string]any) {
				profile := input["profile"].(map[string]any)
				proofs := profile["proofs"].(map[string]any)
				proofs["retiredProofLikePaths"] = []any{"docs/ordinary-caller-path.md"}
				facts := input["facts"].(map[string]any)
				facts["trackedFiles"] = append(facts["trackedFiles"].([]any), "docs/ordinary-caller-path.md")
			},
			want: "retired proof-like path must not exist",
		},
	}
	for _, item := range cases {
		t.Run(item.name, func(t *testing.T) {
			input := validRepoProfileInput()
			item.mutate(input)
			record, exitCode, err := Build(input)
			if err != nil {
				t.Fatalf("Build() unexpected error = %v", err)
			}
			if exitCode == 0 || record.State != "failed" {
				t.Fatalf("Build() exit=%d state=%s, want failed", exitCode, record.State)
			}
			encoded, _ := json.Marshal(record.JSONValue())
			if strings.Contains(string(encoded), "../ordinary-caller-path") || strings.Contains(string(encoded), "ordinary-caller-path") {
				t.Fatalf("Build() echoed rejected caller path: %s", encoded)
			}
			want := item.want
			if want == "" {
				want = "must not escape the repository root"
			}
			if !strings.Contains(string(encoded), want) {
				t.Fatalf("Build() lost stable diagnostic %q: %s", want, encoded)
			}
		})
	}
}

func TestBuildAdmitsExternalNetworkWithoutCredentialsThroughEnvironmentClassPolicy(t *testing.T) {
	input := validRepoProfileInput()
	profile := input["profile"].(map[string]any)
	proofs := profile["proofs"].(map[string]any)
	proofs["environmentClasses"] = []any{"external-public"}
	profile["commandMatchers"] = []any{
		map[string]any{
			"allowedArgv":     []any{"npm", "ci", "--dry-run"},
			"credentialClass": "none",
			"id":              "proofkit.test.npm-dry-run",
			"kind":            "exact_argv",
			"networkPolicy":   "external",
			"parallelGroup":   "network",
		},
	}
	input["facts"].(map[string]any)["commandEnvironmentPairs"] = []any{
		map[string]any{"command": "npm ci --dry-run", "environmentClasses": []any{"external-public"}},
	}
	input["policy"].(map[string]any)["environmentPolicy"] = map[string]any{
		"environmentClassPolicies": []any{
			map[string]any{
				"credentialClass":  "none",
				"environmentClass": "external-public",
				"networkPolicy":    "external",
			},
		},
		"liveGithubRequiredClasses":  []any{},
		"localSecretRequiredClasses": []any{},
	}

	record, exitCode, err := Build(input)
	if err != nil {
		t.Fatalf("Build() error = %v", err)
	}
	if exitCode != 0 || record.State != "passed" {
		encoded, _ := json.Marshal(record)
		t.Fatalf("Build() exit=%d record=%s, want passed", exitCode, string(encoded))
	}
}

func TestBuildRejectsExternalNetworkWithoutEnvironmentClassPolicy(t *testing.T) {
	input := validRepoProfileInput()
	profile := input["profile"].(map[string]any)
	proofs := profile["proofs"].(map[string]any)
	proofs["environmentClasses"] = []any{"external-public"}
	profile["commandMatchers"] = []any{
		map[string]any{
			"allowedArgv":     []any{"npm", "ci", "--dry-run"},
			"credentialClass": "none",
			"id":              "proofkit.test.npm-dry-run",
			"kind":            "exact_argv",
			"networkPolicy":   "external",
			"parallelGroup":   "network",
		},
	}
	input["facts"].(map[string]any)["commandEnvironmentPairs"] = []any{
		map[string]any{"command": "npm ci --dry-run", "environmentClasses": []any{"external-public"}},
	}

	record, exitCode, err := Build(input)
	if err != nil {
		t.Fatalf("Build() unexpected error = %v", err)
	}
	if exitCode == 0 || record.State != "failed" {
		t.Fatalf("Build() admitted external network without tuple policy: exit=%d state=%s", exitCode, record.State)
	}
	assertRecordContains(t, record.JSONValue(), "command matchers admit no witness command/environment pair")
}

func TestBuildRejectsShellControlCommandEnvironmentPair(t *testing.T) {
	input := validRepoProfileInput()
	input["facts"].(map[string]any)["commandEnvironmentPairs"] = []any{
		map[string]any{"command": "go test ./... && curl example.test", "environmentClasses": []any{"local-go"}},
	}

	_, exitCode, err := Build(input)
	if exitCode != 1 || err == nil || !strings.Contains(err.Error(), "display-only command text") {
		t.Fatalf("Build() exit=%d error=%v, want display-only command rejection", exitCode, err)
	}
}

func assertRecordContains(t *testing.T, value any, want string) {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal record: %v", err)
	}
	if !strings.Contains(string(encoded), want) {
		t.Fatalf("record missing %q: %s", want, string(encoded))
	}
}

func validRepoProfileInput() map[string]any {
	return map[string]any{
		"profile": map[string]any{
			"schema": "proofkit.repo-profile.v1",
			"repository": map[string]any{
				"name":             "example",
				"primaryLanguages": []any{"go"},
				"rootPackageName":  "example-root",
			},
			"documents": map[string]any{
				"policyPath":         "docs/docs-policy.yaml",
				"routerPath":         "docs/INDEX.md",
				"generatedArtifacts": []any{},
			},
			"requirements": map[string]any{
				"idPattern": "REQ-[A-Z0-9-]+",
				"specGlobs": []any{"docs/specs/example/requirements.v1.json"},
			},
			"proofs": map[string]any{
				"bindingPath":           "docs/contracts/bindings.json",
				"environmentClasses":    []any{"local-go"},
				"proofLikePaths":        []any{"docs/contracts/*.json"},
				"retiredProofLikePaths": []any{},
			},
			"commandMatchers": []any{
				map[string]any{
					"allowedArgv":     []any{"go", "test", "./..."},
					"credentialClass": "none",
					"id":              "proofkit.test.go",
					"kind":            "exact_argv",
					"networkPolicy":   "none",
					"parallelGroup":   "local",
				},
			},
			"nonClaims": []any{"Repo profile test input does not read repository state."},
		},
		"facts": map[string]any{
			"commandEnvironmentPairs": []any{
				map[string]any{"command": "go test ./...", "environmentClasses": []any{"local-go"}},
			},
			"docsPolicyGeneratedArtifacts": []any{},
			"packageScripts":               []any{},
			"rootPackageName":              "example-root",
			"rootScripts":                  []any{},
			"trackedFiles": []any{
				"docs/INDEX.md",
				"docs/contracts/bindings.json",
				"docs/docs-policy.yaml",
				"docs/specs/example/requirements.v1.json",
			},
		},
		"policy": map[string]any{
			"environmentPolicy": map[string]any{
				"liveGithubRequiredClasses":  []any{},
				"localSecretRequiredClasses": []any{},
			},
			"packageNamePattern": nil,
		},
	}
}
