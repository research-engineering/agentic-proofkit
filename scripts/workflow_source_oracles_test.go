package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

func TestWorkflowsUseExplicitHostedRunnerLabels(t *testing.T) {
	for _, path := range workflowPathsForTest(t) {
		t.Run(filepath.Base(path), func(t *testing.T) {
			workflow := readWorkflowForTest(t, path)
			for jobID, job := range workflow.Jobs {
				for _, label := range runnerLabels(job.RunsOn) {
					if strings.HasSuffix(label, "-latest") {
						t.Fatalf("%s job %q uses floating hosted runner label %q", path, jobID, label)
					}
				}
			}
		})
	}
}

func TestWorkflowClosedKeyAdmission(t *testing.T) {
	paths := workflowPathsForTest(t)
	actualPaths := make([]string, 0, len(paths))
	for _, path := range paths {
		relative := strings.TrimPrefix(filepath.ToSlash(path), "../")
		actualPaths = append(actualPaths, relative)
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		if err := validateWorkflowClosedKeys(path, raw); err != nil {
			t.Fatalf("owner workflow %s: %v", path, err)
		}
	}
	if !reflect.DeepEqual(actualPaths, admittedWorkflowPaths) {
		t.Fatalf("closed-key workflow inventory=%v, want exact %v", actualPaths, admittedWorkflowPaths)
	}

	ciPath := filepath.Join("..", ".github", "workflows", "ci.yml")
	ciRaw := readWorkflowBytesForTest(t, ciPath)
	for _, mutant := range []struct {
		name      string
		anchor    string
		insertion string
	}{
		{name: "workflow run-name", anchor: "name: ci\n", insertion: "run-name: shadow\n"},
		{name: "workflow unknown key", anchor: "name: ci\n", insertion: "proofkit-shadow: true\n"},
		{name: "workflow duplicate key", anchor: "name: ci\n", insertion: "name: shadow\n"},
		{name: "workflow merge key", anchor: "name: ci\n", insertion: "<<: {}\n"},
		{name: "jobs duplicate key", anchor: "  source-quality:\n", insertion: "    steps: []\n  source-quality:\n"},
		{name: "jobs merge key", anchor: "jobs:\n", insertion: "  <<: {}\n"},
		{name: "jobs non-string key", anchor: "jobs:\n", insertion: "  ? [shadow]\n  : {steps: []}\n"},
	} {
		t.Run(mutant.name, func(t *testing.T) {
			assertClosedWorkflowMutationRejected(t, ciPath, ciRaw, mutant.anchor, mutant.anchor+mutant.insertion)
		})
	}

	jobMutants := []struct {
		name      string
		insertion string
	}{
		{name: "container", insertion: "    container: attacker.example/proofkit-shadow:latest\n"},
		{name: "strategy", insertion: "    strategy:\n      fail-fast: false\n"},
		{name: "services", insertion: "    services: {}\n"},
		{name: "outputs", insertion: "    outputs: {}\n"},
		{name: "concurrency", insertion: "    concurrency: shadow\n"},
		{name: "environment", insertion: "    environment: shadow\n"},
		{name: "defaults", insertion: "    defaults:\n      run:\n        shell: bash\n"},
		{name: "continue-on-error", insertion: "    continue-on-error: false\n"},
		{name: "reusable uses", insertion: "    uses: ./.github/workflows/shadow.yml\n"},
		{name: "reusable with", insertion: "    with: {}\n"},
		{name: "reusable secrets", insertion: "    secrets: inherit\n"},
		{name: "duplicate", insertion: "    name: shadow\n"},
		{name: "merge", insertion: "    <<: {}\n"},
		{name: "unknown", insertion: "    proofkit-shadow: true\n"},
	}
	for _, job := range []struct {
		name   string
		anchor string
	}{
		{name: "producer", anchor: "  source-quality:\n"},
		{name: "aggregate", anchor: "  ci-required-gate:\n"},
	} {
		for _, mutant := range jobMutants {
			t.Run(job.name+" "+mutant.name, func(t *testing.T) {
				assertClosedWorkflowMutationRejected(
					t,
					ciPath,
					ciRaw,
					job.anchor,
					job.anchor+mutant.insertion,
				)
			})
		}
	}

	stepMutants := []struct {
		name      string
		insertion string
	}{
		{name: "continue-on-error", insertion: "        continue-on-error: false\n"},
		{name: "shell", insertion: "        shell: bash {0} || true\n"},
		{name: "timeout-minutes", insertion: "        timeout-minutes: 1\n"},
		{name: "working-directory", insertion: "        working-directory: shadow\n"},
		{name: "duplicate", insertion: "        name: shadow\n"},
		{name: "merge", insertion: "        <<: {}\n"},
		{name: "unknown", insertion: "        proofkit-shadow: true\n"},
	}
	for _, step := range []struct {
		name   string
		anchor string
	}{
		{name: "producer", anchor: "      - name: Checkout\n"},
		{name: "aggregate", anchor: "      - name: Verify required quality results\n"},
	} {
		for _, mutant := range stepMutants {
			t.Run(step.name+" step "+mutant.name, func(t *testing.T) {
				assertClosedWorkflowMutationRejected(
					t,
					ciPath,
					ciRaw,
					step.anchor,
					step.anchor+mutant.insertion,
				)
			})
		}
	}

	releasePath := filepath.Join("..", ".github", "workflows", "release.yml")
	releaseRaw := readWorkflowBytesForTest(t, releasePath)
	for _, mutant := range []struct {
		name        string
		old         string
		replacement string
	}{
		{
			name:        "environment on unowned job",
			old:         "  candidate:\n",
			replacement: "  candidate:\n    environment: shadow\n",
		},
		{
			name:        "publish environment wrong scalar",
			old:         "    environment: npm-production\n",
			replacement: "    environment: shadow\n",
		},
		{
			name:        "publish environment wrong kind",
			old:         "    environment: npm-production\n",
			replacement: "    environment:\n      name: npm-production\n",
		},
		{
			name:        "pypi environment wrong name",
			old:         "      name: pypi\n",
			replacement: "      name: shadow\n",
		},
		{
			name:        "pypi environment wrong url",
			old:         "      url: https://pypi.org/p/agentic-proofkit\n",
			replacement: "      url: https://example.invalid/shadow\n",
		},
		{
			name:        "pypi environment surplus",
			old:         "      url: https://pypi.org/p/agentic-proofkit\n",
			replacement: "      url: https://pypi.org/p/agentic-proofkit\n      proofkit-shadow: true\n",
		},
		{
			name:        "publish environment missing",
			old:         "    environment: npm-production\n",
			replacement: "",
		},
	} {
		t.Run(mutant.name, func(t *testing.T) {
			assertClosedWorkflowMutationRejected(t, releasePath, releaseRaw, mutant.old, mutant.replacement)
		})
	}
}

func readWorkflowBytesForTest(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(raw)
}

func assertClosedWorkflowMutationRejected(
	t *testing.T,
	path string,
	owner string,
	old string,
	replacement string,
) {
	t.Helper()
	mutated := strings.Replace(owner, old, replacement, 1)
	if mutated == owner {
		t.Fatalf("workflow mutation did not change %s", path)
	}
	if err := validateWorkflowClosedKeys(path, []byte(mutated)); err == nil {
		t.Fatalf("closed-key workflow oracle admitted mutation in %s", path)
	}
}

func workflowPathsForTest(t *testing.T) []string {
	t.Helper()
	patterns := []string{
		filepath.Join("..", ".github", "workflows", "*.yml"),
		filepath.Join("..", ".github", "workflows", "*.yaml"),
	}
	var paths []string
	for _, pattern := range patterns {
		matches, err := filepath.Glob(pattern)
		if err != nil {
			t.Fatalf("glob workflows with %s: %v", pattern, err)
		}
		paths = append(paths, matches...)
	}
	sort.Strings(paths)
	if len(paths) == 0 {
		t.Fatalf("no workflow files found")
	}
	return paths
}

func TestWorkflowExternalActionsUseFullCommitSHAs(t *testing.T) {
	if err := validateWorkflowActionPins(filepath.Join("..")); err != nil {
		t.Fatal(err)
	}
	base := readWorkflowForTest(t, filepath.Join("..", ".github", "workflows", "ci.yml"))
	for _, reference := range []string{"actions/checkout@v7", "actions/checkout@3d3c42e"} {
		t.Run(reference, func(t *testing.T) {
			workflow := cloneWorkflow(t, base)
			job := workflow.Jobs["source-quality"]
			job.Steps[0].Uses = reference
			workflow.Jobs["source-quality"] = job
			if err := validateWorkflowActionReferences(workflow); err == nil {
				t.Fatalf("unpinned action reference %q was admitted", reference)
			}
		})
	}
	for _, reference := range []string{
		"./scripts/shadow-action",
		"./.github/actions/../shadow-action",
		`.\\.github\\actions\\shadow-action`,
	} {
		t.Run(reference, func(t *testing.T) {
			if err := validateActionReference(reference); err == nil {
				t.Fatalf("escaping local action reference %q was admitted", reference)
			}
		})
	}
}

func TestRootCheckRetainsRequiredProofGates(t *testing.T) {
	scripts := readPackageScriptsForTest(t)
	if err := validateRootCheckScript(scripts["check"]); err != nil {
		t.Fatal(err)
	}
	for _, removed := range []string{"npm run compact-contract:check", "npm run receipt-contract:check", "npm run spec-tree-contract:check", "npm run graph-contract:check", "npm run boundary-contract:check", "npm run go:check", "npm run browser:check", "npm run package:artifact"} {
		mutant := strings.Replace(scripts["check"], " && "+removed, "", 1)
		if err := validateRootCheckScript(mutant); err == nil {
			t.Fatalf("check oracle admitted removal of %q", removed)
		}
	}
}

func validateRootCheckScript(script string) error {
	if script != "npm run npm:version && npm run source-hygiene && npm run command-contract:check && npm run command-family:check && npm run text-policy && npm run mermaid:check && npm run go:check && npm run compact-contract:check && npm run receipt-contract:check && npm run spec-tree-contract:check && npm run graph-contract:check && npm run boundary-contract:check && npm run browser:check && npm run package:artifact && npm run self:receipt && npm run self:coverage && npm run release:closeout" {
		return errors.New("root check must retain the exact ordered AND-only proof gates")
	}
	return nil
}

func TestReceiptSchemaGateWiring(t *testing.T) {
	scripts := readPackageScriptsForTest(t)
	workflow := readWorkflowForTest(t, filepath.Join("..", ".github", "workflows", "ci.yml"))
	validate := func(commands map[string]string, source githubWorkflow) error {
		if commands["receipt-contract:check"] != "node --test scripts/receipt-structure.test.mjs scripts/receipt-admission-structure.test.mjs" {
			return errors.New("receipt gate must execute its independent schema witness")
		}
		if err := validateRootCheckScript(commands["check"]); err != nil {
			return err
		}
		return validateCIRequiredAggregate(source)
	}
	if err := validate(scripts, workflow); err != nil {
		t.Fatal(err)
	}
	for _, mutation := range []string{"local-noop", "missing-admission", "missing-currentness-trust", "CI-removed", "CI-noop"} {
		commands, source := maps.Clone(scripts), cloneWorkflow(t, workflow)
		job := source.Jobs["source-quality"]
		index, err := uniqueStepIndex(job.Steps, "Verify receipt contract structure")
		if err != nil || index < 0 {
			t.Fatal("receipt step is absent or ambiguous")
		}
		switch mutation {
		case "local-noop":
			commands["receipt-contract:check"] = "true"
		case "missing-admission":
			commands["receipt-contract:check"] = "node --test scripts/receipt-structure.test.mjs"
		case "missing-currentness-trust":
			commands["receipt-contract:check"] = "node --test scripts/receipt-admission-structure.test.mjs"
		case "CI-removed":
			job.Steps = append(job.Steps[:index], job.Steps[index+1:]...)
		case "CI-noop":
			job.Steps[index].Run = "true"
		}
		source.Jobs["source-quality"] = job
		if validate(commands, source) == nil {
			t.Fatalf("receipt gate mutation survived: %s", mutation)
		}
	}
}

func TestSpecTreeSchemaGateWiring(t *testing.T) {
	assertSchemaGateWiring(t, "spec-tree-contract:check", "Verify spec tree contract structure", "scripts/spec-tree-structure.test.mjs")
}

func TestGraphSchemaGateWiring(t *testing.T) {
	assertSchemaGateWiring(t, "graph-contract:check", "Verify graph contract structure", "scripts/graph-structure.test.mjs")
}

func TestBoundarySchemaGateWiring(t *testing.T) {
	assertSchemaGateWiring(t, "boundary-contract:check", "Verify boundary contract structures", "scripts/boundary-structure.test.mjs", "scripts/report-admission-structure.test.mjs", "scripts/workspace-structure.test.mjs", "scripts/public-api-structure.test.mjs", "scripts/proof-routing-structure.test.mjs", "scripts/selective-proof-structure.test.mjs", "scripts/impact-structure.test.mjs", "scripts/inventory-coverage-structure.test.mjs", "scripts/explicit-input-structure.test.mjs", "scripts/bootstrap-structure.test.mjs", "scripts/generated-starter-structure.test.mjs", "scripts/overview-claims-structure.test.mjs", "scripts/authority-guard-structure.test.mjs", "scripts/release-classification-structure.test.mjs", "scripts/consumer-evidence-structure.test.mjs", "scripts/proof-lookup-structure.test.mjs", "scripts/materialization-structure.test.mjs", "scripts/integration-structure.test.mjs", "scripts/project-status-structure.test.mjs", "scripts/gradual-adoption-structure.test.mjs", "scripts/scaffold-doctor-structure.test.mjs", "scripts/profile-registry-structure.test.mjs", "scripts/browser-server-structure.test.mjs", "scripts/admission-records-structure.test.mjs", "scripts/agent-workflow-structure.test.mjs", "scripts/adoption-envelope-structure.test.mjs", "scripts/source-conversion-structure.test.mjs", "scripts/schema-definitions.test.mjs", "scripts/schema-completeness.test.mjs", "scripts/cli-process.test.mjs")
}

func assertSchemaGateWiring(t *testing.T, gate, step string, witnesses ...string) {
	t.Helper()
	scripts := readPackageScriptsForTest(t)
	workflow := readWorkflowForTest(t, filepath.Join("..", ".github", "workflows", "ci.yml"))
	validate := func(commands map[string]string, source githubWorkflow) error {
		if commands[gate] != "node --test "+strings.Join(witnesses, " ") {
			return errors.New("schema gate must execute its independent witness")
		}
		if err := validateRootCheckScript(commands["check"]); err != nil {
			return err
		}
		return validateCIRequiredAggregate(source)
	}
	if err := validate(scripts, workflow); err != nil {
		t.Fatal(err)
	}
	for _, witness := range witnesses {
		commands := maps.Clone(scripts)
		commands[gate] = strings.Replace(commands[gate], " "+witness, "", 1)
		if commands[gate] == scripts[gate] || validate(commands, workflow) == nil {
			t.Fatalf("%s gate lost-witness mutation survived: %s", gate, witness)
		}
	}
	for _, mutation := range []string{"local-noop", "root-removed", "CI-removed", "CI-noop"} {
		commands, source := maps.Clone(scripts), cloneWorkflow(t, workflow)
		job := source.Jobs["source-quality"]
		index, err := uniqueStepIndex(job.Steps, step)
		if err != nil || index < 0 {
			t.Fatal("schema step is absent or ambiguous")
		}
		switch mutation {
		case "local-noop":
			commands[gate] = "true"
		case "root-removed":
			commands["check"] = strings.Replace(commands["check"], " && npm run "+gate, "", 1)
		case "CI-removed":
			job.Steps = append(job.Steps[:index], job.Steps[index+1:]...)
		case "CI-noop":
			job.Steps[index].Run = "true"
		}
		source.Jobs["source-quality"] = job
		if validate(commands, source) == nil {
			t.Fatalf("%s gate mutation survived: %s", gate, mutation)
		}
	}
}

func TestGoDependencyGateWiring(t *testing.T) {
	scripts := readPackageScriptsForTest(t)
	workflow := readWorkflowForTest(t, filepath.Join("..", ".github", "workflows", "ci.yml"))
	if err := validateGoDependencyGate(scripts, workflow); err != nil {
		t.Fatal(err)
	}
	for _, mutant := range []struct {
		name, key, value string
	}{
		{"missing tidy", "go:deps", "go mod verify"},
		{"missing verify", "go:deps", "go mod tidy -diff"},
		{"mutating tidy", "go:deps", "go mod tidy && go mod verify"},
		{"ignored tidy failure", "go:deps", "go mod tidy -diff; go mod verify"},
		{"ignored gate failure", "go:deps", scripts["go:deps"] + " || true"},
		{"text-only gate", "go:deps", "echo 'go mod tidy -diff && go mod verify'"},
		{"reversed dependency checks", "go:deps", "go mod verify && go mod tidy -diff"},
		{"missing local gate", "go:check", strings.Replace(scripts["go:check"], " && npm run go:deps", "", 1)},
		{"late local gate", "go:check", strings.Replace(scripts["go:check"], "npm run go:deps && npm run go:test", "npm run go:test && npm run go:deps", 1)},
		{"ignored local failure", "go:check", strings.Replace(scripts["go:check"], "npm run go:deps &&", "npm run go:deps;", 1)},
		{"missing root gate", "check", strings.Replace(scripts["check"], " && npm run go:check", "", 1)},
		{"masked root failure", "check", scripts["check"] + " && true || true"},
		{"root extra command", "check", scripts["check"] + " && true"},
		{"root semicolon", "check", strings.Replace(scripts["check"], " && ", "; ", 1)},
		{"root reorder", "check", strings.Replace(scripts["check"], "npm run npm:version && npm run source-hygiene", "npm run source-hygiene && npm run npm:version", 1)},
	} {
		t.Run(mutant.name, func(t *testing.T) {
			changed := maps.Clone(scripts)
			if changed[mutant.key] == mutant.value {
				t.Fatal("mutation did not change owner script")
			}
			changed[mutant.key] = mutant.value
			if err := validateGoDependencyGate(changed, workflow); err == nil {
				t.Fatal("dependency gate oracle admitted changed script")
			}
		})
	}
	// Independent keys cover the protected chains and upstream CI npm gates.
	for _, gate := range []string{
		"check", "npm:version", "source-hygiene", "command-contract:check",
		"compact-contract:check", "receipt-contract:check", "spec-tree-contract:check", "graph-contract:check", "boundary-contract:check",
		"command-family:check", "text-policy", "mermaid:check", "go:check",
		"browser:check", "package:artifact", "self:receipt", "self:coverage",
		"release:closeout", "go:fmt", "go:deps", "go:test", "go:vet",
		"go:staticcheck", "go:actionlint", "go:vulncheck", "browser:static-check",
	} {
		for _, prefix := range []string{"pre", "post"} {
			for _, value := range []struct{ name, body string }{
				{"empty", ""}, {"no-op", "true"}, {"mutating", "go mod tidy"},
			} {
				hook := prefix + gate
				t.Run("npm hooks/"+hook+"/"+value.name, func(t *testing.T) {
					changed := maps.Clone(scripts)
					changed[hook] = value.body
					if err := validateGoDependencyGate(changed, workflow); err == nil {
						t.Fatalf("dependency gate oracle admitted hook key %q", hook)
					}
				})
			}
		}
	}
	for _, key := range []string{"docs", "predocs", "postdocs", "precheck:extra", "prego:deps:extra"} {
		t.Run("unrelated script/"+key, func(t *testing.T) {
			changed := maps.Clone(scripts)
			changed[key] = "true"
			if err := validateGoDependencyGate(changed, workflow); err != nil {
				t.Fatalf("bounded dependency oracle claimed unrelated script %q: %v", key, err)
			}
		})
	}
	for _, mutation := range []string{"missing", "duplicate", "text only", "late", "condition", "continue on error"} {
		t.Run("CI "+mutation, func(t *testing.T) {
			changed := cloneWorkflow(t, workflow)
			job := changed.Jobs["source-quality"]
			index, err := uniqueStepIndex(job.Steps, "Verify Go dependency consistency")
			if err != nil || index < 0 {
				t.Fatalf("dependency step index=%d err=%v", index, err)
			}
			switch mutation {
			case "missing":
				job.Steps = append(job.Steps[:index], job.Steps[index+1:]...)
			case "duplicate":
				job.Steps = append(job.Steps, job.Steps[index])
			case "text only":
				job.Steps[index].Run = "echo 'npm run go:deps'"
			case "late":
				testIndex, err := uniqueStepIndex(job.Steps, "Run all Go tests")
				if err != nil || testIndex < 0 {
					t.Fatalf("Go test step index=%d err=%v", testIndex, err)
				}
				job.Steps[index], job.Steps[testIndex] = job.Steps[testIndex], job.Steps[index]
			case "condition":
				job.Steps[index].If = "${{ false }}"
				job.Steps[index].ifPresent = true
			case "continue on error":
				job.Steps[index].ContinueOnError = true
				job.Steps[index].continueOnErrorPresent = true
			}
			changed.Jobs["source-quality"] = job
			if err := validateGoDependencyGate(scripts, changed); err == nil {
				t.Fatal("dependency gate oracle admitted changed CI wiring")
			}
		})
	}
}

func TestGoFormattingGatePropagatesFormatterFailures(t *testing.T) {
	shell, err := exec.LookPath("sh")
	if err != nil {
		t.Fatal(err)
	}
	script := readPackageScriptsForTest(t)["go:fmt"]
	run := func(t *testing.T, command string, formatter string, exists bool) (bool, string, string) {
		t.Helper()
		root := t.TempDir()
		root, err := filepath.EvalSymlinks(root)
		if err != nil {
			t.Fatal(err)
		}
		if exists {
			if err := os.WriteFile(filepath.Join(root, "gofmt"), []byte("#!/bin/sh\n"+formatter), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		process := exec.Command(shell, "-c", command)
		process.Dir = root
		process.Env = []string{"PATH=" + root, "PROOFKIT_TEST_ROOT=" + root}
		var stdout, stderr strings.Builder
		process.Stdout, process.Stderr = &stdout, &stderr
		err = process.Run()
		if err != nil {
			var exit *exec.ExitError
			if !errors.As(err, &exit) {
				t.Fatalf("format gate did not execute: %v", err)
			}
		}
		return err == nil, stdout.String(), stderr.String()
	}
	for _, item := range []struct {
		name, formatter, stderr string
		exists, passes          bool
	}{
		{name: "formatted", formatter: "test \"$PWD\" = \"$PROOFKIT_TEST_ROOT\" && test \"$#\" -eq 4 && test \"$1\" = -l && test \"$2\" = cmd && test \"$3\" = internal && test \"$4\" = scripts\n", exists: true, passes: true},
		{name: "unformatted", formatter: "printf 'cmd/unformatted.go\\n'\nexit 0\n", exists: true},
		{name: "silent failure", formatter: "exit 2\n", exists: true},
		{name: "syntax failure", formatter: "printf 'synthetic syntax failure\\n' >&2\nexit 2\n", stderr: "synthetic syntax failure\n", exists: true},
		{name: "partial output failure", formatter: "printf 'cmd/unformatted.go\\n'\nexit 2\n", exists: true},
		{name: "missing formatter"},
	} {
		t.Run(item.name, func(t *testing.T) {
			got, stdout, stderr := run(t, script, item.formatter, item.exists)
			if got != item.passes {
				t.Fatalf("format gate passed = %v, want %v", got, item.passes)
			}
			if stdout != "" || (item.exists && stderr != item.stderr) {
				t.Fatalf("format gate stdout=%q stderr=%q, want empty stdout and stderr=%q", stdout, stderr, item.stderr)
			}
		})
	}
	const masked = `test -z "$(gofmt -l cmd internal scripts)"`
	if passed, _, _ := run(t, masked, "exit 2\n", true); !passed {
		t.Fatal("predecessor control no longer reproduces masked formatter failure")
	}
}

func validateGoDependencyGate(scripts map[string]string, workflow githubWorkflow) error {
	if scripts["go:deps"] != "go mod tidy -diff && go mod verify" {
		return errors.New("go:deps must fail closed on non-mutating tidy and module verification")
	}
	if scripts["go:check"] != "npm run go:fmt && npm run go:deps && npm run go:test && npm run go:vet && npm run go:staticcheck && npm run go:actionlint && npm run go:vulncheck" {
		return errors.New("go:check must retain the exact ordered Go gates")
	}
	if err := validateRootCheckScript(scripts["check"]); err != nil {
		return err
	}
	if err := validateCIRequiredAggregate(workflow); err != nil {
		return err
	}
	// Project only the already-admitted exact chains and CI steps, not arbitrary shell.
	protected := []string{"check"}
	for _, chain := range []string{scripts["check"], scripts["go:check"]} {
		for _, command := range strings.Split(chain, " && ") {
			protected = append(protected, strings.TrimPrefix(command, "npm run "))
		}
	}
	for _, step := range workflow.Jobs["source-quality"].Steps {
		if gate, ok := strings.CutPrefix(step.Run, "npm run "); ok {
			protected = append(protected, gate)
		}
	}
	for _, gate := range protected {
		for _, prefix := range []string{"pre", "post"} {
			if _, exists := scripts[prefix+gate]; exists {
				return fmt.Errorf("protected npm gate %q must omit lifecycle hook key %q", gate, prefix+gate)
			}
		}
	}
	return nil
}

func TestGoDependencyGateFailurePropagation(t *testing.T) {
	scripts := readPackageScriptsForTest(t)
	workflow := readWorkflowForTest(t, filepath.Join("..", ".github", "workflows", "ci.yml"))
	steps := workflow.Jobs["source-quality"].Steps
	index, err := uniqueStepIndex(steps, "Verify Go dependency consistency")
	if err != nil || index < 0 {
		t.Fatalf("dependency step index=%d err=%v", index, err)
	}
	const rootBeforeGo = "npm run npm:version\nnpm run source-hygiene\nnpm run command-contract:check\nnpm run command-family:check\nnpm run text-policy\nnpm run mermaid:check\nnpm run go:check\n"
	const goAfterDeps = "npm run go:test\nnpm run go:vet\nnpm run go:staticcheck\nnpm run go:actionlint\nnpm run go:vulncheck\n"
	const rootAfterGo = "npm run compact-contract:check\nnpm run receipt-contract:check\nnpm run spec-tree-contract:check\nnpm run graph-contract:check\nnpm run boundary-contract:check\nnpm run browser:check\nnpm run package:artifact\nnpm run self:receipt\nnpm run self:coverage\nnpm run release:closeout\n"
	for _, entry := range []struct {
		name, script, prefix, suffix string
		root, masked                 bool
	}{
		{"local composition", scripts["go:check"], "npm run go:fmt\n", goAfterDeps, false, false},
		{"CI source step", steps[index].Run, "", "", false, false},
		{"root composition", scripts["check"], rootBeforeGo + "npm run go:fmt\n", goAfterDeps + rootAfterGo, true, false},
		{"masked root control", scripts["check"] + " && true || true", rootBeforeGo + "npm run go:fmt\n", goAfterDeps + rootAfterGo, true, true},
	} {
		for _, failure := range []struct {
			name                                                                                 string
			tidyExit, verifyExit, goCheckExit, compactExit, receiptExit, specTreeExit, graphExit int
		}{
			{"positive control", 0, 0, 0, 0, 0, 0, 0},
			{"tidy failure", 23, 0, 0, 0, 0, 0, 0},
			{"verify failure", 0, 29, 0, 0, 0, 0, 0},
			{"Go composition failure", 0, 0, 31, 0, 0, 0, 0},
			{"compact schema failure", 0, 0, 0, 37, 0, 0, 0},
			{"receipt schema failure", 0, 0, 0, 0, 41, 0, 0},
			{"spec tree schema failure", 0, 0, 0, 0, 0, 43, 0},
			{"graph schema failure", 0, 0, 0, 0, 0, 0, 47},
		} {
			if (failure.goCheckExit != 0 || failure.compactExit != 0 || failure.receiptExit != 0 || failure.specTreeExit != 0 || failure.graphExit != 0) && !entry.root {
				continue
			}
			t.Run(entry.name+"/"+failure.name, func(t *testing.T) {
				dir := t.TempDir()
				trace := filepath.Join(dir, "trace")
				// Hook absence is proved by the separate map oracle, not emulated here.
				// Execute owner shell composition with controlled children, never real full gates.
				for name, body := range map[string]string{
					"npm": "#!/bin/sh\nprintf 'npm %s\\n' \"$*\" >> \"$TRACE\"\ncase \"$*\" in\n'run graph-contract:check') exit \"$GRAPH_EXIT\";;\n'run spec-tree-contract:check') exit \"$SPEC_TREE_EXIT\";;\n'run receipt-contract:check') exit \"$RECEIPT_EXIT\";;\n'run compact-contract:check') exit \"$COMPACT_EXIT\";;\n'run go:deps') exec /bin/sh -c \"$DEPS_SCRIPT\";;\n'run go:check') if [ \"$GO_CHECK_EXIT\" != 0 ]; then exit \"$GO_CHECK_EXIT\"; fi; exec /bin/sh -c \"$GO_CHECK_SCRIPT\";;\nesac\n",
					"go":  "#!/bin/sh\nprintf 'go %s\\n' \"$*\" >> \"$TRACE\"\ncase \"$*\" in\n'mod tidy -diff') exit \"$TIDY_EXIT\";;\n'mod verify') exit \"$VERIFY_EXIT\";;\n*) exit 91;;\nesac\n",
				} {
					if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o700); err != nil {
						t.Fatal(err)
					}
				}
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				command := exec.CommandContext(ctx, "/bin/sh", "-c", entry.script)
				command.Dir = dir
				command.Env = []string{
					"PATH=" + dir + ":/usr/bin:/bin", "TRACE=" + trace,
					"DEPS_SCRIPT=" + scripts["go:deps"],
					"GO_CHECK_SCRIPT=" + scripts["go:check"],
					"TIDY_EXIT=" + strconv.Itoa(failure.tidyExit),
					"VERIFY_EXIT=" + strconv.Itoa(failure.verifyExit),
					"GO_CHECK_EXIT=" + strconv.Itoa(failure.goCheckExit),
					"COMPACT_EXIT=" + strconv.Itoa(failure.compactExit),
					"RECEIPT_EXIT=" + strconv.Itoa(failure.receiptExit),
					"SPEC_TREE_EXIT=" + strconv.Itoa(failure.specTreeExit),
					"GRAPH_EXIT=" + strconv.Itoa(failure.graphExit),
				}
				output, runErr := command.CombinedOutput()
				wantExit := failure.tidyExit
				wantTrace := entry.prefix + "npm run go:deps\ngo mod tidy -diff\n"
				if wantExit == 0 {
					wantExit = failure.verifyExit
					wantTrace += "go mod verify\n"
				}
				if wantExit == 0 {
					wantTrace += entry.suffix
				}
				if failure.goCheckExit != 0 {
					wantExit = failure.goCheckExit
					wantTrace = rootBeforeGo
				}
				if failure.compactExit != 0 {
					wantExit = failure.compactExit
					wantTrace = rootBeforeGo + "npm run go:fmt\nnpm run go:deps\ngo mod tidy -diff\ngo mod verify\n" + goAfterDeps + "npm run compact-contract:check\n"
				}
				if failure.receiptExit != 0 {
					wantExit = failure.receiptExit
					wantTrace = rootBeforeGo + "npm run go:fmt\nnpm run go:deps\ngo mod tidy -diff\ngo mod verify\n" + goAfterDeps + "npm run compact-contract:check\nnpm run receipt-contract:check\n"
				}
				if failure.specTreeExit != 0 {
					wantExit = failure.specTreeExit
					wantTrace = rootBeforeGo + "npm run go:fmt\nnpm run go:deps\ngo mod tidy -diff\ngo mod verify\n" + goAfterDeps + "npm run compact-contract:check\nnpm run receipt-contract:check\nnpm run spec-tree-contract:check\n"
				}
				if failure.graphExit != 0 {
					wantExit = failure.graphExit
					wantTrace = rootBeforeGo + "npm run go:fmt\nnpm run go:deps\ngo mod tidy -diff\ngo mod verify\n" + goAfterDeps + "npm run compact-contract:check\nnpm run receipt-contract:check\nnpm run spec-tree-contract:check\nnpm run graph-contract:check\n"
				}
				if entry.masked {
					// The deliberately masked variant remains a negative control.
					wantExit = 0
				}
				if command.ProcessState == nil || command.ProcessState.ExitCode() != wantExit {
					t.Fatalf("exit state=%v, want %d: %v\n%s", command.ProcessState, wantExit, runErr, output)
				}
				actual, err := os.ReadFile(trace)
				if err != nil {
					t.Fatal(err)
				}
				if string(actual) != wantTrace {
					t.Fatalf("trace=%q, want %q", actual, wantTrace)
				}
				if entry.masked {
					changed := maps.Clone(scripts)
					changed["check"] = entry.script
					if err := validateGoDependencyGate(changed, workflow); err == nil {
						t.Fatal("oracle admitted the root control that masks nonzero child exits")
					}
				}
			})
		}
	}
}

// goTestGateCommand is the Go test gate. Go's test cache replays a passing
// package result while the test binary, the files the test process opened and
// the environment variables it read are unchanged. Files read only by a child
// process, such as a node script, git or a built CLI, are not part of that
// key, so a cached pass can outlive a change that fails the test. -count=1 is
// the flag Go documents for disabling the test cache.
const goTestGateCommand = "go test -count=1 ./..."

const goTestGateWitness = "proofkit.go-test"

func TestGoTestGateExecutesEveryPackageOnTheTreeUnderTest(t *testing.T) {
	scripts := readPackageScriptsForTest(t)
	plan, bindings := readGoTestGateRecordsForTest(t)
	if err := validateGoTestGate(scripts, plan, bindings); err != nil {
		t.Fatal(err)
	}
	for _, mutation := range []struct {
		name  string
		apply func(scripts map[string]string, command, bound map[string]any)
	}{
		{"script replays cached verdicts", func(scripts map[string]string, _, _ map[string]any) { scripts["go:test"] = "go test ./..." }},
		{"witness argv replays cached verdicts", func(_ map[string]string, command, _ map[string]any) {
			command["argv"] = []any{"go", "test", "./..."}
		}},
		{"bound command replays cached verdicts", func(_ map[string]string, _, bound map[string]any) { bound["command"] = "go test ./..." }},
		{"every site replays cached verdicts", func(scripts map[string]string, command, bound map[string]any) {
			scripts["go:test"], command["argv"], bound["command"] = "go test ./...", []any{"go", "test", "./..."}, "go test ./..."
		}},
		{"script repeats each test", func(scripts map[string]string, _, _ map[string]any) { scripts["go:test"] = "go test -count=2 ./..." }},
		{"script masks failure", func(scripts map[string]string, _, _ map[string]any) { scripts["go:test"] += " || true" }},
		{"witness argv runs fewer packages", func(_ map[string]string, command, _ map[string]any) {
			command["argv"] = []any{"go", "test", "-count=1", "./internal/..."}
		}},
		{"bound command runs fewer packages", func(_ map[string]string, _, bound map[string]any) {
			bound["command"] = "go test -count=1 ./internal/..."
		}},
	} {
		t.Run(mutation.name, func(t *testing.T) {
			changedScripts := maps.Clone(scripts)
			changedPlan, changedBindings := cloneLegacyWitnessRecord(t, plan), cloneLegacyWitnessRecord(t, bindings)
			command, err := goTestGateRecord(changedPlan["commands"], "id")
			if err != nil {
				t.Fatal(err)
			}
			bound, err := goTestGateRecord(changedBindings["witnessCommands"], "commandId")
			if err != nil {
				t.Fatal(err)
			}
			mutation.apply(changedScripts, command, bound)
			if err := validateGoTestGate(changedScripts, changedPlan, changedBindings); err == nil {
				t.Fatal("Go test gate oracle admitted the mutation")
			}
		})
	}
}

// validateGoTestGate requires the go:test script, the proofkit.go-test witness
// argv and the command bound to that witness to be the same uncached command.
func validateGoTestGate(scripts map[string]string, plan, bindings map[string]any) error {
	if scripts["go:test"] != goTestGateCommand {
		return fmt.Errorf("go:test must be %q, which executes every package instead of replaying cached verdicts", goTestGateCommand)
	}
	command, err := goTestGateRecord(plan["commands"], "id")
	if err != nil {
		return err
	}
	want := []any{}
	for _, field := range strings.Fields(scripts["go:test"]) {
		want = append(want, field)
	}
	if !reflect.DeepEqual(command["argv"], want) {
		return fmt.Errorf("%s argv must be the go:test command %q", goTestGateWitness, scripts["go:test"])
	}
	bound, err := goTestGateRecord(bindings["witnessCommands"], "commandId")
	if err != nil {
		return err
	}
	if bound["command"] != scripts["go:test"] {
		return fmt.Errorf("the command bound to %s must be the go:test command %q", goTestGateWitness, scripts["go:test"])
	}
	return nil
}

func goTestGateRecord(raw any, key string) (map[string]any, error) {
	rows, ok := raw.([]any)
	if !ok {
		return nil, fmt.Errorf("%s record collection is absent", goTestGateWitness)
	}
	var found map[string]any
	for _, raw := range rows {
		if row, ok := raw.(map[string]any); ok && row[key] == goTestGateWitness {
			if found != nil {
				return nil, fmt.Errorf("duplicate %s record", goTestGateWitness)
			}
			found = row
		}
	}
	if found == nil {
		return nil, fmt.Errorf("missing %s record", goTestGateWitness)
	}
	return found, nil
}

func readGoTestGateRecordsForTest(t *testing.T) (map[string]any, map[string]any) {
	t.Helper()
	plan, err := readJSONObject(filepath.Join("..", "proofkit", "witness-plan.json"))
	if err != nil {
		t.Fatal(err)
	}
	bindings, err := readJSONObject(filepath.Join("..", "proofkit", "requirement-bindings.json"))
	if err != nil {
		t.Fatal(err)
	}
	return plan, bindings
}

// Every Go test invocation that the package scripts, the witness plan or a
// file under .github declares sets -count=, which is not a cacheable test flag,
// so none of their verdicts can be replayed from Go's test cache.
func TestDeclaredGoTestInvocationsBypassTheTestCache(t *testing.T) {
	scripts := readPackageScriptsForTest(t)
	plan, _ := readGoTestGateRecordsForTest(t)
	github := map[string]string{}
	err := filepath.WalkDir(filepath.Join("..", ".github"), func(path string, entry os.DirEntry, err error) error {
		if err != nil || entry.IsDir() || (filepath.Ext(path) != ".yml" && filepath.Ext(path) != ".yaml") {
			return err
		}
		content, err := os.ReadFile(path)
		github[filepath.ToSlash(strings.TrimPrefix(path, ".."+string(filepath.Separator)))] = string(content)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	sites, err := uncachedGoTestSites(scripts, plan, github)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("uncached Go test sites: %v", sites)
	for _, want := range []string{"package.json go:test", "package.json go:bench", "proofkit/witness-plan.json proofkit.go-test", "proofkit/witness-plan.json proofkit.transaction-legacy-positive"} {
		if !slices.Contains(sites, want) {
			t.Fatalf("uncached Go test sites %v lack %s", sites, want)
		}
	}
	workflowSites := 0
	for _, site := range sites {
		if strings.HasPrefix(site, ".github/workflows/ci.yml:") {
			workflowSites++
		}
	}
	if workflowSites < 5 {
		t.Fatalf("uncached Go test sites %v name %d ci.yml lines, want the five direct go test steps", sites, workflowSites)
	}
	for _, mutation := range []struct {
		name  string
		apply func(scripts map[string]string, plan map[string]any, github map[string]string)
	}{
		{"script", func(scripts map[string]string, _ map[string]any, _ map[string]string) {
			scripts["go:bench"] = strings.Replace(scripts["go:bench"], " -count=10", "", 1)
		}},
		{"chained script", func(scripts map[string]string, _ map[string]any, _ map[string]string) {
			scripts["go:extra"] = "npm run go:fmt && go test ./internal/kernel/..."
		}},
		{"witness argv", func(_ map[string]string, plan map[string]any, _ map[string]string) {
			for _, raw := range plan["commands"].([]any) {
				command := raw.(map[string]any)
				if command["id"] == legacyUnicodeWitness {
					command["argv"] = slices.DeleteFunc(slices.Clone(command["argv"].([]any)), func(field any) bool { return field == "-count=1" })
				}
			}
		}},
		{"workflow step", func(_ map[string]string, _ map[string]any, github map[string]string) {
			path := ".github/workflows/ci.yml"
			github[path] = strings.Replace(github[path], "-run '^TestDeletionRejectsDifferentFilesystemBeforeControlMutation$' -count=1", "-run '^TestDeletionRejectsDifferentFilesystemBeforeControlMutation$'", 1)
		}},
		{"composite action", func(_ map[string]string, _ map[string]any, github map[string]string) {
			github[".github/actions/extra/action.yml"] = "runs:\n  using: composite\n  steps:\n    - run: go test ./...\n      shell: bash\n"
		}},
	} {
		t.Run(mutation.name, func(t *testing.T) {
			changedScripts, changedPlan, changedGitHub := maps.Clone(scripts), cloneLegacyWitnessRecord(t, plan), maps.Clone(github)
			mutation.apply(changedScripts, changedPlan, changedGitHub)
			if reflect.DeepEqual(changedScripts, scripts) && reflect.DeepEqual(changedPlan, plan) && reflect.DeepEqual(changedGitHub, github) {
				t.Fatal("mutation did not change a declared invocation")
			}
			if _, err := uncachedGoTestSites(changedScripts, changedPlan, changedGitHub); err == nil {
				t.Fatal("cached Go test invocation was admitted")
			}
		})
	}
}

// uncachedGoTestSites returns every declared Go test invocation and fails on
// one without a -count= flag. Shell text is split into commands at newlines,
// ;, | and &&, and a command is a Go test invocation when two adjacent fields
// are go and test.
func uncachedGoTestSites(scripts map[string]string, plan map[string]any, github map[string]string) ([]string, error) {
	sites := []string{}
	check := func(site string, fields []string) error {
		for _, field := range fields {
			if strings.HasPrefix(field, "-count=") {
				sites = append(sites, site)
				return nil
			}
		}
		return fmt.Errorf("%s runs %q without -count=, so Go may replay a cached verdict", site, strings.Join(fields, " "))
	}
	shellCommands := func(text string) [][]string {
		commands := [][]string{}
		for _, segment := range regexp.MustCompile(`\n|;|\|`).Split(strings.ReplaceAll(text, "&&", ";"), -1) {
			fields := strings.Fields(segment)
			for index := 0; index+1 < len(fields); index++ {
				if fields[index] == "go" && fields[index+1] == "test" {
					commands = append(commands, fields[index:])
					break
				}
			}
		}
		return commands
	}
	for _, name := range slices.Sorted(maps.Keys(scripts)) {
		for _, command := range shellCommands(scripts[name]) {
			if err := check("package.json "+name, command); err != nil {
				return nil, err
			}
		}
	}
	commands, _ := plan["commands"].([]any)
	for _, raw := range commands {
		command, _ := raw.(map[string]any)
		argv, _ := command["argv"].([]any)
		if len(argv) < 2 || argv[0] != "go" || argv[1] != "test" {
			continue
		}
		fields := []string{}
		for _, field := range argv {
			text, _ := field.(string)
			fields = append(fields, text)
		}
		if err := check(fmt.Sprintf("proofkit/witness-plan.json %v", command["id"]), fields); err != nil {
			return nil, err
		}
	}
	for _, path := range slices.Sorted(maps.Keys(github)) {
		for number, line := range strings.Split(github[path], "\n") {
			for _, command := range shellCommands(line) {
				if err := check(fmt.Sprintf("%s:%d", path, number+1), command); err != nil {
					return nil, err
				}
			}
		}
	}
	return sites, nil
}

func TestExistingReleasePathIsReadOnlyAndFailsOnDrift(t *testing.T) {
	workflow := readWorkflowForTest(t, filepath.Join("..", ".github", "workflows", "release.yml"))
	job := workflow.Jobs["release-assets"]
	index, err := uniqueStepIndex(job.Steps, "Create GitHub Release")
	if err != nil || index < 0 {
		t.Fatalf("locate release step: index=%d err=%v", index, err)
	}
	run := job.Steps[index].Run
	if err := validateExistingReleasePath(run); err != nil {
		t.Fatalf("owner existing-release path: %v", err)
	}
	cases := []struct {
		name   string
		mutate func(string) string
	}{
		{name: "upload", mutate: func(value string) string {
			return strings.Replace(value, "gh release download", "gh release upload", 1)
		}},
		{name: "edit", mutate: func(value string) string { return strings.Replace(value, "gh release view", "gh release edit", 1) }},
		{name: "delete", mutate: func(value string) string { return strings.Replace(value, "gh release view", "gh release delete", 1) }},
		{name: "api", mutate: func(value string) string { return strings.Replace(value, "gh release view", "gh api", 1) }},
		{name: "curl", mutate: func(value string) string {
			return strings.Replace(value, "gh release view", "curl https://example.invalid", 1)
		}},
		{name: "indirection", mutate: func(value string) string {
			return strings.Replace(value, "gh release view", `release_client=\"gh release view\"; $release_client`, 1)
		}},
		{name: "extra command", mutate: func(value string) string {
			return strings.Replace(value, "existing_dir=", "echo mutate\nexisting_dir=", 1)
		}},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			if err := validateExistingReleasePath(test.mutate(run)); err == nil {
				t.Fatal("mutated existing-release path was admitted")
			}
		})
	}
}

func runnerLabels(raw any) []string {
	switch value := raw.(type) {
	case nil:
		return nil
	case string:
		return []string{value}
	case []any:
		result := make([]string, 0, len(value))
		for _, item := range value {
			if text, ok := item.(string); ok {
				result = append(result, text)
			}
		}
		sort.Strings(result)
		return result
	default:
		return nil
	}
}

var externalActionReference = regexp.MustCompile(`^[^/@[:space:]]+/[^@[:space:]]+@[0-9a-f]{40}$`)

var admittedWorkflowPaths = []string{
	".github/workflows/ci.yml",
	".github/workflows/codeql.yml",
	".github/workflows/osv-scanner.yml",
	".github/workflows/release.yml",
	".github/workflows/scorecard-publish.yml",
	".github/workflows/scorecard.yml",
	".github/workflows/semantic-diff.yml",
}

func validateWorkflowActionPins(root string) error {
	directory := filepath.Join(root, ".github", "workflows")
	entries, err := os.ReadDir(directory)
	if err != nil {
		return err
	}
	actual := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".yml") {
			return fmt.Errorf("unadmitted workflow entry %s", entry.Name())
		}
		actual = append(actual, filepath.ToSlash(filepath.Join(".github", "workflows", entry.Name())))
	}
	sort.Strings(actual)
	if !reflect.DeepEqual(actual, admittedWorkflowPaths) {
		return fmt.Errorf("workflow inventory=%v, want exact %v", actual, admittedWorkflowPaths)
	}
	for _, relative := range actual {
		content, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(relative)))
		if err != nil {
			return err
		}
		var workflow githubWorkflow
		if err := yaml.Unmarshal(content, &workflow); err != nil {
			return fmt.Errorf("parse %s: %w", relative, err)
		}
		if err := validateWorkflowActionReferences(workflow); err != nil {
			return fmt.Errorf("%s: %w", relative, err)
		}
	}
	return nil
}

func validateWorkflowActionReferences(workflow githubWorkflow) error {
	for jobID, job := range workflow.Jobs {
		if job.Uses != "" {
			if err := validateActionReference(job.Uses); err != nil {
				return fmt.Errorf("job %s: %w", jobID, err)
			}
		}
		for index, step := range job.Steps {
			if step.Uses == "" {
				continue
			}
			if err := validateActionReference(step.Uses); err != nil {
				return fmt.Errorf("job %s step %d: %w", jobID, index, err)
			}
		}
	}
	return nil
}

func validateActionReference(reference string) error {
	if strings.HasPrefix(reference, "./") {
		relative := strings.TrimPrefix(reference, "./")
		clean := filepath.ToSlash(filepath.Clean(filepath.FromSlash(relative)))
		if clean != relative || !strings.HasPrefix(relative, ".github/actions/") || strings.Contains(reference, `\`) {
			return fmt.Errorf("local action reference %q is not repository-confined", reference)
		}
		return nil
	}
	if !externalActionReference.MatchString(reference) {
		return fmt.Errorf("external action reference %q must use a full lowercase 40-hex commit", reference)
	}
	return nil
}

const existingReleaseReadOnlyBlockSHA256 = "b80fff2c67ae5b02d78f39e3551b18dc75b94800ebf0812063e07952342f5af5"

func validateExistingReleasePath(run string) error {
	startMarker := `if gh release view "$GITHUB_REF_NAME" >/dev/null 2>&1; then`
	endMarker := "\nfi\n" + `test "$(jq -er .archiveMode artifacts/release/attempt-manifest.json)" = new` + "\ngh release create"
	start := strings.Index(run, startMarker)
	if start < 0 {
		return errors.New("existing-release branch is missing")
	}
	endRelative := strings.Index(run[start:], endMarker)
	if endRelative < 0 {
		return errors.New("existing-release branch terminator is missing")
	}
	block := strings.TrimSpace(run[start : start+endRelative+len("\nfi")])
	for _, forbidden := range []string{
		"gh release upload",
		"gh release edit",
		"gh release delete",
		"gh api",
		"curl ",
	} {
		if strings.Contains(block, forbidden) {
			return fmt.Errorf("existing-release branch contains mutating or alternate provider command %q", forbidden)
		}
	}
	sum := sha256.Sum256([]byte(block))
	actual := fmt.Sprintf("%x", sum[:])
	if actual != existingReleaseReadOnlyBlockSHA256 {
		return fmt.Errorf("existing-release branch digest=%s, want exact owner digest %s", actual, existingReleaseReadOnlyBlockSHA256)
	}
	return nil
}

// Exercise the actual archive selector without reaching any provider. Only a
// successful complete listing can select creation. A failed download must never
// turn a replay into a new release.
func TestReleaseArchiveSelection(t *testing.T) {
	workflow := readWorkflowForTest(t, filepath.Join("..", ".github", "workflows", "release.yml"))
	steps := workflow.Jobs["publish-readiness"].Steps
	index := func(name string) int {
		t.Helper()
		i, err := uniqueStepIndex(steps, name)
		if err != nil || i < 0 {
			t.Fatalf("release archive step %q: index %d, err %v", name, i, err)
		}
		return i
	}
	resolve, check, upload := index("Resolve release archive"), index("Verify original release channels"), index("Retain archive selection")
	const selectionName = "release-archive-selection-${{ github.sha }}"
	if !(resolve < check && check < upload) ||
		canonicalWorkflowExpression(withString(steps[check].Env, "PYPI_ENABLED")) != "vars.proofkit_enable_pypi_publish=='true'" ||
		singleLineRun(steps[check].Run) != `go run ./internal/tools/releasemanifest --check-archive "$PYPI_ENABLED"` ||
		withString(steps[upload].With, "name") != selectionName || withString(steps[upload].With, "path") != "artifacts/original" ||
		withString(steps[upload].With, "if-no-files-found") != "error" {
		t.Fatal("readiness must freeze the original archive and requested channel set before publication")
	}
	resolveRun := steps[resolve].Run
	for _, consumer := range []struct{ job, step string }{
		{"publish", "Publish to npm"}, {"publish-pypi", "Prepare PyPI distributions"}, {"release-metadata", "Build final release metadata"},
	} {
		job := workflow.Jobs[consumer.job]
		steps = job.Steps
		download, consume := index("Download archive selection"), index(consumer.step)
		if download >= consume || withString(steps[download].With, "name") != selectionName || withString(steps[download].With, "path") != "artifacts/original" {
			t.Fatalf("%s must first obtain the exact readiness selection", consumer.job)
		}
		if consumer.job == "release-metadata" {
			if singleLineRun(steps[consume].Run) != `go run ./internal/tools/releasemanifest "$(<artifacts/original/archive-mode)"` ||
				!strings.Contains(withString(steps[index("Upload final release metadata")].With, "path"), "artifacts/release/attempt-manifest.json") {
				t.Fatal("release metadata must select the checked projection and retain the current attempt")
			}
		} else if !slices.Contains(needsList(job.Needs), "publish-readiness") {
			t.Fatalf("%s must require archive readiness", consumer.job)
		}
	}
	const fixture = `
gh() {
	case "$1" in
	api)
		[[ "$*" == "api --paginate repos/example/repository/releases?per_page=100 --jq .[].tag_name" ]] || return 97
		printf '%s\n' v1.2.30 v1.2.4
		if [[ "$CASE" == "unavailable" ]]; then return 42; fi
		if [[ "$CASE" != "absent" ]]; then printf '%s\n' v1.2.3; fi
		;;
	release)
		[[ "$*" == "release download v1.2.3 --dir artifacts/original --pattern release-manifest.json --pattern metadata-checksums.sha256" ]] || return 97
		printf 'download\n' >> "$GITHUB_OUTPUT"
		[[ "$CASE" != "incomplete" ]]
		;;
	*) return 97 ;;
	esac
}
`
	for _, tc := range []struct {
		name, want string
		failed     bool
	}{
		{"absent", "--new-archive\n", false},
		{"present", "download\n--existing-archive\n", false},
		{"unavailable", "", true},
		{"incomplete", "download\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Mkdir(filepath.Join(dir, "artifacts"), 0o700); err != nil {
				t.Fatal(err)
			}
			out := filepath.Join(dir, "output")
			if err := os.WriteFile(out, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, "/bin/bash", "--noprofile", "--norc", "-c", fixture+resolveRun+`cat artifacts/original/archive-mode >> "$GITHUB_OUTPUT"`)
			cmd.Dir = dir
			cmd.Env = []string{"PATH=/usr/bin:/bin", "CASE=" + tc.name, "GITHUB_REF_NAME=v1.2.3", "GITHUB_REPOSITORY=example/repository", "GITHUB_OUTPUT=" + out}
			if output, err := cmd.CombinedOutput(); ctx.Err() != nil || (err != nil) != tc.failed {
				t.Fatalf("selector err=%v timeout=%v, output=%s", err, ctx.Err(), output)
			}
			if data, err := os.ReadFile(out); err != nil || string(data) != tc.want {
				t.Fatalf("selector output=%q err=%v, want %q", data, err, tc.want)
			}
		})
	}
}

func TestReleaseRechecksNPMLatestBeforePyPI(t *testing.T) {
	workflow := readWorkflowForTest(t, filepath.Join("..", ".github", "workflows", "release.yml"))
	job := workflow.Jobs["publish-pypi"]
	check, err := uniqueStepIndex(job.Steps, "Recheck npm release before PyPI")
	publish, publishErr := uniqueStepIndex(job.Steps, "Publish to PyPI")
	if err != nil || publishErr != nil || check < 0 || check >= publish || !slices.Contains(needsList(job.Needs), "publish") {
		t.Fatal("PyPI publication needs a successful npm job and a fresh lineage check")
	}
	want := `set -euo pipefail
package_name="$(node -p "require('./package.json').name")"
package_version="$(node -p "require('./package.json').version")"
npm view "${package_name}@latest" name version --json --prefer-online --registry="${REGISTRY_URL}" > artifacts/npm-latest.json
go run ./internal/tools/releasepreflight npm-lineage \
  --change-record-file release/change-record.v2.json \
  --latest-file artifacts/npm-latest.json \
  --expected-name "$package_name" \
  --candidate-version "$package_version" \
  --candidate-state existing_byte_match`
	if strings.TrimSpace(job.Steps[check].Run) != want {
		t.Fatal("PyPI publication must recheck the published npm version against latest")
	}
}

func TestReleaseArchivedWheelsCannotBeRepublishedOn404(t *testing.T) {
	workflow := readWorkflowForTest(t, filepath.Join("..", ".github", "workflows", "release.yml"))
	steps := workflow.Jobs["publish-pypi"].Steps
	index, err := uniqueStepIndex(steps, "Prepare PyPI distributions")
	if err != nil || index < 0 {
		t.Fatal("missing PyPI preflight")
	}
	const mock = `
go() {
  [[ "$1" == run && "$2" == ./internal/tools/releasepreflight ]] || return 97
  case "$3" in
    pypi-candidate-artifacts) return 0 ;;
    pypi-existing) [[ "$STATUS" == 200 ]] ;;
    *) return 97 ;;
  esac
}
python3() { echo 1.2.3; }
curl() { echo "$STATUS"; }
`
	for _, tc := range []struct {
		name, mode, status, want string
		failed                   bool
	}{
		{"new version", "--new-archive", "404", "skip_publish=false\n", false},
		{"resume before archive", "--new-archive", "200", "skip_publish=true\n", false},
		{"resume after archive", "--existing-archive", "200", "skip_publish=true\n", false},
		{"archived version unavailable", "--existing-archive", "404", "", true},
		{"ambiguous selection", "", "404", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for path, content := range map[string]string{
				"artifacts/original/archive-mode": tc.mode + "\n",
				"artifacts/pypi/fixture.whl":      "fixture",
				"output":                          "",
			} {
				full := filepath.Join(dir, path)
				if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			out := filepath.Join(dir, "output")
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, "/bin/bash", "--noprofile", "--norc", "-c", mock+steps[index].Run)
			cmd.Dir = dir
			cmd.Env = []string{"PATH=/usr/bin:/bin", "STATUS=" + tc.status, "GITHUB_OUTPUT=" + out}
			if output, err := cmd.CombinedOutput(); ctx.Err() != nil || (err != nil) != tc.failed {
				t.Fatalf("PyPI preflight err=%v timeout=%v, output=%s", err, ctx.Err(), output)
			}
			if data, err := os.ReadFile(out); err != nil || string(data) != tc.want {
				t.Fatalf("PyPI decision=%q err=%v, want %q", data, err, tc.want)
			}
		})
	}
}
