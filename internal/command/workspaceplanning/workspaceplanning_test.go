package workspaceplanning

import (
	"encoding/json"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/research-engineering/agentic-proofkit/internal/testsupport/commandcoverage"
)

func TestChangedPackagePlanAdmitsPackagesRootAndSchema(t *testing.T) {
	commandcoverage.SemanticRoute(t, "proofkit.command_coverage.source_oracle.v1.099901347117709869449512361041699546156858878065694966382459003909292505090347")
	input := validChangedPackagePlanInput()

	plan, err := BuildChangedPackagePlan(input)
	if err != nil {
		t.Fatalf("BuildChangedPackagePlan() error=%v", err)
	}
	if plan["fullWorkspace"] != false {
		t.Fatalf("fullWorkspace=%v, want false", plan["fullWorkspace"])
	}
	rootNames := plan["rootPackageNames"].([]any)
	if len(rootNames) != 2 || rootNames[0] != "alpha" || rootNames[1] != "beta" {
		t.Fatalf("rootPackageNames=%#v, want changed root plus reverse dependent", rootNames)
	}
	directRootNames := plan["directRootPackageNames"].([]any)
	if len(directRootNames) != 1 || directRootNames[0] != "alpha" {
		t.Fatalf("directRootPackageNames=%#v, want only alpha", directRootNames)
	}
}

func TestChangedPackagePlanEscalatesToFullWorkspaceForMatchedRule(t *testing.T) {
	input := validChangedPackagePlanInput()
	input["escalationRules"] = []any{map[string]any{"pattern": "modules/**", "reason": "workspace.global"}}

	plan, err := BuildChangedPackagePlan(input)
	if err != nil {
		t.Fatalf("BuildChangedPackagePlan() error=%v", err)
	}
	if plan["fullWorkspace"] != true {
		t.Fatalf("fullWorkspace=%v, want true", plan["fullWorkspace"])
	}
	reasons := plan["escalationReasons"].([]any)
	if len(reasons) != 1 || reasons[0] != "workspace.global" {
		t.Fatalf("escalationReasons=%#v, want workspace.global", reasons)
	}
}

func TestChangedPackagePlanMatchesUnicodeEscalationPattern(t *testing.T) {
	for _, test := range []struct {
		path string
		want bool
	}{
		{"docs/\u00e9clair.md", true},
		{"docs/eclair.md", false},
	} {
		t.Run(test.path, func(t *testing.T) {
			input := validChangedPackagePlanInput()
			input["changedPaths"] = []any{test.path}
			input["escalationRules"] = []any{map[string]any{"pattern": "docs/\u00e9*", "reason": "workspace.global"}}
			plan, err := BuildChangedPackagePlan(input)
			if err != nil || plan["fullWorkspace"] != test.want {
				t.Fatalf("BuildChangedPackagePlan() plan=%#v error=%v, want fullWorkspace=%v", plan, err, test.want)
			}
			reasons := plan["escalationReasons"].([]any)
			if test.want && (len(reasons) != 1 || reasons[0] != "workspace.global") || !test.want && len(reasons) != 0 {
				t.Fatalf("escalationReasons=%#v, want matched=%v", reasons, test.want)
			}
			wantNames, wantRoots := []any{}, []any{}
			if test.want {
				wantNames = []any{"alpha", "beta"}
				wantRoots = []any{
					map[string]any{"dirName": "alpha", "name": "alpha", "workspaceDependencies": []any{}},
					map[string]any{"dirName": "beta", "name": "beta", "workspaceDependencies": []any{"alpha"}},
				}
			}
			if !reflect.DeepEqual(plan["rootPackageNames"], wantNames) || !reflect.DeepEqual(plan["roots"], wantRoots) {
				t.Fatalf("selected names=%#v roots=%#v, want names=%#v roots=%#v", plan["rootPackageNames"], plan["roots"], wantNames, wantRoots)
			}
			if !reflect.DeepEqual(plan["directRootPackageNames"], []any{}) || !reflect.DeepEqual(plan["directRoots"], []any{}) {
				t.Fatalf("non-package source selected direct roots: %#v", plan)
			}
		})
	}
}

func TestChangedPackagePlanRejectsSchemaDrift(t *testing.T) {
	input := validChangedPackagePlanInput()
	input["schemaVersion"] = json.Number("2")

	_, err := BuildChangedPackagePlan(input)
	if err == nil || !strings.Contains(err.Error(), "schemaVersion must be 1") {
		t.Fatalf("BuildChangedPackagePlan() error=%v, want schema rejection", err)
	}
}

func TestChangedPackagePlanRejectsSecretLikePackageName(t *testing.T) {
	secret := "Authorization: Bearer abcdefghijklmnop"
	input := validChangedPackagePlanInput()
	input["packages"].([]any)[0].(map[string]any)["name"] = secret

	_, err := BuildChangedPackagePlan(input)
	if err == nil {
		t.Fatal("BuildChangedPackagePlan() accepted secret-shaped package name")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("error leaked secret-shaped caller text: %v", err)
	}
	if !strings.Contains(err.Error(), "secret-like values") {
		t.Fatalf("error=%v, want secret-like rejection", err)
	}
}

func TestShardPartitionRejectsUnknownNestedFields(t *testing.T) {
	input := validShardPartitionInput()
	input["packages"].([]any)[0].(map[string]any)["ambientAuthority"] = true

	_, _, err := BuildShardPartition(input)
	if err == nil || !strings.Contains(err.Error(), "unsupported field") {
		t.Fatalf("BuildShardPartition() error=%v, want nested unsupported field rejection", err)
	}
}

func TestShardPartitionAdmitsCoveredRootsAndRejectsMissingDependency(t *testing.T) {
	commandcoverage.SemanticRoute(t, "proofkit.command_coverage.source_oracle.v1.078289321613275805064332964500278192564264874761019976788520205993988052208613")
	partition, exitCode, err := BuildShardPartition(validShardPartitionInput())
	if err != nil {
		t.Fatalf("BuildShardPartition() error=%v", err)
	}
	if exitCode != 0 {
		t.Fatalf("BuildShardPartition() exit=%d partition=%#v, want 0", exitCode, partition)
	}
	if got := partition["rootPackageCount"]; got != 1 {
		t.Fatalf("rootPackageCount=%v, want 1", got)
	}

	input := validShardPartitionInput()
	input["roots"].([]any)[0].(map[string]any)["workspaceDependencies"] = []any{"beta"}
	partition, exitCode, err = BuildShardPartition(input)
	if err != nil {
		t.Fatalf("BuildShardPartition() missing dependency error=%v", err)
	}
	if exitCode == 0 {
		t.Fatalf("BuildShardPartition() accepted missing dependency: partition=%#v", partition)
	}
	failures := partition["failures"].([]any)
	if len(failures) == 0 || !strings.Contains(failures[0].(string), "depends on missing workspace package beta") {
		t.Fatalf("failures=%#v, want missing dependency", failures)
	}
}

func validChangedPackagePlanInput() map[string]any {
	return map[string]any{
		"schemaVersion":            json.Number("1"),
		"changedPaths":             []any{"modules/alpha/file.go"},
		"includeReverseDependents": true,
		"packagesRoot":             "modules",
		"escalationRules":          []any{},
		"packages": []any{
			map[string]any{"dirName": "alpha", "name": "alpha", "workspaceDependencies": []any{}},
			map[string]any{"dirName": "beta", "name": "beta", "workspaceDependencies": []any{"alpha"}},
		},
	}
}

func validShardPartitionInput() map[string]any {
	return map[string]any{
		"schemaVersion": json.Number("1"),
		"shardTotal":    json.Number("1"),
		"roots":         []any{map[string]any{"name": "alpha", "workspaceDependencies": []any{}}},
		"packages":      []any{map[string]any{"name": "alpha", "workspaceDependencies": []any{}}},
	}
}

func TestShardPartitionRejectsRootDependenciesThatContradictPackages(t *testing.T) {
	input := validShardPartitionInput()
	input["packages"] = []any{
		map[string]any{"name": "alpha", "workspaceDependencies": []any{"beta"}},
		map[string]any{"name": "beta", "workspaceDependencies": []any{}},
	}
	partition, exitCode, err := BuildShardPartition(input)
	if err != nil {
		t.Fatalf("BuildShardPartition() error=%v", err)
	}
	failures := partition["failures"].([]any)
	if exitCode != 1 || len(failures) != 1 || failures[0] != "root package alpha workspaceDependencies must match its packages record" {
		t.Fatalf("BuildShardPartition() accepted a root that omits catalog dependency beta: exit=%d failures=%#v", exitCode, failures)
	}

	input["roots"].([]any)[0].(map[string]any)["workspaceDependencies"] = []any{"beta"}
	partition, exitCode, err = BuildShardPartition(input)
	if err != nil || exitCode != 0 {
		t.Fatalf("BuildShardPartition() consistent root exit=%d err=%v partition=%#v", exitCode, err, partition)
	}
	closure := partition["shards"].([]any)[0].(map[string]any)["dependencyClosurePackageNames"]
	if !reflect.DeepEqual(closure, []any{"beta", "alpha"}) {
		t.Fatalf("dependencyClosurePackageNames=%#v, want [beta alpha]", closure)
	}
}

func TestShardExecutionPreservesTransitiveDependencyOrder(t *testing.T) {
	// Enumerate all DAGs on three packages independently of native traversal.
	names := []string{"a", "b", "c"}
	cases := 0
	for mask := range 1 << 6 {
		packages := []any{}
		var reaches [3][3]bool
		bit := 1
		for i, name := range names {
			deps := []any{}
			for j, dep := range names {
				if i == j {
					continue
				}
				if mask&bit != 0 {
					deps = append(deps, dep)
					reaches[i][j] = true
				}
				bit <<= 1
			}
			packages = append(packages, shardNode(name, deps...))
		}
		for k := range names {
			for i := range names {
				for j := range names {
					reaches[i][j] = reaches[i][j] || reaches[i][k] && reaches[k][j]
				}
			}
		}
		if reaches[0][0] || reaches[1][1] || reaches[2][2] {
			continue
		}
		for subset := 1; subset < 8; subset++ {
			roots := []any{}
			for i, pkg := range packages {
				if subset&(1<<i) != 0 {
					roots = append(roots, pkg)
				}
			}
			for total := 1; total <= len(roots); total++ {
				input := emptyShardInput(strconv.Itoa(total))
				input["packages"], input["roots"] = packages, roots
				plan, code, err := BuildShardPartition(input)
				if err != nil || code != 0 {
					t.Fatalf("valid graph %v failed: %v %v", input, plan, err)
				}
				for _, raw := range plan["shards"].([]any) {
					assertShardOrder(t, raw.(map[string]any), names, reaches)
				}
				cases++
			}
		}
	}
	if cases != 300 {
		t.Fatalf("covered %d graph/root/shard cases, want 300", cases)
	}
}

func TestFailedShardRetainsRootDiagnostics(t *testing.T) {
	input := emptyShardInput("2")
	alpha, beta := shardNode("alpha"), shardNode("beta", "alpha")
	input["roots"] = []any{alpha, beta}
	for _, duplicate := range []bool{false, true} {
		want := []any{"alpha"}
		reason := "shard 0 dependency closure omits owned package alpha"
		if duplicate {
			input["packages"] = []any{alpha, beta}
			input["roots"] = []any{alpha, beta, alpha}
			want = []any{}
			reason = "workspace package name must be unique: alpha"
		}
		report, code, err := BuildShardPartition(input)
		if err != nil || code != 1 || !slices.Contains(report["failures"].([]any), any(reason)) {
			t.Fatalf("missing shard rejection for %v: %v %v", input, report, err)
		}
		first := report["shards"].([]any)[0].(map[string]any)
		if !slices.Equal(first["executionPackageNames"].([]any), want) {
			t.Fatalf("lost root diagnostic for %v: %v", input, first)
		}
	}
}

func assertShardOrder(t *testing.T, shard map[string]any, names []string, reaches [3][3]bool) {
	t.Helper()
	execution := shard["executionPackageNames"].([]any)
	owned := shard["rootPackageNames"].([]any)
	var projected []any
	for _, name := range shard["dependencyClosurePackageNames"].([]any) {
		if slices.Contains(owned, name) {
			projected = append(projected, name)
		}
	}
	if len(execution) != len(owned) || !slices.Equal(execution, projected) {
		t.Fatalf("execution must project the closure onto local roots: %v", shard)
	}
	for i, name := range names {
		if !slices.Contains(owned, any(name)) {
			continue
		}
		rank := slices.Index(execution, any(name))
		if rank < 0 {
			t.Fatalf("missing root %s: %v", name, shard)
		}
		for j, dep := range names {
			if reaches[i][j] && slices.Index(execution, any(dep)) > rank {
				t.Fatalf("%s must precede %s: %v", dep, name, shard)
			}
		}
	}
}
