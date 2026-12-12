package workspaceplanning

import (
	"fmt"
	"slices"

	"github.com/research-engineering/agentic-proofkit/internal/kernel/admit"
)

const (
	maximumShardTotal     = 1024
	maximumShardWorkItems = 1 << 20
	maximumShardTextBytes = 16 << 20
)

func BuildShardPartition(raw any) (map[string]any, int, error) {
	input, err := admitShardInput(raw)
	if err != nil {
		return nil, 1, err
	}
	report := buildShardPartition(input)
	exitCode := 0
	if len(stringArrayFromAny(report["failures"])) > 0 {
		exitCode = 1
	}
	return report, exitCode, nil
}

func buildShardPartition(input shardInput) map[string]any {
	rootNames := packageNodeNames(input.Roots)
	rootSet := toSet(rootNames)
	seenRoots := map[string]struct{}{}
	seenExecutions := map[string]struct{}{}
	failures := []string{}
	packagesByName, err := nodeMap(input.Packages)
	if err != nil {
		failures = append(failures, err.Error())
	}
	if duplicate := firstDuplicate(rootNames); duplicate != "" {
		failures = append(failures, "workspace shard root package must be unique: "+duplicate)
	}
	shards := []map[string]any{}
	for index := 0; index < input.ShardTotal; index++ {
		roots, err := selectShardRoots(input.Roots, index, input.ShardTotal)
		if err != nil {
			failures = append(failures, err.Error())
		}
		if len(roots) == 0 {
			failures = append(failures, fmt.Sprintf("Shard %d/%d has no owned packages", index+1, input.ShardTotal))
		}
		closure, closureErr := dependencyClosure(input.Packages, roots)
		if closureErr != nil {
			failures = append(failures, closureErr.Error())
		}
		closureNames := packageNodeNames(closure)
		inClosure := toSet(closureNames)
		var rootFailures []string
		for _, target := range roots {
			if _, ok := rootSet[target.Name]; !ok {
				rootFailures = append(rootFailures, fmt.Sprintf("shard %d owns unknown package %s", index, target.Name))
			}
			if _, ok := seenRoots[target.Name]; ok {
				rootFailures = append(rootFailures, fmt.Sprintf("package %s appears in multiple shards", target.Name))
			}
			if _, ok := inClosure[target.Name]; !ok {
				rootFailures = append(rootFailures, fmt.Sprintf("shard %d dependency closure omits owned package %s", index, target.Name))
			}
			// Closure traversal starts from the root record, so its edges must be
			// the package record's edges or catalog dependencies silently vanish.
			// A failed closure already rejects the shard with its own diagnostic.
			if catalog, ok := packagesByName[target.Name]; ok && closureErr == nil && !slices.Equal(catalog.WorkspaceDependencies, target.WorkspaceDependencies) {
				rootFailures = append(rootFailures, fmt.Sprintf("root package %s workspaceDependencies must match its packages record", target.Name))
			}
			seenRoots[target.Name] = struct{}{}
		}
		localRoots := packageNodeNames(roots)
		var execution []string
		if closureErr != nil || len(rootFailures) != 0 {
			// A rejected shard still reports the independent root-order
			// diagnostic, including duplicate roots, before linkage failures.
			ordered, err := topological(roots)
			if err != nil {
				failures = append(failures, err.Error())
			}
			execution = packageNodeNames(ordered)
			failures = append(failures, rootFailures...)
		} else {
			// Filter after ordering to retain dependencies through non-owned packages.
			owned := toSet(localRoots)
			for _, name := range closureNames {
				if _, ok := owned[name]; ok {
					execution = append(execution, name)
				}
			}
		}
		for _, name := range execution {
			if _, ok := seenExecutions[name]; ok {
				failures = append(failures, fmt.Sprintf("package %s executes in multiple roots-only shards", name))
			}
			seenExecutions[name] = struct{}{}
		}
		shards = append(shards, map[string]any{
			"dependencyClosurePackageNames": admit.StringSliceToAny(closureNames),
			"executionPackageNames":         admit.StringSliceToAny(execution),
			"rootPackageNames":              admit.StringSliceToAny(localRoots),
			"shardIndex":                    index,
			"shardLabel":                    fmt.Sprintf("%d-of-%d", index+1, input.ShardTotal),
			"shardTotal":                    input.ShardTotal,
		})
	}
	if len(seenRoots) != len(rootSet) {
		failures = append(failures, fmt.Sprintf("sharded package coverage %d did not match %d", len(seenRoots), len(rootSet)))
	}
	if len(seenExecutions) != len(rootSet) {
		failures = append(failures, fmt.Sprintf("sharded package execution %d did not match %d", len(seenExecutions), len(rootSet)))
	}
	failures = uniqueInOrder(failures)
	matrix := []any{}
	for _, shard := range shards {
		matrix = append(matrix, map[string]any{
			"shard_index": shard["shardIndex"],
			"shard_label": shard["shardLabel"],
			"shard_total": shard["shardTotal"],
		})
	}
	return map[string]any{
		"failures":         admit.StringSliceToAny(failures),
		"packageShards":    map[string]any{"include": matrix},
		"rootPackageCount": len(rootSet),
		"rootPackageNames": admit.StringSliceToAny(keysInObservedOrder(rootNames)),
		"schemaVersion":    1,
		"shardTotal":       input.ShardTotal,
		"shards":           mapsToAny(shards),
	}
}

func admitShardInput(raw any) (shardInput, error) {
	record, ok := raw.(map[string]any)
	if !ok {
		return shardInput{}, fmt.Errorf("workspace shard partition input must be an object")
	}
	if err := admit.KnownKeys(record, shardInputKeys, "workspace shard partition input"); err != nil {
		return shardInput{}, err
	}
	if !admit.JSONNumberEquals(record["schemaVersion"], 1) {
		return shardInput{}, fmt.Errorf("workspace shard partition schemaVersion must be 1")
	}
	shardTotal, err := admit.PositiveInteger(require(record, "shardTotal"), "workspace shard total")
	if err != nil {
		return shardInput{}, err
	}
	if shardTotal > maximumShardTotal {
		return shardInput{}, fmt.Errorf("workspace shard total exceeds limit %d", maximumShardTotal)
	}
	packages, err := dependencyNodeInputs(require(record, "packages"))
	if err != nil {
		return shardInput{}, err
	}
	roots, err := dependencyNodeInputs(require(record, "roots"))
	if err != nil {
		return shardInput{}, err
	}
	input := shardInput{Packages: packages, Roots: roots, ShardTotal: shardTotal}
	if err := admitShardExpansion(input); err != nil {
		return shardInput{}, err
	}
	return input, nil
}

func admitShardExpansion(input shardInput) error {
	// Division before subtraction bounds expanded occurrences without host-int
	// multiplication. The fixed per-shard record is one work item even when empty.
	work := maximumShardWorkItems/input.ShardTotal - 1
	text := maximumShardTextBytes / input.ShardTotal
	chargeText := func(value string) bool {
		if len(value) > text {
			return false
		}
		text -= len(value)
		return true
	}
	for _, nodes := range [][]dependencyNode{input.Packages, input.Roots} {
		for _, node := range nodes {
			if work == 0 {
				return fmt.Errorf("workspace shard expansion exceeds work-item limit %d", maximumShardWorkItems)
			}
			work--
			if len(node.WorkspaceDependencies) > work {
				return fmt.Errorf("workspace shard expansion exceeds work-item limit %d", maximumShardWorkItems)
			}
			work -= len(node.WorkspaceDependencies)
			if !chargeText(node.Name) {
				return fmt.Errorf("workspace shard expansion exceeds text-byte limit %d", maximumShardTextBytes)
			}
			for _, dependency := range node.WorkspaceDependencies {
				if !chargeText(dependency) {
					return fmt.Errorf("workspace shard expansion exceeds text-byte limit %d", maximumShardTextBytes)
				}
			}
		}
	}
	return nil
}

func selectShardRoots(roots []dependencyNode, index int, total int) ([]dependencyNode, error) {
	if total <= 0 {
		return nil, fmt.Errorf("workspace shard total must be positive")
	}
	if index < 0 || index >= total {
		return nil, fmt.Errorf("workspace shard index must be less than workspace shard total")
	}
	result := []dependencyNode{}
	for rootIndex, root := range roots {
		if rootIndex%total == index {
			result = append(result, root)
		}
	}
	return result, nil
}
