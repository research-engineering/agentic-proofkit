package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strconv"

	"github.com/research-engineering/agentic-proofkit/internal/app"
	"github.com/research-engineering/agentic-proofkit/internal/command/requirementsourceadmission"
	"github.com/research-engineering/agentic-proofkit/internal/kernel/admission"
	"github.com/research-engineering/agentic-proofkit/internal/tools/artifactfile"
)

var closeoutCommandSummaries = app.CommandCoverageSummaries

// Bind the bundle projection and the receipt digest to one read of the source.
func (snapshot SelfEvidenceSnapshot) bundleSourceDigest(path, field string) (string, error) {
	content, err := artifactfile.ReadBounded(snapshot.root, path, maxRetainedRecordBytes)
	if err != nil {
		return "", err
	}
	raw, err := admission.DecodeJSON(bytes.NewReader(content), maxRetainedRecordBytes)
	if err != nil {
		return "", err
	}
	bundle, ok := snapshot.specProofBundle.raw.(map[string]any)
	if !ok || !canonicalRecordsEqual(raw, bundle[field]) {
		return "", fmt.Errorf("bundle %s differs from source", field)
	}
	return fmt.Sprintf("sha256:%x", sha256.Sum256(content)), nil
}

// Check the retained totals against the admitted source inventory, the linked
// bundle and the descriptor table. Arithmetic alone cannot constrain a shift
// of equal size in the route, inventory and smoke totals.
func (snapshot SelfEvidenceSnapshot) coverageMatchesOwners() bool {
	metrics := snapshot.coverageMetrics.value
	if !coverageMatchesDescriptors(metrics.CommandRoutes, snapshot.cliContractCommands, closeoutCommandSummaries()) {
		return false
	}
	bundle := snapshot.specProofBundle.value
	bindings := bundle.RequirementBindings
	bound := make(map[string]string, len(bindings.Requirements))
	backed := 0
	for _, req := range bindings.Requirements {
		if _, duplicate := bound[req.RequirementID]; duplicate {
			return false
		}
		bound[req.RequirementID] = req.SpecPath
		if req.ProofState == "witness_backed" {
			backed++
		}
	}
	if !exactCoverageCounts(metrics.ProofBindings, map[string]int{"boundRequirementCount": len(bound), "scenarioCount": len(bindings.Bindings), "witnessBackedRequirementCount": backed}) ||
		!exactCoverageCounts(metrics.WitnessPlan, map[string]int{"commandCount": len(bundle.WitnessPlan.Commands)}) {
		return false
	}

	files, err := filepath.Glob(filepath.Join(snapshot.root, "docs", "specs", "*", "requirements.v2.json"))
	if err != nil || len(files) == 0 {
		return false
	}
	active, blocking, total := 0, 0, 0
	for _, path := range files {
		rel, err := filepath.Rel(snapshot.root, path)
		if err != nil {
			return false
		}
		rel = filepath.ToSlash(rel)
		raw, err := readAdmittedJSON(snapshot.root, rel)
		if err != nil {
			return false
		}
		result, err := requirementsourceadmission.Evaluate(raw)
		if err != nil || result.ExitCode != 0 || result.Source.RequirementsPath() != rel {
			return false
		}
		for _, req := range result.Source.Requirements() {
			if bound[req.RequirementID] != rel {
				return false
			}
			delete(bound, req.RequirementID)
			total++
			if req.Lifecycle.State == "active" {
				active++
			}
			if req.ClaimLevel == "blocking" {
				blocking++
			}
		}
	}
	return len(bound) == 0 && exactCoverageCounts(metrics.Requirements, map[string]int{"active": active, "blocking": blocking, "sourceFiles": len(files), "totalRecords": total})
}

func exactCoverageCounts(observed map[string]json.RawMessage, expected map[string]int) bool {
	if len(observed) != len(expected) {
		return false
	}
	for key, count := range expected {
		if string(observed[key]) != strconv.Itoa(count) {
			return false
		}
	}
	return true
}

func coverageMatchesDescriptors(routes coverageCommandRouteMetrics, commands []string, summaries []app.CommandCoverageSummary) bool {
	if len(commands) != len(summaries) || routes.RouteCount == nil || routes.RouteSmokeCount == nil || routes.ProofRouteCandidateRouteCount == nil {
		return false
	}
	// Subtract from the reported totals so no additions can wrap.
	remaining, smoke, candidates := *routes.RouteCount, *routes.RouteSmokeCount, *routes.ProofRouteCandidateRouteCount
	for index, summary := range summaries {
		if summary.Command != commands[index] || summary.CommandRef != app.CommandCoverageCommandRef(summary.Command) ||
			summary.RouteCount < 0 || summary.RouteSmokeCount < 0 || summary.ProofRouteCandidateCount < 0 ||
			summary.RouteCount > remaining || summary.RouteSmokeCount > smoke || summary.ProofRouteCandidateCount > candidates {
			return false
		}
		remaining -= summary.RouteCount
		smoke -= summary.RouteSmokeCount
		candidates -= summary.ProofRouteCandidateCount
	}
	return remaining == 0 && smoke == 0 && candidates == 0
}
