package requirementcoverageinput

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/research-engineering/agentic-proofkit/internal/command/proofbindingtestinventory"
	"github.com/research-engineering/agentic-proofkit/internal/command/requirementcoverageview"
	"github.com/research-engineering/agentic-proofkit/internal/command/testevidenceinventory"
	"github.com/research-engineering/agentic-proofkit/internal/kernel/admission"
	"github.com/research-engineering/agentic-proofkit/internal/kernel/admit"
	"github.com/research-engineering/agentic-proofkit/internal/testsupport/commandcoverage"
)

func TestBuildComposesInputPreservesDeclaredUniverseAndAllowsDownstreamFailures(t *testing.T) {
	commandcoverage.SemanticRoute(t, "proofkit.command_coverage.source_oracle.v1.083035171813898501427594128067554887214808924680328054190631175708411343072409")
	output, exitCode, err := Build(validComposeInput(t, baseInventoryEntries()))
	if err != nil {
		t.Fatalf("Build() error = %v", err)
	}
	if exitCode != 0 {
		t.Fatalf("Build() exitCode=%d output=%#v", exitCode, output)
	}
	universe := output["coverageUniverse"].(map[string]any)
	if got := stringsOf(universe["commandRefs"]); strings.Join(got, ",") != "proofkit.coverage.command,proofkit.coverage.missing" {
		t.Fatalf("commandRefs=%v", got)
	}
	testSurfacePaths := surfacePaths(universe["testSurfaces"])
	if strings.Join(testSurfacePaths, ",") != "internal/command/requirementcoverageinput/missing_test.go,internal/command/requirementcoverageinput/requirementcoverageinput_test.go" {
		t.Fatalf("test surface paths=%v", testSurfacePaths)
	}
	view, viewExitCode, err := requirementcoverageview.BuildJSON(output, requirementcoverageview.Options{})
	if err != nil {
		t.Fatalf("composed input should be coverage-view admitted: %v", err)
	}
	if viewExitCode == 0 {
		t.Fatalf("downstream coverage view should still report declared missing command/test surface: %#v", view)
	}
	provenance := output["normalizedTestEvidenceInventory"].(map[string]any)
	if !reflect.DeepEqual(provenance["inventory"], output["testEvidenceInventory"]) {
		t.Fatalf("normalized provenance inventory must match direct inventory")
	}
}

func TestComposeRetainsDeclaredTestSurfaceIdentity(t *testing.T) {
	const path = "internal/command/requirementcoverageinput/requirementcoverageinput_test.go"
	for _, tc := range []struct {
		owner, path, scope string
	}{
		{"proofkit.other", path, "selected_owner_surfaces"},
		{"proofkit.other", path, "full_repository"},
		{"proofkit.other", path, "selected_paths_advisory"},
		{"proofkit.coverage", " " + path, "selected_owner_surfaces"},
		{"proofkit.coverage", path + " ", "selected_owner_surfaces"},
	} {
		t.Run(fmt.Sprintf("%s/%s/%q", tc.scope, tc.owner, tc.path), func(t *testing.T) {
			input := validComposeInput(t, baseInventoryEntries()).(map[string]any)
			universe := input["coverageUniverse"].(map[string]any)
			owners := []any{"proofkit.coverage", "proofkit.other"}
			input["selectedOwnerIds"], universe["ownerIds"] = owners, owners
			universe["completenessDeclaration"], universe["commandRefs"] = tc.scope, []any{}
			declared := map[string]any{"ownerId": tc.owner, "path": tc.path, "surfaceId": "test.declared"}
			universe["testSurfaces"] = []any{declared}
			output, code, err := Build(input)
			if err != nil || code != 0 {
				t.Fatalf("compose: exit %d, %v", code, err)
			}
			surfaces := output["coverageUniverse"].(map[string]any)["testSurfaces"].([]any)
			if len(surfaces) != 2 || !reflect.DeepEqual(surfaces[1], declared) {
				t.Fatalf("expected separate observed and declared surfaces, got %v", surfaces)
			}
			view, code, err := requirementcoverageview.BuildJSON(output, requirementcoverageview.Options{})
			wantCode, field, prefix := 1, "failures", "dead_zone"
			if tc.scope == "selected_paths_advisory" {
				wantCode, field, prefix = 0, "warnings", "dead_zone_advisory"
			}
			if err != nil || code != wantCode {
				t.Fatalf("view: exit %d, %v, want exit %d", code, err, wantCode)
			}
			replayed, err := requirementcoverageview.AdmitOutput(view)
			if err != nil {
				t.Fatal(err)
			}
			want := []any{map[string]any{"ownerId": tc.owner, "path": tc.path, "surfaceId": "test.declared", "deadZoneKind": "unbound_test_surface"}}
			if !reflect.DeepEqual(replayed["deadZones"], want) || !reflect.DeepEqual(replayed[field], []any{prefix + ":unbound_test_surface:test.declared"}) {
				t.Fatalf("unexpected dead zones %v and %s %v", replayed["deadZones"], field, replayed[field])
			}
		})
	}
}

func TestBuildReturnsAliasFreeComposedInput(t *testing.T) {
	input := validComposeInput(t, baseInventoryEntries()).(map[string]any)
	output, exitCode, err := Build(input)
	if err != nil {
		t.Fatalf("Build() error=%v", err)
	}
	if exitCode != 0 {
		t.Fatalf("Build() exitCode=%d output=%#v", exitCode, output)
	}
	want := cloneJSONValue(output)
	mutateJSONStrings(input)
	if !reflect.DeepEqual(output, want) {
		t.Fatalf("caller mutation changed composed output:\n got=%#v\nwant=%#v", output, want)
	}
}

func TestAdmissionSnapshotsCompactContractBeforeComposition(t *testing.T) {
	raw := validComposeInput(t, baseInventoryEntries()).(map[string]any)
	admitted, err := admitInput(raw)
	if err != nil {
		t.Fatalf("admitInput() error=%v", err)
	}
	want := cloneJSONValue(admitted.CompactProofContract)
	mutateJSONStrings(raw["compactProofContract"])

	output, err := compose(admitted)
	if err != nil {
		t.Fatalf("compose() error=%v", err)
	}
	if !reflect.DeepEqual(output["compactProofContract"], want) {
		t.Fatalf("compact contract changed after caller mutation:\n got=%#v\nwant=%#v", output["compactProofContract"], want)
	}
}

func mutateJSONStrings(value any) {
	switch typed := value.(type) {
	case map[string]any:
		for key, child := range typed {
			if _, ok := child.(string); ok {
				typed[key] = "mutated"
				continue
			}
			mutateJSONStrings(child)
		}
	case []any:
		for index, child := range typed {
			if _, ok := child.(string); ok {
				typed[index] = "mutated"
				continue
			}
			mutateJSONStrings(child)
		}
	}
}

func TestBuildComposesDirectRequirementProofBindingAndInventory(t *testing.T) {
	commandcoverage.SemanticRoute(t, "proofkit.command_coverage.source_oracle.v1.070158111768335561723850873410063317795356942001573297865826302278939990585054")
	input := validComposeInput(t, baseInventoryEntries()).(map[string]any)
	normalized := input["normalizedTestEvidenceInventory"].(map[string]any)
	delete(input, "compactProofContract")
	delete(input, "normalizedTestEvidenceInventory")
	input["requirementProofBinding"] = directRequirementProofBinding(t)
	input["testEvidenceInventory"] = normalized["inventory"]

	output, exitCode, err := Build(input)
	if err != nil {
		t.Fatalf("Build() direct input error = %v", err)
	}
	if exitCode != 0 {
		t.Fatalf("Build() direct input exitCode=%d output=%#v", exitCode, output)
	}
	if output["compactProofContract"] != nil {
		t.Fatalf("direct compose must not synthesize compact proof contract: %#v", output["compactProofContract"])
	}
	if output["requirementProofBinding"] == nil {
		t.Fatalf("direct compose must preserve admitted requirementProofBinding")
	}
	if output["normalizedTestEvidenceInventory"] != nil {
		t.Fatalf("direct compose must not synthesize normalized provenance: %#v", output["normalizedTestEvidenceInventory"])
	}
	view, viewExitCode, err := requirementcoverageview.BuildJSON(output, requirementcoverageview.Options{})
	if err != nil {
		t.Fatalf("direct composed input should be coverage-view admitted: %v", err)
	}
	if viewExitCode == 0 {
		t.Fatalf("downstream coverage view should still report declared missing command/test surface: %#v", view)
	}
}

func TestBuildPreservesNormalizedSourceSetProvenance(t *testing.T) {
	input := validComposeInput(t, baseInventoryEntries()).(map[string]any)
	normalized := input["normalizedTestEvidenceInventory"].(map[string]any)
	normalized["sourceAuthority"] = "caller_owned_inventory_source_set"
	normalized["sourceCount"] = json.Number("1")
	normalized["sources"] = []any{
		[]any{
			"source.coverage.fragment",
			"docs/contracts/test-inventory/coverage.v1.json",
			strings.Repeat("a", 64),
			"test_evidence_inventory_fragment",
			[]any{"Source-set row fixture does not execute tests."},
		},
	}
	normalized["inputPaths"] = []any{"docs/contracts/test-inventory/coverage.v1.json"}
	normalized["entrySources"] = []any{
		map[string]any{
			"path":     "docs/contracts/test-inventory/coverage.v1.json",
			"sourceId": "source.coverage.fragment",
			"testId":   "test.coverage.semantic",
		},
	}

	output, exitCode, err := Build(input)
	if err != nil {
		t.Fatalf("Build() source-set input error = %v", err)
	}
	if exitCode != 0 {
		t.Fatalf("Build() source-set input exitCode=%d output=%#v", exitCode, output)
	}
	provenance := output["normalizedTestEvidenceInventory"].(map[string]any)
	if provenance["sourceAuthority"] != "caller_owned_inventory_source_set" {
		t.Fatalf("sourceAuthority=%#v", provenance["sourceAuthority"])
	}
	if !reflect.DeepEqual(provenance["inventory"], output["testEvidenceInventory"]) {
		t.Fatalf("source-set provenance inventory must match direct inventory")
	}
	sourceRows := provenance["sources"].([]any)
	if sourceRows[0].([]any)[2] != strings.Repeat("a", 64) {
		t.Fatalf("source-set sha was not preserved: %#v", sourceRows)
	}
	if _, _, err := requirementcoverageview.BuildJSON(output, requirementcoverageview.Options{}); err != nil {
		t.Fatalf("coverage view should admit provenance-bearing composed input: %v", err)
	}
}

func TestComposeAndViewJoinDerivedResolutionOrder(t *testing.T) {
	input := validComposeInput(t, "").(map[string]any)
	compact := input["compactProofContract"].(map[string]any)
	binding := compact["bindings"].([]any)[0].([]any)
	binding[8].([]any)[3] = json.Number("9")
	normalized, exitCode, err := proofbindingtestinventory.BuildNormalized(map[string]any{
		"schemaVersion":        json.Number("3"),
		"inventoryId":          "proofkit.coverage.derived_inventory",
		"commandRefPolicy":     map[string]any{"prefix": "proofkit.coverage"},
		"compactProofContract": compact,
		"requirementSource":    input["requirementSource"],
	})
	if err != nil || exitCode != 0 {
		t.Fatalf("produce normalized inventory: exit=%d, err=%v", exitCode, err)
	}
	input["normalizedTestEvidenceInventory"] = normalized
	mapping := derivedRouteMapping(normalized)
	routeID := mapping["witnessRouteId"].(string)
	if got := mapping["resolutionOrderIndex"]; got != json.Number("9") {
		t.Fatalf("producer resolutionOrderIndex=%v, want 9", got)
	}

	// The supplied projection can be a proper subset of the compact routes.
	other := cloneJSONValue(binding).([]any)
	other[2] = "proofkit.coverage::other"
	other[8].([]any)[3] = json.Number("3")
	compact["bindings"] = []any{binding, other}
	composed, exitCode, err := Build(input)
	if err != nil || exitCode != 0 {
		t.Fatalf("compose valid subset: exit=%d, err=%v", exitCode, err)
	}
	if got := composed["normalizedTestEvidenceInventory"]; !reflect.DeepEqual(got, normalized) {
		t.Fatalf("compose changed the valid projection: %#v", got)
	}
	view, viewExit, err := requirementcoverageview.BuildJSON(composed, requirementcoverageview.Options{})
	if err != nil {
		t.Fatalf("view valid subset: %v", err)
	}
	requirement := view.(map[string]any)["requirementCoverage"].([]any)[0].(map[string]any)
	routes := requirement["declaredWitnessRoutes"].([]any)
	if len(routes) != 4 {
		t.Fatalf("view declared routes=%v, want four", routes)
	}
	var order any
	for _, raw := range routes {
		route := raw.(map[string]any)
		if route["witnessRouteId"] == routeID {
			order = route["resolutionOrderIndex"]
		}
	}
	if order != 9 {
		t.Fatalf("view resolutionOrderIndex=%v, want 9 for %s", order, routeID)
	}
	envelopeOnly := cloneJSONValue(composed).(map[string]any)
	delete(envelopeOnly, "testEvidenceInventory")
	if got, code, err := requirementcoverageview.BuildJSON(envelopeOnly, requirementcoverageview.Options{}); err != nil || code != viewExit || !reflect.DeepEqual(got, view) {
		t.Fatalf("view without duplicate inventory changed output: exit=%d, err=%v", code, err)
	}
	ordinary := cloneJSONValue(composed).(map[string]any)
	envelope := ordinary["normalizedTestEvidenceInventory"].(map[string]any)
	delete(envelope, "projectionKind")
	delete(envelope, "projectionSummary")
	if got, code, err := requirementcoverageview.BuildJSON(ordinary, requirementcoverageview.Options{}); err != nil || code != viewExit || !reflect.DeepEqual(got, view) {
		t.Fatalf("view with ordinary normalized inventory changed output: exit=%d, err=%v", code, err)
	}
	delete(ordinary, "normalizedTestEvidenceInventory")
	if got, code, err := requirementcoverageview.BuildJSON(ordinary, requirementcoverageview.Options{}); err != nil || code != viewExit || !reflect.DeepEqual(got, view) {
		t.Fatalf("view with only direct inventory changed output: exit=%d, err=%v", code, err)
	}

	for _, tc := range []struct {
		name string
		want string
	}{
		{"forged", "resolutionOrderIndex must match"},
		{"omitted", "resolutionOrderIndex must be a JSON-safe non-negative integer"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := cloneJSONValue(normalized).(map[string]any)
			mapping := derivedRouteMapping(bad)
			if tc.name == "forged" {
				mapping["resolutionOrderIndex"] = json.Number("8")
				if _, err := testevidenceinventory.AdmitNormalizedProjection(bad, nil, "standalone projection"); err != nil {
					t.Fatalf("forgery must remain well-formed in isolation: %v", err)
				}
			} else {
				delete(mapping, "resolutionOrderIndex")
			}
			badCompose := cloneJSONValue(input).(map[string]any)
			badCompose["normalizedTestEvidenceInventory"] = bad
			if got, code, err := Build(badCompose); got != nil || code != 1 || err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("compose must reject %s index: exit=%d, err=%v", tc.name, code, err)
			}
			for _, validView := range []map[string]any{composed, envelopeOnly} {
				badView := cloneJSONValue(validView).(map[string]any)
				badView["normalizedTestEvidenceInventory"] = bad
				if got, code, err := requirementcoverageview.BuildJSON(badView, requirementcoverageview.Options{}); got != nil || code != 1 || err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Errorf("view must reject %s index: exit=%d, err=%v", tc.name, code, err)
				}
			}
		})
	}
}

func derivedRouteMapping(normalized map[string]any) map[string]any {
	return normalized["projectionSummary"].(map[string]any)["routeEntryMappings"].([]any)[0].(map[string]any)
}

func TestBuildPreservesChildOwnedInventorySupersessionDeclarationRef(t *testing.T) {
	input := validComposeInput(t, supersedingInventoryEntries()).(map[string]any)
	normalized := input["normalizedTestEvidenceInventory"].(map[string]any)
	delete(input, "compactProofContract")
	delete(input, "normalizedTestEvidenceInventory")
	input["requirementProofBinding"] = directRequirementProofBinding(t)
	input["testEvidenceInventory"] = normalized["inventory"]

	output, exitCode, err := Build(input)
	if err != nil {
		t.Fatalf("Build() direct supersession input error = %v", err)
	}
	if exitCode != 0 {
		t.Fatalf("Build() direct supersession input exitCode=%d output=%#v", exitCode, output)
	}
	inventory := output["testEvidenceInventory"].(map[string]any)
	entries := inventory["entries"].([]any)
	if !entryFalsifierHas(entries, "test.coverage.semantic_replacement", "supersessionDeclarationRef", "proof.coverage.semantic_replacement") {
		t.Fatalf("composed inventory lost supersessionDeclarationRef: %#v", inventory)
	}
}

func TestBuildRejectsDirectFailedChildReports(t *testing.T) {
	input := validComposeInput(t, baseInventoryEntries()).(map[string]any)
	normalized := input["normalizedTestEvidenceInventory"].(map[string]any)
	delete(input, "compactProofContract")
	delete(input, "normalizedTestEvidenceInventory")
	proof := directRequirementProofBinding(t)
	proof["bindings"].([]any)[0].(map[string]any)["commandIds"] = []any{"proofkit.coverage.unknown"}
	input["requirementProofBinding"] = proof
	input["testEvidenceInventory"] = normalized["inventory"]

	_, _, err := Build(input)
	if err == nil || !strings.Contains(err.Error(), "requires passed requirement proof binding admission") {
		t.Fatalf("Build() error=%v, want failed proof binding child rejection", err)
	}
}

func TestBuildRejectsDiscoveryDraftCandidateInventoryAsStrictInventory(t *testing.T) {
	input := validComposeInput(t, baseInventoryEntries()).(map[string]any)
	delete(input, "compactProofContract")
	delete(input, "normalizedTestEvidenceInventory")
	input["requirementProofBinding"] = directRequirementProofBinding(t)
	input["testEvidenceInventory"] = map[string]any{
		"schemaVersion": json.Number("1"),
		"inventoryId":   "proofkit.coverage.discovery_candidate",
		"candidateKind": "proofkit.test-inventory-discovery-draft.candidate-inventory",
		"authority":     "caller_owned_test_discovery_candidate_inventory",
		"entries":       []any{},
		"nonClaims":     []any{"Candidate inventory is not strict test evidence."},
	}

	_, _, err := Build(input)
	if err == nil || !strings.Contains(err.Error(), "unsupported field") {
		t.Fatalf("Build() error=%v, want candidate inventory rejection", err)
	}
}

func TestBuildRejectsDirectSourceSetInventoryWithoutNormalizedEnvelope(t *testing.T) {
	input := validComposeInput(t, baseInventoryEntries()).(map[string]any)
	delete(input, "compactProofContract")
	delete(input, "normalizedTestEvidenceInventory")
	input["requirementProofBinding"] = directRequirementProofBinding(t)
	sourceText := `{
  "schemaVersion": 1,
  "inventoryId": "proofkit.coverage.inventory.fragment",
  "authority": "caller_owned_inventory",
  "sourceId": "source.coverage.fragment",
  "entries": [` + baseInventoryEntries() + `],
  "nonClaims": ["Source-set fragment fixture does not execute tests."]
}`
	input["testEvidenceInventory"] = map[string]any{
		"schemaVersion": json.Number("1"),
		"inventoryId":   "proofkit.coverage.inventory.source_set",
		"authority":     "caller_owned_inventory_source_set",
		"sourceColumns": []any{"source_id", "path", "sha256", "role", "non_claims"},
		"sources": []any{
			[]any{
				"source.coverage.fragment",
				"docs/contracts/test-inventory/coverage.v1.json",
				fmt.Sprintf("%x", sha256.Sum256([]byte(sourceText))),
				"test_evidence_inventory_fragment",
				[]any{"Source-set row fixture does not execute tests."},
			},
		},
		"sourceTexts": []any{
			map[string]any{
				"path": "docs/contracts/test-inventory/coverage.v1.json",
				"text": sourceText,
			},
		},
		"nonClaims": []any{"Source-set fixture must use normalized envelope before coverage compose."},
	}

	_, _, err := Build(input)
	if err == nil || !strings.Contains(err.Error(), "use normalizedTestEvidenceInventory for source-set inventory") {
		t.Fatalf("Build() error=%v, want source-set direct-mode rejection", err)
	}
}

func TestBuildRejectsDirectInventoryWithoutNormalizedEnvelope(t *testing.T) {
	input := validComposeInput(t, baseInventoryEntries()).(map[string]any)
	normalized := input["normalizedTestEvidenceInventory"].(map[string]any)
	input["normalizedTestEvidenceInventory"] = normalized["inventory"]

	_, _, err := Build(input)
	if err == nil || !strings.Contains(err.Error(), "normalizedTestEvidenceInventory") {
		t.Fatalf("Build() error=%v, want normalized envelope failure", err)
	}
}

func TestBuildRejectsFabricatedDirectEnvelopeWithSourceMetadata(t *testing.T) {
	commandcoverage.SemanticRoute(t, "proofkit.command_coverage.source_oracle.v1.060779660800594907269041501547271398346431553050593761603864645719347862956228")
	input := validComposeInput(t, baseInventoryEntries()).(map[string]any)
	normalized := input["normalizedTestEvidenceInventory"].(map[string]any)
	normalized["sourceCount"] = json.Number("1")
	normalized["sources"] = []any{
		[]any{"source.coverage", "docs/contracts/test-inventory/coverage.v1.json", strings.Repeat("a", 64), "test_evidence_inventory_fragment", []any{"Fabricated source metadata."}},
	}
	normalized["inputPaths"] = []any{"docs/contracts/test-inventory/coverage.v1.json"}

	_, _, err := Build(input)
	if err == nil || !strings.Contains(err.Error(), "direct inventory envelope must not declare source-set metadata") {
		t.Fatalf("Build() error=%v, want fabricated direct envelope failure", err)
	}
}

func TestBuildRejectsSourceSetEnvelopeMissingEntrySourceCoverage(t *testing.T) {
	input := validComposeInput(t, baseInventoryEntries()).(map[string]any)
	normalized := input["normalizedTestEvidenceInventory"].(map[string]any)
	normalized["sourceAuthority"] = "caller_owned_inventory_source_set"
	normalized["sourceCount"] = json.Number("1")
	normalized["sources"] = []any{
		[]any{"source.coverage", "docs/contracts/test-inventory/coverage.v1.json", strings.Repeat("a", 64), "test_evidence_inventory_fragment", []any{"Source metadata is fixture-only."}},
	}
	normalized["inputPaths"] = []any{"docs/contracts/test-inventory/coverage.v1.json"}

	_, _, err := Build(input)
	if err == nil || !strings.Contains(err.Error(), "entrySources must cover every nested inventory entry") {
		t.Fatalf("Build() error=%v, want missing entrySources coverage failure", err)
	}
}

func TestBuildRejectsWrongNormalizedSourceColumns(t *testing.T) {
	input := validComposeInput(t, baseInventoryEntries()).(map[string]any)
	normalized := input["normalizedTestEvidenceInventory"].(map[string]any)
	normalized["sourceColumns"] = []any{"source_id", "path", "role", "sha256", "non_claims"}

	_, _, err := Build(input)
	if err == nil || !strings.Contains(err.Error(), "sourceColumns must equal") {
		t.Fatalf("Build() error=%v, want sourceColumns exact-order failure", err)
	}
}

func TestBuildRejectsSelectedOwnerScopeDrift(t *testing.T) {
	input := validComposeInput(t, baseInventoryEntries()).(map[string]any)
	input["selectedOwnerIds"] = []any{"proofkit.other"}

	_, _, err := Build(input)
	if err == nil || !strings.Contains(err.Error(), "selectedOwnerIds must equal coverageUniverse ownerIds") {
		t.Fatalf("Build() error=%v, want selected owner mismatch", err)
	}
}

func TestBuildRejectsInventoryOwnerOutsideSelectedScope(t *testing.T) {
	input := validComposeInput(t, baseInventoryEntries()).(map[string]any)
	normalized := input["normalizedTestEvidenceInventory"].(map[string]any)
	inventory := normalized["inventory"].(map[string]any)
	entry := inventory["entries"].([]any)[0].(map[string]any)
	entry["ownerId"] = "proofkit.other"

	_, _, err := Build(input)
	if err == nil || !strings.Contains(err.Error(), "outside selectedOwnerIds") {
		t.Fatalf("Build() error=%v, want inventory owner scope failure", err)
	}
}

func TestBuildPreservesInventoryQualityFindings(t *testing.T) {
	input := validComposeInput(t, baseInventoryEntries()).(map[string]any)
	normalized := input["normalizedTestEvidenceInventory"].(map[string]any)
	inventory := normalized["inventory"].(map[string]any)
	entry := inventory["entries"].([]any)[0].(map[string]any)
	entry["qualityFindings"] = []any{
		map[string]any{
			"findingId":        "finding.coverage.warning",
			"class":            "tautology",
			"severity":         "warning",
			"ownerReviewState": "candidate",
			"evidenceRefs":     []any{"proofkit.coverage.command"},
			"nonClaims":        []any{"Quality finding fixture is warning-only."},
		},
	}

	output, exitCode, err := Build(input)
	if err != nil {
		t.Fatalf("Build() error = %v", err)
	}
	if exitCode != 0 {
		t.Fatalf("Build() exitCode=%d output=%#v", exitCode, output)
	}
	outputInventory := output["testEvidenceInventory"].(map[string]any)
	outputEntry := outputInventory["entries"].([]any)[0].(map[string]any)
	findings := outputEntry["qualityFindings"].([]any)
	if len(findings) != 1 {
		t.Fatalf("qualityFindings len=%d want 1: %#v", len(findings), outputEntry)
	}
	finding := findings[0].(map[string]any)
	if finding["findingId"] != "finding.coverage.warning" ||
		finding["class"] != "tautology" ||
		finding["severity"] != "warning" {
		t.Fatalf("quality finding was not preserved: %#v", finding)
	}
}

func TestBuildOutputIsStableForReorderedInventoryEntries(t *testing.T) {
	first := inventoryEntry("test.coverage.first", "proofkit.coverage.first", "internal/command/requirementcoverageinput/first_test.go", "first")
	second := inventoryEntry("test.coverage.second", "proofkit.coverage.second", "internal/command/requirementcoverageinput/second_test.go", "second")
	left, _, err := Build(validComposeInput(t, first+","+second))
	if err != nil {
		t.Fatalf("Build(left) error = %v", err)
	}
	right, _, err := Build(validComposeInput(t, second+","+first))
	if err != nil {
		t.Fatalf("Build(right) error = %v", err)
	}
	leftJSON, err := json.Marshal(left)
	if err != nil {
		t.Fatalf("marshal left: %v", err)
	}
	rightJSON, err := json.Marshal(right)
	if err != nil {
		t.Fatalf("marshal right: %v", err)
	}
	if string(leftJSON) != string(rightJSON) {
		t.Fatalf("composed output must be stable for reordered inventory entries\nleft=%s\nright=%s", leftJSON, rightJSON)
	}
}

func TestBuildRejectsObservedSurfaceIDCollisionWithDeclaredSurface(t *testing.T) {
	input := validComposeInput(t, baseInventoryEntries()).(map[string]any)
	universe := input["coverageUniverse"].(map[string]any)
	universe["testSurfaces"] = []any{
		map[string]any{
			"surfaceId": observedTestSurfaceID("proofkit.coverage", "internal/command/requirementcoverageinput/requirementcoverageinput_test.go"),
			"ownerId":   "proofkit.coverage",
			"path":      "internal/command/requirementcoverageinput/other_test.go",
		},
	}

	_, _, err := Build(input)
	if err == nil || !strings.Contains(err.Error(), "observed test surface id collision") {
		t.Fatalf("Build() error=%v, want observed surface collision", err)
	}
}

func TestComposeObservedSurfaceIDAtOwnerLengthBoundary(t *testing.T) {
	const observedPath = "internal/command/requirementcoverageinput/requirementcoverageinput_test.go"
	for _, length := range []int{217, 218, 256} {
		t.Run(fmt.Sprint(length), func(t *testing.T) {
			owner := strings.Repeat("a", length-1) + "b"
			input := validComposeInput(t, baseInventoryEntries()).(map[string]any)
			input["selectedOwnerIds"] = []any{owner}
			source := input["requirementSource"].(map[string]any)
			group := source["groups"].([]any)[0].(map[string]any)
			member := group["members"].([]any)[0].(map[string]any)
			member["fields"].(map[string]any)["ownerId"] = owner
			inventory := input["normalizedTestEvidenceInventory"].(map[string]any)["inventory"].(map[string]any)
			inventory["entries"].([]any)[0].(map[string]any)["ownerId"] = owner
			universe := input["coverageUniverse"].(map[string]any)
			universe["ownerIds"] = []any{owner}
			for _, key := range []string{"codeSurfaces", "specSurfaces", "testSurfaces"} {
				universe[key].([]any)[0].(map[string]any)["ownerId"] = owner
			}
			unrelated := universe["testSurfaces"].([]any)[0].(map[string]any)

			output, exitCode, err := Build(input)
			if err != nil || exitCode != 0 {
				t.Fatalf("compose owner length %d: exit=%d, err=%v", length, exitCode, err)
			}
			if _, _, err := requirementcoverageview.BuildJSON(output, requirementcoverageview.Options{}); err != nil {
				t.Fatalf("view must admit composed surfaces: %v", err)
			}
			sum := sha256.Sum256([]byte(owner + "\x00" + observedPath))
			digest := strings.Map(func(r rune) rune {
				return 'a' + rune(strings.IndexRune("0123456789abcdef", r))
			}, fmt.Sprintf("%x", sum[:8]))
			wantID := "surface.observed_test." + digest
			if length == 217 {
				wantID = "surface.observed_test." + owner + "." + digest
				if len(wantID) != admit.MaxRuleIDBytes {
					t.Fatal("control must be at the RuleID limit")
				}
			}
			surfaces := output["coverageUniverse"].(map[string]any)["testSurfaces"].([]any)
			wantObserved := map[string]any{"surfaceId": wantID, "ownerId": owner, "path": observedPath}
			if !reflect.DeepEqual(surfaces, []any{unrelated, wantObserved}) {
				t.Fatalf("testSurfaces=%#v, want unchanged declaration and %#v", surfaces, wantObserved)
			}

			if length == 218 {
				explicit := map[string]any{"surfaceId": "surface.explicit_test", "ownerId": owner, "path": observedPath}
				universe["testSurfaces"] = []any{unrelated, explicit}
				output, exitCode, err := Build(input)
				if err != nil || exitCode != 0 {
					t.Fatalf("compose explicit surface: exit=%d, err=%v", exitCode, err)
				}
				if got := output["coverageUniverse"].(map[string]any)["testSurfaces"]; !reflect.DeepEqual(got, []any{unrelated, explicit}) {
					t.Fatalf("explicit or unrelated surface changed: %#v", got)
				}
				unrelated["surfaceId"] = wantID
				universe["testSurfaces"] = []any{unrelated}
				if got, code, err := Build(input); got != nil || code != 1 || err == nil || !strings.Contains(err.Error(), "observed test surface id collision") {
					t.Fatalf("compose must reject bounded ID collision: exit=%d, err=%v", code, err)
				}
			}
		})
	}
}

func validComposeInput(t *testing.T, inventoryEntries string) any {
	t.Helper()
	input, err := admission.DecodeJSON(strings.NewReader(`{
  "schemaVersion": 3,
  "composerInputId": "proofkit.coverage.compose",
  "viewInputId": "proofkit.coverage.view",
  "selectedOwnerIds": ["proofkit.coverage"],
  "requirementSource": {
    "kind": "proofkit.requirement-source",
    "schemaVersion": 2,
    "sourceId": "proofkit.coverage.source",
    "specPackagePath": "docs/specs/proofkit-coverage",
    "groups": [{"groupId": "RGRP-COVERAGE", "profileId": "", "statementStem": "", "sharedPremises": [], "members": [
      {
        "requirementId": "REQ-PROOFKIT-COVERAGE-001",
        "statementCompletion": "Coverage input composition must preserve declared coverage universe facts.",
        "fields": {
        "ownerId": "proofkit.coverage",
        "claimLevel": "blocking",
        "riskClass": "high",
        "proofBindingRefs": ["proofkit/requirement-bindings.json"],
        "nonClaimRefs": [],
        "externalNonClaimRefs": [],
        "nonClaims": ["Coverage composer fixture does not execute native tests."],
        "lifecycle": {"state": "active", "replacementRequirementIds": [], "evidenceRefs": []},
        "deferral": null,
        "updatePolicy": {
          "reviewOwnerId": "proofkit.coverage",
          "requiresImpactDeclaration": true,
          "requiresProofBindingReview": true
        }
      }}
    ]}],
    "sourceNonClaims": ["Coverage composer fixture source is test-only."]
  },
  "compactProofContract": {
    "schema_version": 2,
    "authority_state": "caller_owned_declaration",
    "contract_id": "proofkit.coverage.compact",
    "contract_kind": "requirement_proof_route_declaration",
    "normalization_profile": "proofkit.compact.declaration.v2",
    "non_claims": ["Compact fixture does not execute witnesses."],
    "surface_columns": ["surface_id", "required_environment_classes", "preconditioned_environment_classes"],
    "surfaces": [["proofkit.coverage", ["local-go"], []]],
    "witness_columns": ["selector", "environment_classes", "verify_commands", "resolution_order_index"],
    "binding_columns": ["requirement_id", "surface_id", "scenario_id", "invariant_role", "owned_invariant", "blocking_status", "required_environment_classes", "positive_witness", "falsification_witness", "verify_commands", "declared_mutation_resistance_claim_id"],
    "bindings": [[
      "REQ-PROOFKIT-COVERAGE-001",
      "proofkit.coverage",
      "proofkit.coverage::scenario",
      "contract",
      "proofkit.coverage.invariant",
      "blocking",
      ["local-go"],
      ["internal/command/requirementcoverageinput/requirementcoverageinput_test.go::positive", ["local-go"], ["go test ./internal/command/requirementcoverageinput"], 0],
      ["internal/command/requirementcoverageinput/requirementcoverageinput_test.go::falsification", ["local-go"], ["go test ./internal/command/requirementcoverageinput"], 1],
      ["go test ./internal/command/requirementcoverageinput"],
      "proofkit.coverage.mutation_claim"
    ]]
  },
  "normalizedTestEvidenceInventory": {
    "schemaVersion": 1,
    "normalizedInventoryId": "proofkit.coverage.inventory.normalized",
    "normalizedKind": "proofkit.test-evidence-inventory.normalized",
    "sourceAuthority": "caller_owned_inventory",
    "sourceCount": 0,
    "sourceColumns": ["source_id", "path", "sha256", "role", "non_claims"],
    "sources": [],
    "entrySources": [],
    "inputPaths": [],
    "inventory": {
      "schemaVersion": 1,
      "inventoryId": "proofkit.coverage.inventory",
      "authority": "caller_owned_inventory",
      "entries": [`+inventoryEntries+`],
      "nonClaims": ["Inventory fixture does not execute native tests."]
    },
    "nonClaims": ["Normalized fixture is a caller-owned data product."]
  },
  "coverageUniverse": {
    "schemaVersion": 1,
    "universeId": "proofkit.coverage.universe",
    "authority": "caller_owned_inventory",
    "completenessDeclaration": "selected_owner_surfaces",
    "ownerIds": ["proofkit.coverage"],
    "codeSurfaces": [{"surfaceId": "proofkit.coverage.code", "ownerId": "proofkit.coverage", "path": "internal/command/requirementcoverageinput"}],
    "specSurfaces": [{"surfaceId": "proofkit.coverage.spec", "ownerId": "proofkit.coverage", "path": "docs/specs/proofkit-coverage/requirements.v2.json"}],
    "testSurfaces": [{"surfaceId": "proofkit.coverage.missing_test", "ownerId": "proofkit.coverage", "path": "internal/command/requirementcoverageinput/missing_test.go"}],
    "commandRefs": ["proofkit.coverage.missing"],
    "nonClaims": ["Coverage composer fixture is selected-owner scope only."]
  },
  "ownerInvariantRegistry": null,
  "localEnvironmentPolicy": {"authority": "caller_provided", "localEnvironmentClasses": ["local-go"]},
  "options": {"scope": "graph"}
}`), 1<<20)
	if err != nil {
		t.Fatalf("decode fixture: %v", err)
	}
	return input
}

func directRequirementProofBinding(t *testing.T) map[string]any {
	t.Helper()
	input, err := admission.DecodeJSON(strings.NewReader(`{
  "schemaVersion": 1,
  "bindingId": "proofkit.coverage.binding",
  "requirements": [
    {
      "requirementId": "REQ-PROOFKIT-COVERAGE-001",
      "ownerId": "proofkit.coverage",
      "specPath": "docs/specs/proofkit-coverage/requirements.v2.json",
      "claimLevel": "blocking",
      "proofState": "witness_backed",
      "nonClaims": ["Coverage direct binding fixture does not execute witnesses."]
    }
  ],
  "bindings": [
    {
      "requirementId": "REQ-PROOFKIT-COVERAGE-001",
      "scenarioId": "proofkit.coverage.scenario",
      "witnessId": "proofkit.coverage.witness",
      "witnessKind": "contract",
      "witnessPath": "internal/command/requirementcoverageinput/requirementcoverageinput_test.go",
      "commandIds": ["proofkit.coverage.command"],
      "environmentClasses": ["local-go"]
    }
  ],
  "witnessCommands": [
    {
      "commandId": "proofkit.coverage.command",
      "command": "go test ./internal/command/requirementcoverageinput",
      "environmentClass": "local-go"
    }
  ],
  "selection": {"changedPaths": [], "ownerIds": [], "requirementIds": []},
  "nonClaims": ["Coverage direct binding fixture does not prove command pass evidence."]
}`), 1<<20)
	if err != nil {
		t.Fatalf("decode direct requirement proof binding fixture: %v", err)
	}
	return input.(map[string]any)
}

func baseInventoryEntries() string {
	return inventoryEntry(
		"test.coverage.semantic",
		"proofkit.coverage.command",
		"internal/command/requirementcoverageinput/requirementcoverageinput_test.go",
		"semantic",
	)
}

func supersedingInventoryEntries() string {
	return inventoryEntry(
		"test.coverage.semantic",
		"proofkit.coverage.command",
		"internal/command/requirementcoverageinput/requirementcoverageinput_test.go",
		"semantic",
	) + `,` + `{
  "testId": "test.coverage.semantic_replacement",
  "selector": "internal/command/requirementcoverageinput/requirementcoverageinput_test.go::semantic_replacement",
  "sourcePath": "internal/command/requirementcoverageinput/requirementcoverageinput_test.go",
  "ownerId": "proofkit.coverage",
  "evidenceClass": "declared_semantic_falsifier_route",
  "requirementRefs": ["REQ-PROOFKIT-COVERAGE-001"],
  "ownerInvariantRefs": ["proof.coverage.semantic_replacement"],
  "commandRefs": ["proofkit.coverage.command"],
  "witnessRefs": [],
  "falsifier": {
    "falsifierId": "falsifier.coverage.semantic_replacement",
    "negativeCaseId": "case.coverage.semantic",
    "wrongImplementationClassId": "wrong.coverage.semantic",
    "dominanceGroup": "coverage.semantic",
    "supersedes": ["falsifier.coverage.semantic"],
    "supersessionDeclarationRef": "proof.coverage.semantic_replacement"
  },
  "oracle": {
    "oracleId": "oracle.coverage.semantic_replacement",
    "oracleKind": "negative_exit_and_diagnostic",
    "expectedPublicOutcome": "failed report with diagnostic",
    "assertionSummary": "Replacement coverage composer fixture dominates the original semantic falsifier."
  },
  "nonClaims": []
}`
}

func inventoryEntry(testID string, commandRef string, sourcePath string, suffix string) string {
	return `{
  "testId": "` + testID + `",
  "selector": "` + sourcePath + `::` + suffix + `",
  "sourcePath": "` + sourcePath + `",
  "ownerId": "proofkit.coverage",
  "evidenceClass": "declared_semantic_falsifier_route",
  "requirementRefs": ["REQ-PROOFKIT-COVERAGE-001"],
  "ownerInvariantRefs": [],
  "commandRefs": ["` + commandRef + `"],
  "witnessRefs": [],
  "falsifier": {
    "falsifierId": "falsifier.coverage.` + suffix + `",
    "negativeCaseId": "case.coverage.` + suffix + `",
    "wrongImplementationClassId": "wrong.coverage.` + suffix + `",
    "dominanceGroup": "coverage.` + suffix + `",
    "supersedes": []
  },
  "oracle": {
    "oracleId": "oracle.coverage.` + suffix + `",
    "oracleKind": "negative_exit_and_diagnostic",
    "expectedPublicOutcome": "failed report with diagnostic",
    "assertionSummary": "Coverage composer fixture has a semantic falsifier."
  },
  "nonClaims": []
	}`
}

func entryFalsifierHas(entries []any, testID string, key string, want any) bool {
	for _, rawEntry := range entries {
		entry := rawEntry.(map[string]any)
		if entry["testId"] != testID {
			continue
		}
		falsifier := entry["falsifier"].(map[string]any)
		return falsifier[key] == want
	}
	return false
}

func stringsOf(raw any) []string {
	values := raw.([]any)
	out := make([]string, 0, len(values))
	for _, value := range values {
		out = append(out, value.(string))
	}
	return out
}

func surfacePaths(raw any) []string {
	values := raw.([]any)
	out := make([]string, 0, len(values))
	for _, value := range values {
		out = append(out, value.(map[string]any)["path"].(string))
	}
	sort.Strings(out)
	return out
}
