package adoptionmaterialization

import (
	"slices"
	"testing"

	"github.com/research-engineering/agentic-proofkit/internal/kernel/repositorytransaction"
)

func TestMaterializationPlanBindsInventoryToExactFilename(t *testing.T) {
	root := t.TempDir()
	request := validRequest(t, root)
	seen := map[string]string{}
	for _, path := range []string{"inventory.json", " inventory.json", "inventory.json ", "inputs/task-requirements.json"} {
		request["testEvidenceInventory"].(map[string]any)["path"] = path
		plan, err := BuildPlan(t.Context(), request, root)
		if err != nil {
			t.Fatalf("plan for %q: %v", path, err)
		}
		wire := jsonRoundTripValue(t, plan.JSONValue())
		if _, err := PlanOutputShape().Admit(wire, "plan"); err != nil {
			t.Fatalf("plan structure for %q: %v", path, err)
		}
		admitted, err := AdmitPlanOutput(wire)
		if err != nil {
			t.Fatalf("plan replay for %q: %v", path, err)
		}
		if !slices.ContainsFunc(admitted.Manifest.Routes, func(route Route) bool {
			return route.ArtifactKind == ArtifactTestInventory && route.Path == path
		}) || !slices.ContainsFunc(admitted.Transaction.Operations, func(op repositorytransaction.Operation) bool {
			return op.Path == path
		}) {
			t.Fatalf("manifest or transaction lost inventory path %q", path)
		}
		if prior, exists := seen[admitted.Transaction.TransactionID]; exists {
			t.Fatalf("paths %q and %q yielded the same transaction", prior, path)
		}
		seen[admitted.Transaction.TransactionID] = path
	}
}
