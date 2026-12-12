package adoptionmaterialization

import (
	"context"
	"testing"

	"github.com/research-engineering/agentic-proofkit/internal/command/requirementbinding"
	"github.com/research-engineering/agentic-proofkit/internal/command/requirementsourceadmission"
	"github.com/research-engineering/agentic-proofkit/internal/command/testevidenceinventory"
	"github.com/research-engineering/agentic-proofkit/internal/kernel/digest"
)

func TestPathRoleLedgerUsesCurrentCanonicalClasses(t *testing.T) {
	if err := validatePathRoles([]pathUse{{Path: "docs/s\u015b", Role: roleBindingTarget, Target: true}, {Path: "docs/\u00df\u0301", Role: roleOverviewReference}}); err == nil {
		t.Fatal("current merged path-role class admitted")
	}
	if err := validatePathRoles([]pathUse{{Path: "\u1fb3\u030a", Role: roleBindingTarget, Target: true}, {Path: "\u03b1\u03b9\u030a", Role: roleOverviewReference}}); err != nil {
		t.Fatal("current split path-role class rejected")
	}
}

func TestPathRoleLedgerRejectsWriteReferenceCollisions(t *testing.T) {
	tests := []struct {
		name string
		uses []pathUse
	}{
		{
			name: "overview and binding target",
			uses: []pathUse{
				{Path: "docs/specs/core/overview.md", Role: roleOverviewReference},
				{Path: "docs/specs/core/overview.md", Role: roleBindingTarget, Target: true},
			},
		},
		{
			name: "portable target alias",
			uses: []pathUse{
				{Path: "proofkit/Inventory.json", Role: roleInventoryTarget, Target: true},
				{Path: "proofkit/inventory.json", Role: roleBindingTarget, Target: true},
			},
		},
		{
			name: "reserved namespace reference",
			uses: []pathUse{{Path: ".agentic-proofkit/witness.go", Role: roleWitnessSourceReference}},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := validatePathRoles(test.uses); err == nil {
				t.Fatal("validatePathRoles() admitted an incompatible path-role relation")
			}
		})
	}
	if err := validatePathRoles([]pathUse{
		{Path: "docs/specs/core/requirements.v2.json", Role: roleRequirementSource, Target: true},
		{Path: "docs/specs/core/requirements.v2.json", Role: roleRequirementSpecRef},
		{Path: "internal/core/core_test.go", Role: roleWitnessSourceReference},
		{Path: "internal/core/core_test.go", Role: roleTestSourceReference},
	}); err != nil {
		t.Fatalf("validatePathRoles() rejected compatible owner paths: %v", err)
	}
}

func TestRequirementProjectionRequiresClaimLevelParity(t *testing.T) {
	root := t.TempDir()
	request := validRequest(t, root)
	binding := request["requirementProofBinding"].(map[string]any)["record"].(map[string]any)
	binding["requirements"].([]any)[0].(map[string]any)["claimLevel"] = "advisory"
	if _, err := BuildPlan(context.Background(), request, root); err == nil {
		t.Fatal("BuildPlan() admitted claim-level drift between requirement owners")
	}
}

func TestInventoryReferencesMustResolveThroughBindingEdges(t *testing.T) {
	t.Run("source path without witness refs", testInventorySourcePathWithoutWitnessRefs)
	bindings := []requirementbinding.Binding{
		{RequirementID: "REQ-A", WitnessID: "witness.a", WitnessPath: "a_test.go", CommandIDs: []string{"command.a"}},
		{RequirementID: "REQ-B", WitnessID: "witness.b", WitnessPath: "b_test.go", CommandIDs: []string{"command.b"}},
	}
	requirements := map[string]requirementsourceadmission.Requirement{
		"REQ-A": {RequirementID: "REQ-A"},
		"REQ-B": {RequirementID: "REQ-B"},
	}
	request := Request{
		Binding: requirementbinding.Input{Bindings: bindings},
		Inventory: testevidenceinventory.Inventory{Entries: []testevidenceinventory.Entry{{
			RequirementRefs: []string{"REQ-A"},
			WitnessRefs:     []string{"witness.b"},
			CommandRefs:     []string{"command.b"},
			SourcePath:      "b_test.go",
		}}},
	}
	if err := validateInventoryReferences(request, requirements); err == nil {
		t.Fatal("validateInventoryReferences() admitted globally known but disconnected references")
	}
	request.Inventory.Entries[0] = testevidenceinventory.Entry{
		RequirementRefs: []string{"REQ-A", "REQ-B"},
		WitnessRefs:     []string{"witness.a", "witness.b"},
		CommandRefs:     []string{"command.a", "command.b"},
		SourcePath:      "a_test.go",
	}
	if err := validateInventoryReferences(request, requirements); err == nil {
		t.Fatal("validateInventoryReferences() admitted witnesses from incompatible source paths")
	}
	request.Binding.Bindings[0].WitnessPath = "shared_test.go"
	request.Binding.Bindings[1].WitnessPath = "shared_test.go"
	request.Inventory.Entries[0].SourcePath = "shared_test.go"
	if err := validateInventoryReferences(request, requirements); err != nil {
		t.Fatalf("validateInventoryReferences() rejected a connected shared witness source: %v", err)
	}
}

func testInventorySourcePathWithoutWitnessRefs(t *testing.T) {
	root := t.TempDir()
	raw := validRequest(t, root)
	inventory := raw["testEvidenceInventory"].(map[string]any)
	entry := inventory["record"].(map[string]any)["entries"].([]any)[0].(map[string]any)
	entry["witnessRefs"] = []any{}
	request, err := admitRequest(raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, matched := range []bool{true, false} {
		if !matched {
			entry["sourcePath"] = "internal/other/something_test.go"
			entry["selector"] = "go test ./internal/other -run TestSomething"
		}
		if _, err := BuildPlan(t.Context(), raw, root); (err == nil) != matched {
			t.Fatalf("plan for matched=%t: %v", matched, err)
		}
		// Independently encode a digest-matched project, including one written
		// by a predecessor whose inventory points outside the binding route.
		_, request.Inventory, err = admitInventoryArtifact(inventory)
		if err != nil {
			t.Fatal(err)
		}
		children, err := childArtifacts(request)
		if err != nil {
			t.Fatal(err)
		}
		manifest, err := buildManifest(request, children)
		if err != nil {
			t.Fatal(err)
		}
		var records []RoutedProjectRecord
		for _, child := range children {
			records = append(records, RoutedProjectRecord{Path: child.Path, Content: child.Content})
		}
		result, err := AdmitMaterializedProject(manifest, records)
		if err != nil || !result.ClosureEvaluated || result.ClosureAdmitted != matched || (result.Project != nil) != matched {
			t.Fatalf("materialized project for matched=%t: %#v %v", matched, result, err)
		}
	}
}

func TestManifestAdmissionEqualsProducerImage(t *testing.T) {
	tests := []struct {
		name   string
		routes []Route
	}{
		{
			name: "missing inventory",
			routes: []Route{
				{ArtifactID: digest.SHA256BytesRef([]byte("source-a")), ArtifactKind: ArtifactRequirementSource, Path: "docs/specs/a/requirements.v2.json"},
				{ArtifactID: digest.SHA256BytesRef([]byte("source-b")), ArtifactKind: ArtifactRequirementSource, Path: "docs/specs/b/requirements.v2.json"},
				{ArtifactID: digest.SHA256BytesRef([]byte("binding")), ArtifactKind: ArtifactRequirementBinding, Path: "proofkit/binding.json"},
			},
		},
		{
			name: "duplicate artifact identity",
			routes: []Route{
				{ArtifactID: digest.SHA256BytesRef([]byte("duplicate")), ArtifactKind: ArtifactRequirementSource, Path: "docs/specs/a/requirements.v2.json"},
				{ArtifactID: digest.SHA256BytesRef([]byte("duplicate")), ArtifactKind: ArtifactRequirementBinding, Path: "proofkit/binding.json"},
				{ArtifactID: digest.SHA256BytesRef([]byte("inventory")), ArtifactKind: ArtifactTestInventory, Path: "proofkit/inventory.json"},
			},
		},
		{
			name: "requirement source outside producer route language",
			routes: []Route{
				{ArtifactID: digest.SHA256BytesRef([]byte("source")), ArtifactKind: ArtifactRequirementSource, Path: "docs/specs/arbitrary.json"},
				{ArtifactID: digest.SHA256BytesRef([]byte("binding")), ArtifactKind: ArtifactRequirementBinding, Path: "proofkit/binding.json"},
				{ArtifactID: digest.SHA256BytesRef([]byte("inventory")), ArtifactKind: ArtifactTestInventory, Path: "proofkit/inventory.json"},
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			manifest := Manifest{
				MaterializationRequestID: "request",
				ProjectID:                "project",
				Routes:                   test.routes,
				SourcePlanID:             "sha256:0000000000000000000000000000000000000000000000000000000000000000",
			}
			manifest.ManifestID, _ = digest.StableJSONSHA256Ref(manifest.identityValue())
			if _, err := AdmitManifest(manifest.JSONValue()); err == nil {
				t.Fatal("AdmitManifest() admitted a record outside the producer image")
			}
		})
	}
}
