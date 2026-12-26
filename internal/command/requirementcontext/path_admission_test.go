package requirementcontext

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestContextSnapshotBindsExactCatalogPath(t *testing.T) {
	root := fixtureRepository(t)
	catalog := fixtureCatalog()
	tree := catalog["specTree"].(map[string]any)
	content, err := os.ReadFile(filepath.Join(root, tree["path"].(string)))
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]string{}
	for _, path := range []string{"tree.json", " tree.json", "tree.json ", "inputs/task-requirements.json"} {
		writeFixture(t, root, path, content)
		tree["path"] = path
		wire, err := Compose(root, catalog)
		if err != nil {
			t.Fatalf("compose with %q: %v", path, err)
		}
		snapshot, err := AdmitSnapshot(wire)
		if err != nil || !slices.ContainsFunc(snapshot.Sources, func(s Source) bool {
			return s.Kind == "spec_tree" && s.Path == path
		}) {
			t.Fatalf("snapshot lost tree path %q: %v", path, err)
		}
		if prior, exists := seen[snapshot.SnapshotID]; exists {
			t.Fatalf("paths %q and %q yielded the same snapshot", prior, path)
		}
		seen[snapshot.SnapshotID] = path
	}
}

func TestContextSourceRefAppliesIDLimitToComponent(t *testing.T) {
	for _, kind := range []string{"spec_tree", "proof_binding", "coverage"} {
		t.Run(kind, func(t *testing.T) {
			source := map[string]any{
				"kind": kind, "path": "input.json", "currentDigest": "sha256:" + strings.Repeat("a", 64),
			}
			prefix := kind + ":"
			for _, length := range []int{256 - len(prefix), 257 - len(prefix), 256} {
				ref := prefix + strings.Repeat("a", length)
				source["sourceRef"] = ref
				got, err := admitSources([]any{source})
				if err != nil || len(got) != 1 || got[0].SourceRef != ref {
					t.Fatalf("source ID of length %d: %v", length, err)
				}
			}
			for _, invalid := range []string{prefix, "other:id", prefix + "7bad", prefix + strings.Repeat("a", 257)} {
				source["sourceRef"] = invalid
				if _, err := admitSources([]any{source}); err == nil {
					t.Fatal("invalid source reference admitted")
				}
			}
		})
	}
	// Physical project sources use unprefixed IDs, even for a proof binding.
	source := map[string]any{
		"kind": "proof_binding", "path": "binding.json", "currentDigest": "sha256:" + strings.Repeat("b", 64),
		"sourceRef": strings.Repeat("b", 256),
	}
	if _, err := admitSourceInventory([]any{source}, true); err != nil {
		t.Fatalf("project binding ID: %v", err)
	}
	source["sourceRef"] = "proof_binding:" + source["sourceRef"].(string)
	if _, err := admitSourceInventory([]any{source}, true); err == nil {
		t.Fatal("project ID acquired a catalog prefix allowance")
	}
}

func TestContextDigestReferencesRequireCanonicalSpelling(t *testing.T) {
	root := fixtureRepository(t)
	catalog := fixtureCatalog()
	tree := catalog["specTree"].(map[string]any)
	setExpectedFixtureDigest(t, root, tree)
	canonical := tree["expectedSourceDigest"].(string)
	wire, err := Compose(root, catalog)
	if err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{" " + canonical, canonical + "\n", strings.Replace(canonical, ":", ": ", 1)} {
		tree["expectedSourceDigest"] = invalid
		if _, err := Compose(root, catalog); err == nil {
			t.Fatal("catalog normalized a malformed expected digest")
		}
	}
	for _, field := range []string{"snapshotId", "currentDigest", "expectedDigest"} {
		candidate := deepClone(t, wire)
		target := candidate
		if field != "snapshotId" {
			for _, raw := range candidate["sources"].([]any) {
				record := raw.(map[string]any)
				if record["kind"] == "spec_tree" {
					target = record
				}
			}
		}
		target[field] = strings.Replace(target[field].(string), ":", ": ", 1)
		if _, err := AdmitSnapshot(candidate); err == nil {
			t.Fatalf("context replay normalized a malformed %s", field)
		}
	}
}
