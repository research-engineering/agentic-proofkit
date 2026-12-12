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
