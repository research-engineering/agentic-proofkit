package admit

import "testing"

func TestRepoRelativePathPreservesRawNamesAndRejectsWithoutEcho(t *testing.T) {
	for _, path := range []string{"a", " a", "a ", "\u00a0a\u3000", "docs/risk-assessment.md", "inputs/task-validation.json"} {
		if got, err := RepoRelativePath(path, "locator"); err != nil || got != path {
			t.Fatalf("path %q became %q: %v", path, got, err)
		}
	}
	for _, raw := range []any{nil, 7, []any{"a"}, "", "bad\xff", "bad\n", "\tbad", "/bad", "bad\\name"} {
		if got, err := RepoRelativePath(raw, "locator"); err == nil || got != "" || err.Error() != "locator must be a repository-relative POSIX path" {
			t.Fatalf("expected a fixed path rejection, got %q and %v", got, err)
		}
	}
	for _, fixture := range ReportVisibleRedactionFixtures() {
		if got, err := RepoRelativePath("results/"+fixture.Input, "locator"); err == nil || got != "" || err.Error() != "locator must be a repository-relative POSIX path" {
			t.Fatalf("expected a fixed rejection for %s", fixture.Name)
		}
	}
}

func TestRepoFilePathsOverlapUsesExactComponents(t *testing.T) {
	for _, row := range []struct {
		left, right string
		conflict    bool
	}{
		{"inputs/a", "inputs/a", true},
		{"inputs/a", "inputs/a/b.json", true},
		{"inputs/a", "inputs/ab.json", false},
		{"inputs/a", "inputs/a-b.json", false},
		{"inputs/A", "inputs/a", false},
		{"inputs/a ", "inputs/a /b.json", true},
		{"inputs/a ", "inputs/a/b.json", false},
		{"inputs/*", "inputs/file", false},
	} {
		if RepoFilePathsOverlap(row.left, row.right) != row.conflict || RepoFilePathsOverlap(row.right, row.left) != row.conflict {
			t.Fatalf("component conflict differs for %q and %q", row.left, row.right)
		}
	}
}
