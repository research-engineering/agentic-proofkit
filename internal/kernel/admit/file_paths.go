package admit

import (
	"fmt"
	"strings"

	"github.com/research-engineering/agentic-proofkit/internal/kernel/unicodepolicy"
)

// RepoRelativePath admits a JSON path without applying prose normalization.
// Leading and trailing spaces are part of the filename.
func RepoRelativePath(raw any, context string) (string, error) {
	value, ok := raw.(string)
	if !ok || !unicodepolicy.ValidScalarString(value) {
		return "", fmt.Errorf("%s must be a repository-relative POSIX path", context)
	}
	return SafeRepoRelativePath(value, context)
}

// RepoFilePathsOverlap compares admitted, nonempty POSIX file paths exactly.
// It does not apply host-dependent aliases or claim filesystem materialization.
func RepoFilePathsOverlap(left, right string) bool {
	return left == right || strings.HasPrefix(left, right+"/") || strings.HasPrefix(right, left+"/")
}
