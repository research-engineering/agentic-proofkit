package releasechange

import (
	"strings"
	"testing"
)

func TestPythonRollbackDoesNotAssumeARegistryPredecessor(t *testing.T) {
	record, err := Admit(validRecord())
	if err != nil {
		t.Fatal(err)
	}
	for _, published := range []bool{false, true} {
		notes := RenderMarkdown(record, "example", "example-wheel", published)
		if strings.Contains(notes, "uv tool install example-wheel=="+record.PreviousVersion) ||
			strings.Contains(notes, "uv tool install example-wheel=="+record.Version) != published ||
			strings.Contains(notes, "Restore the exact Python/uv version previously admitted by the consumer") != published ||
			!strings.Contains(notes, "npm install --save-dev --save-exact example@"+record.PreviousVersion) {
			t.Fatalf("unexpected rollback instructions with PyPI published=%t:\n%s", published, notes)
		}
	}
}
