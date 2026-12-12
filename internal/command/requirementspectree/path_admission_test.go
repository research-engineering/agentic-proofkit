package requirementspectree

import "testing"

func TestTreeRoundTripPreservesLiteralSourceAndOverlayPaths(t *testing.T) {
	for _, path := range []string{"report.json", " report.json", "report.json ", "docs/risk-assessment.md"} {
		input := validTreeInput()
		sourceRefMap(input, "submodule", "source.submodule")["sourcePath"] = path
		overlayMap(input, "overlay.rendered.module")["refPath"] = path
		result, err := Evaluate(input)
		if err != nil || result.ExitCode != 0 {
			t.Fatalf("tree with %q: exit=%d, error=%v", path, result.ExitCode, err)
		}
		wire := TreeValue(result.Tree)
		if sourceRefMap(wire, "submodule", "source.submodule")["sourcePath"] != path ||
			overlayMap(wire, "overlay.rendered.module")["refPath"] != path {
			t.Fatalf("source or overlay lost path %q", path)
		}
	}
}
