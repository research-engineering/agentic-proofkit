package commandoracle

import (
	"fmt"
	"testing"
)

func TestAdmitEventRejectsUnknownActionAndInvalidAuxiliaryTypes(t *testing.T) {
	for _, testCase := range []struct {
		name string
		line string
		want string
	}{
		{name: "unknown action", line: `{"Action":"counterfeit","Package":"example.test/p"}`, want: "event.action_unknown"},
		{name: "failed build on pass", line: `{"Action":"pass","Package":"p","FailedBuild":"p"}`, want: "event.failed_build_wrong_context"},
		{name: "failed build on test", line: `{"Action":"fail","Package":"p","Test":"TestOne","FailedBuild":"p"}`, want: "event.failed_build_wrong_context"},
		{name: "key on run", line: `{"Action":"run","Test":"TestOne","Key":"k"}`, want: "event.attribute_field_wrong_context"},
		{name: "output on pass", line: `{"Action":"pass","Output":"PASS"}`, want: "event.output_field_wrong_context"},
		{name: "output type on pass", line: `{"Action":"pass","OutputType":"frame"}`, want: "event.output_field_wrong_context"},
		{name: "missing output", line: `{"Action":"output","Package":"example.test/p"}`, want: "event.output_missing"},
		{name: "missing frame payload", line: `{"Action":"output","OutputType":"frame","Package":"example.test/p"}`, want: "event.output_missing"},
		{name: "unknown output type", line: `{"Action":"output","Output":"x","OutputType":"bogus","Package":"example.test/p"}`, want: "event.output_type_invalid"},
		{name: "build action as output type", line: `{"Action":"output","Output":"x","OutputType":"build-output","Package":"example.test/p"}`, want: "event.output_type_invalid"},
		{name: "build event", line: `{"Action":"build-output","Output":"x","ImportPath":"example.test/p"}`, want: "event.unknown_field"},
		{name: "elapsed string", line: `{"Action":"start","Elapsed":"0","Package":"example.test/p"}`, want: "event.field_type_invalid"},
		{name: "output object", line: `{"Action":"output","Output":{},"Package":"example.test/p"}`, want: "event.field_type_invalid"},
		{name: "output type object", line: `{"Action":"output","Output":"x","OutputType":{},"Package":"example.test/p"}`, want: "event.field_type_invalid"},
		{name: "path object", line: `{"Action":"output","Output":"x","Package":"example.test/p","Path":{}}`, want: "event.field_type_invalid"},
		{name: "time number", line: `{"Action":"start","Package":"example.test/p","Time":1}`, want: "event.field_type_invalid"},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			if _, err := admitEvent([]byte(testCase.line)); DecisionID(err) != testCase.want {
				t.Fatalf("admitEvent() error = %v, want %s", err, testCase.want)
			}
		})
	}
}

func TestAdmitEventAcceptsGo127OutputMetadata(t *testing.T) {
	for _, line := range []string{
		`{"Action":"output","Output":"plain\n","Package":"example.test/p"}`,
		`{"Action":"output","Output":"x","OutputType":"","Package":"example.test/p"}`,
		`{"Action":"output","Output":"x","OutputType":"frame","Package":"example.test/p"}`,
		`{"Action":"output","Output":"x","OutputType":"error","Package":"example.test/p","Test":"TestOne"}`,
		// test2json can emit an empty fragment at an error end marker.
		`{"Action":"output","Output":"","OutputType":"error-continue","Package":"example.test/p","Test":"TestOne"}`,
	} {
		if _, err := admitEvent([]byte(line)); err != nil {
			t.Fatalf("admitEvent(%s) error = %v", line, err)
		}
	}
}

func TestAdmitEventGo127ResultAndArtifactMetadata(t *testing.T) {
	for _, action := range []string{"start", "run", "pause", "cont", "attr", "output", "pass", "fail", "skip", "bench"} {
		t.Run(action, func(t *testing.T) {
			// Check field context before the ledger evaluates test outcomes.
			line := fmt.Sprintf(`{"Action":%q,"Package":"example.test/p","Elapsed":0}`, action)
			_, err := admitEvent([]byte(line))
			switch action {
			case "pass", "fail", "skip", "bench":
				if err != nil {
					t.Fatalf("result with elapsed time: %v", err)
				}
			default:
				if DecisionID(err) != "event.elapsed_wrong_context" {
					t.Fatalf("elapsed outside a result: %v", err)
				}
			}
			line = fmt.Sprintf(`{"Action":%q,"Package":"example.test/p","Path":"internal/sample"}`, action)
			if _, err := admitEvent([]byte(line)); DecisionID(err) != "event.artifact_path_wrong_context" {
				t.Fatalf("path outside an artifacts event: %v", err)
			}
		})
	}
	if _, err := admitEvent([]byte(`{"Action":"artifacts","Path":"internal/sample"}`)); DecisionID(err) != "event.action_unknown" {
		t.Fatalf("the selected-test runner does not request artifacts: %v", err)
	}
}

func TestEventLedgerRejectsPackageAndTestActionContextDrift(t *testing.T) {
	candidates := syntheticCandidates()
	imports := map[string]string{"./internal/sample": "example.test/proofkit/internal/sample"}
	for _, testCase := range []struct {
		name  string
		event testEvent
		want  string
	}{
		{name: "package run", event: testEvent{Action: "run", Package: imports["./internal/sample"]}, want: "event.package_action_invalid"},
		{name: "test start", event: testEvent{Action: "start", Package: imports["./internal/sample"], Test: "TestShared"}, want: "event.selected_test_action_invalid"},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			ledger, err := newEventLedger(candidates, imports)
			if err != nil {
				t.Fatal(err)
			}
			if err := ledger.observe(testEvent{Action: "start", Package: imports["./internal/sample"]}); err != nil {
				t.Fatal(err)
			}
			if err := ledger.observe(testCase.event); DecisionID(err) != testCase.want {
				t.Fatalf("observe() error = %v, want %s", err, testCase.want)
			}
		})
	}
}
