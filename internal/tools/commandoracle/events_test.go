package commandoracle

import "testing"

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
	line := []byte(`{"Action":"output","Output":"x","OutputType":"frame","Package":"example.test/p","Path":"internal/sample/sample_test.go"}`)
	if _, err := admitEvent(line); err != nil {
		t.Fatalf("admitEvent() error = %v", err)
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
