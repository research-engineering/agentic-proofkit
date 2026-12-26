package commandoracle

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"sort"
	"strings"

	"github.com/research-engineering/agentic-proofkit/internal/app"
	"github.com/research-engineering/agentic-proofkit/internal/kernel/admission"
	"github.com/research-engineering/agentic-proofkit/internal/kernel/admit"
	"github.com/research-engineering/agentic-proofkit/internal/testsupport/commandcoverage"
)

const (
	maxEventLineBytes = 1 << 20
	maxEventBytes     = 64 << 20
	maxEventCount     = 2_000_000
)

type testEvent struct {
	Action      string
	FailedBuild string `json:",omitempty"`
	Key         string `json:",omitempty"`
	Package     string
	Test        string
	Value       string `json:",omitempty"`
}

type selectedTestKey struct {
	Package string
	Test    string
}

// A test can call Parallel only once. Resuming must preserve that fact.
type testPhase uint8

const (
	testPending testPhase = iota
	testRunning
	testPaused
	testResumed
	testPassed
)

func (phase testPhase) active() bool {
	return phase == testRunning || phase == testResumed
}

type selectedTestState struct {
	attributes map[string]struct{}
	phase      testPhase
}

type packageEventState struct {
	passed  bool
	started bool
}

type eventLedger struct {
	expectedAttributes map[selectedTestKey]map[string]struct{}
	descendants        map[selectedTestKey]testPhase
	packages           map[string]*packageEventState
	tests              map[selectedTestKey]*selectedTestState
}

func newEventLedger(candidates []app.CommandCoverageOracleCandidate, packageImports map[string]string) (*eventLedger, error) {
	ledger := &eventLedger{
		expectedAttributes: map[selectedTestKey]map[string]struct{}{},
		descendants:        map[selectedTestKey]testPhase{},
		packages:           map[string]*packageEventState{},
		tests:              map[selectedTestKey]*selectedTestState{},
	}
	for _, candidate := range candidates {
		packageImport, ok := packageImports[candidate.PackagePath]
		if !ok {
			return nil, decision("join.package_import_missing")
		}
		key := selectedTestKey{Package: packageImport, Test: candidate.TestName}
		if _, ok := ledger.tests[key]; !ok {
			ledger.tests[key] = &selectedTestState{attributes: map[string]struct{}{}}
			ledger.expectedAttributes[key] = map[string]struct{}{}
		}
		if _, exists := ledger.expectedAttributes[key][candidate.SourceMarker]; exists {
			return nil, decision("join.attribute_identity_duplicate")
		}
		ledger.expectedAttributes[key][candidate.SourceMarker] = struct{}{}
		if _, exists := ledger.packages[packageImport]; !exists {
			ledger.packages[packageImport] = &packageEventState{}
		}
	}
	return ledger, nil
}

func parseEvents(reader io.Reader, ledger *eventLedger) error {
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 64<<10), maxEventLineBytes)
	totalBytes := 0
	eventCount := 0
	for scanner.Scan() {
		line := append([]byte(nil), scanner.Bytes()...)
		totalBytes += len(line) + 1
		eventCount++
		if totalBytes > maxEventBytes {
			return decision("event.total_bytes_exceeded")
		}
		if eventCount > maxEventCount {
			return decision("event.count_exceeded")
		}
		event, err := admitEvent(line)
		if err != nil {
			return err
		}
		if err := ledger.observe(event); err != nil {
			return err
		}
	}
	if err := scanner.Err(); err != nil {
		return decision("event.line_invalid_or_oversized")
	}
	return nil
}

func admitEvent(line []byte) (testEvent, error) {
	raw, err := admission.DecodeJSON(bytes.NewReader(line), maxEventLineBytes)
	if err != nil {
		return testEvent{}, decision("event.json_invalid")
	}
	record, ok := raw.(map[string]any)
	if !ok {
		return testEvent{}, decision("event.object_required")
	}
	if err := admit.KnownKeys(record, []string{"Action", "Elapsed", "FailedBuild", "Key", "Output", "OutputType", "Package", "Path", "Test", "Time", "Value"}, "go test event"); err != nil {
		return testEvent{}, decision("event.unknown_field")
	}
	action, ok := record["Action"].(string)
	if !ok || strings.TrimSpace(action) == "" {
		return testEvent{}, decision("event.action_invalid")
	}
	if !validEventAction(action) {
		return testEvent{}, decision("event.action_unknown")
	}
	for _, key := range []string{"FailedBuild", "Key", "Output", "OutputType", "Package", "Path", "Test", "Time", "Value"} {
		if value, exists := record[key]; exists {
			if _, ok := value.(string); !ok {
				return testEvent{}, decision("event.field_type_invalid")
			}
		}
	}
	if value, exists := record["Elapsed"]; exists {
		if _, ok := value.(json.Number); !ok {
			return testEvent{}, decision("event.field_type_invalid")
		}
		// Go 1.27 test2json emits durations on result lines and package
		// completion. The ledger separately checks which outcomes may pass.
		switch action {
		case "pass", "fail", "skip", "bench":
		default:
			return testEvent{}, decision("event.elapsed_wrong_context")
		}
	}
	// Path belongs only to the artifacts action. The selected-test runner
	// never requests -artifacts, so no admitted event may carry this field.
	if _, exists := record["Path"]; exists {
		return testEvent{}, decision("event.artifact_path_wrong_context")
	}
	if _, exists := record["FailedBuild"]; exists && (action != "fail" || stringField(record, "Test") != "") {
		return testEvent{}, decision("event.failed_build_wrong_context")
	}
	for _, key := range []string{"Key", "Value"} {
		if _, exists := record[key]; exists && action != "attr" {
			return testEvent{}, decision("event.attribute_field_wrong_context")
		}
	}
	_, hasOutput := record["Output"]
	if action == "output" {
		// Go 1.27 test2json always supplies Output, including empty error
		// fragments. Regular output has a blank or omitted OutputType.
		if !hasOutput {
			return testEvent{}, decision("event.output_missing")
		}
		switch stringField(record, "OutputType") {
		case "", "frame", "error", "error-continue":
		default:
			return testEvent{}, decision("event.output_type_invalid")
		}
	} else if _, hasType := record["OutputType"]; hasOutput || hasType {
		return testEvent{}, decision("event.output_field_wrong_context")
	}
	return testEvent{
		Action:      action,
		FailedBuild: stringField(record, "FailedBuild"),
		Key:         stringField(record, "Key"),
		Package:     stringField(record, "Package"),
		Test:        stringField(record, "Test"),
		Value:       stringField(record, "Value"),
	}, nil
}

func stringField(record map[string]any, key string) string {
	value, _ := record[key].(string)
	return value
}

func validEventAction(action string) bool {
	switch action {
	case "attr", "bench", "cont", "fail", "output", "pass", "pause", "run", "skip", "start":
		return true
	default:
		return false
	}
}

func (ledger *eventLedger) observe(event testEvent) error {
	if !validEventAction(event.Action) {
		return decision("event.action_unknown")
	}
	if event.FailedBuild != "" && (event.Action != "fail" || event.Test != "") {
		return decision("event.failed_build_wrong_context")
	}
	key := selectedTestKey{Package: event.Package, Test: event.Test}
	state, selected := ledger.tests[key]
	packageState, expectedPackage := ledger.packages[event.Package]
	if !expectedPackage {
		return decision("event.package_unknown")
	}
	if event.Test == "" && event.Action == "start" {
		if packageState.started || packageState.passed {
			return decision("event.package_start_duplicate")
		}
		packageState.started = true
		return nil
	}
	if !packageState.started {
		return decision("event.package_not_started")
	}
	if packageState.passed {
		return decision("event.package_already_passed")
	}
	descendant := ledger.selectedDescendant(key)
	if event.Test == "" {
		switch event.Action {
		case "fail", "output", "pass", "skip":
		default:
			return decision("event.package_action_invalid")
		}
	}
	if event.Action == "attr" && event.Key == commandcoverage.ExecutionAttributeKey {
		if !selected {
			return decision("event.reserved_attribute_unknown_test")
		}
		if !state.phase.active() {
			return decision("event.reserved_attribute_wrong_order")
		}
		if _, expected := ledger.expectedAttributes[key][event.Value]; !expected {
			return decision("event.reserved_attribute_unknown_value")
		}
		if _, duplicate := state.attributes[event.Value]; duplicate {
			return decision("event.reserved_attribute_duplicate")
		}
		state.attributes[event.Value] = struct{}{}
		return nil
	}
	if event.Test != "" && !selected && !descendant {
		return decision("event.unselected_test_observed")
	}
	if ledger.selectedDescendantFailedOrSkipped(event) {
		return decision("event.selected_descendant_failed_or_skipped")
	}
	if descendant {
		parent := ledger.selectedParent(key)
		if parent == nil || !parent.phase.active() {
			return decision("event.selected_descendant_wrong_order")
		}
		descendantState := ledger.descendants[key]
		switch event.Action {
		case "run":
			if descendantState != testPending {
				return decision("event.selected_descendant_run_duplicate")
			}
			ledger.descendants[key] = testRunning
		case "pause":
			if descendantState != testRunning {
				return decision("event.selected_descendant_pause_wrong_order")
			}
			ledger.descendants[key] = testPaused
		case "cont":
			if descendantState != testPaused {
				return decision("event.selected_descendant_cont_wrong_order")
			}
			ledger.descendants[key] = testResumed
		case "pass":
			if !descendantState.active() {
				return decision("event.selected_descendant_pass_wrong_order")
			}
			ledger.descendants[key] = testPassed
		case "attr", "output":
			if descendantState == testPending || descendantState == testPassed {
				return decision("event.selected_descendant_auxiliary_wrong_order")
			}
		case "bench", "start":
			return decision("event.selected_descendant_action_invalid")
		}
		return nil
	}
	if selected {
		switch event.Action {
		case "run":
			if state.phase != testPending {
				return decision("event.test_run_duplicate")
			}
			state.phase = testRunning
		case "pass":
			if !state.phase.active() || !ledger.descendantsPassed(key) {
				return decision("event.test_pass_wrong_order")
			}
			if len(state.attributes) != len(ledger.expectedAttributes[key]) {
				return decision("event.test_pass_missing_attributes")
			}
			state.phase = testPassed
		case "fail", "skip":
			return decision("event.selected_test_failed_or_skipped")
		case "pause":
			if state.phase != testRunning || len(state.attributes) != 0 {
				return decision("event.test_pause_wrong_order")
			}
			state.phase = testPaused
		case "cont":
			if state.phase != testPaused {
				return decision("event.test_cont_wrong_order")
			}
			state.phase = testResumed
		case "attr", "output":
			if state.phase == testPending || state.phase == testPassed {
				return decision("event.selected_test_auxiliary_wrong_order")
			}
		case "bench", "start":
			return decision("event.selected_test_action_invalid")
		}
	}
	if event.Test == "" {
		switch event.Action {
		case "pass":
			if !ledger.packageTestsPassed(event.Package) {
				return decision("event.package_pass_before_tests")
			}
			packageState.passed = true
		case "fail", "skip":
			return decision("event.selected_package_failed_or_skipped")
		}
	}
	return nil
}

func (ledger *eventLedger) descendantsPassed(parent selectedTestKey) bool {
	for key, state := range ledger.descendants {
		if key.Package == parent.Package && strings.HasPrefix(key.Test, parent.Test+"/") && state != testPassed {
			return false
		}
	}
	return true
}

func (ledger *eventLedger) selectedDescendant(key selectedTestKey) bool {
	return ledger.selectedParent(key) != nil
}

func (ledger *eventLedger) selectedParent(key selectedTestKey) *selectedTestState {
	for selectedKey, state := range ledger.tests {
		if key.Package == selectedKey.Package && strings.HasPrefix(key.Test, selectedKey.Test+"/") {
			return state
		}
	}
	return nil
}

func (ledger *eventLedger) packageTestsPassed(packageImport string) bool {
	for key, state := range ledger.tests {
		if key.Package == packageImport && state.phase != testPassed {
			return false
		}
	}
	return true
}

func (ledger *eventLedger) selectedDescendantFailedOrSkipped(event testEvent) bool {
	if event.Action != "fail" && event.Action != "skip" {
		return false
	}
	for key := range ledger.tests {
		if event.Package == key.Package && strings.HasPrefix(event.Test, key.Test+"/") {
			return true
		}
	}
	return false
}

func (ledger *eventLedger) finalize() error {
	keys := make([]selectedTestKey, 0, len(ledger.tests))
	for key := range ledger.tests {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(left, right int) bool {
		return keys[left].Package+"\x00"+keys[left].Test < keys[right].Package+"\x00"+keys[right].Test
	})
	for _, key := range keys {
		state := ledger.tests[key]
		if state.phase == testPending {
			return decision("event.test_run_missing")
		}
		if state.phase != testPassed {
			return decision("event.test_pass_missing")
		}
		if len(state.attributes) != len(ledger.expectedAttributes[key]) {
			return decision("event.attribute_closure_missing")
		}
	}
	for _, state := range ledger.descendants {
		if state != testPassed {
			return decision("event.selected_descendant_incomplete")
		}
	}
	packages := make([]string, 0, len(ledger.packages))
	for packageImport := range ledger.packages {
		packages = append(packages, packageImport)
	}
	sort.Strings(packages)
	for _, packageImport := range packages {
		if !ledger.packages[packageImport].started {
			return decision("event.package_start_missing")
		}
		if !ledger.packages[packageImport].passed {
			return decision("event.package_pass_missing")
		}
	}
	return nil
}
