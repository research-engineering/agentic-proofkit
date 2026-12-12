package specproofbundleadmission

import (
	"encoding/json"
	"fmt"
	"slices"
	"sort"

	"github.com/research-engineering/agentic-proofkit/internal/command/proofreceiptadmission"
	"github.com/research-engineering/agentic-proofkit/internal/command/receiptproduceradmission"
	"github.com/research-engineering/agentic-proofkit/internal/command/requirementbinding"
	"github.com/research-engineering/agentic-proofkit/internal/command/witnessschedulerplan"
	"github.com/research-engineering/agentic-proofkit/internal/kernel/admit"
	"github.com/research-engineering/agentic-proofkit/internal/kernel/report"
	"github.com/research-engineering/agentic-proofkit/internal/kernel/stablejson"
)

// Report literals are shared by the producer and its structural description.
const (
	reportKind          = "proofkit.spec-proof-bundle-admission"
	acceptedRuleID      = reportKind + ".accepted"
	acceptedRuleMessage = "spec proof bundle is internally linked and child reports are admitted"
	failureRuleIDPrefix = reportKind + ".failure."
	notAttachedState    = "not_attached"
)

var boundaryNonClaims = []string{
	"Spec proof bundle admission does not approve merge, release, rollout, or production readiness.",
	"Spec proof bundle admission does not authenticate receipt producers.",
	"Spec proof bundle admission does not compute receipt freshness.",
	"Spec proof bundle admission does not execute native witnesses.",
	"Spec proof bundle admission does not read repository files or generated views.",
	"Spec proof bundle admission validates linkage only over caller-provided inputs and reports.",
}

type childReport struct {
	EnvironmentClasses []string
	ExitCode           int
	Failures           []any
	NonClaims          []any
	ProducerProjection receiptproduceradmission.Projection
	ReceiptProjection  proofreceiptadmission.Projection
	Producers          []map[string]any
	ReceiptKinds       []string
	Report             map[string]any
	Receipts           []map[string]any
	State              string
}

func Build(raw any) (report.Record, int, error) {
	record, ok := raw.(map[string]any)
	if !ok {
		return report.Record{}, 1, fmt.Errorf("spec proof bundle admission input must be an object")
	}
	if err := admit.KnownKeys(record, inputKeys, "spec proof bundle admission input"); err != nil {
		return report.Record{}, 1, err
	}
	if !admit.JSONNumberEquals(record["schemaVersion"], 1) {
		return report.Record{}, 1, fmt.Errorf("spec proof bundle admission schemaVersion must be 1")
	}
	bundleID, err := admit.RuleID(record["bundleId"], "spec proof bundle admission bundleId")
	if err != nil {
		return report.Record{}, 1, err
	}
	mergeRequiredReceiptIDs, err := sortedRuleIDs(record["mergeRequiredReceiptIds"], "spec proof bundle admission mergeRequiredReceiptIds", true)
	if err != nil {
		return report.Record{}, 1, err
	}
	nonClaims, err := sortedText(record["nonClaims"], "spec proof bundle admission nonClaims", true)
	if err != nil {
		return report.Record{}, 1, err
	}
	requirementResult, err := requirementbinding.Build(record["requirementBindings"])
	if err != nil {
		return report.Record{}, 1, err
	}
	witnessProjection, witnessReport, witnessExitCode, err := witnessschedulerplan.Evaluate(record["witnessPlan"])
	if err != nil {
		return report.Record{}, 1, err
	}
	receiptProducer, err := optionalChild(record["receiptProducerAdmission"], "receipt producer admission", "proofkit.receipt-producer-admission")
	if err != nil {
		return report.Record{}, 1, err
	}
	receiptAdmission, err := optionalChild(record["receiptAdmission"], "receipt admission", "proofkit.proof-receipt-admission")
	if err != nil {
		return report.Record{}, 1, err
	}
	failures := []string{}
	if requirementResult.Record.State != "passed" {
		failures = append(failures, "requirement bindings report must pass before bundle admission")
	}
	if witnessReport.State != "passed" || witnessExitCode != 0 {
		failures = append(failures, "witness scheduler plan report must pass before bundle admission")
	}
	if receiptProducer != nil && receiptProducer.State != "passed" {
		failures = append(failures, "receipt producer admission report must pass before bundle admission")
	}
	if receiptAdmission != nil && receiptAdmission.State != "passed" {
		failures = append(failures, "receipt admission report must pass before bundle admission")
	}
	links, bindingFailures := linkBindings(witnessProjection, requirementResult.Input)
	failures = append(failures, bindingFailures...)
	failures = append(failures, links.receiptFailures(receiptAdmission, receiptProducer, mergeRequiredReceiptIDs)...)
	failures = sortedUnique(failures)
	state := "passed"
	if len(failures) > 0 {
		state = "failed"
	}
	allNonClaims := append(append([]string{}, boundaryNonClaims...), nonClaims...)
	sort.Strings(allNonClaims)
	output := report.Record{
		SchemaVersion: 1,
		ReportKind:    reportKind,
		ReportID:      bundleID,
		State:         state,
		Summary: map[string]any{
			"bindingCommandCount":       len(links.boundCommands),
			"bindingCount":              len(requirementResult.Input.Bindings),
			"failureCount":              len(failures),
			"mergeRequiredReceiptCount": len(mergeRequiredReceiptIDs),
			"receiptCount":              len(projectedReceipts(receiptAdmission)),
			"receiptProducerAttached":   receiptProducer != nil,
			"requirementCount":          len(requirementResult.Input.Requirements),
			"witnessCommandCount":       len(witnessProjection.Commands),
		},
		Diagnostics: []report.Diagnostic{
			{Key: "bundleReports", Value: map[string]any{
				"receiptAdmissionState":         childState(receiptAdmission),
				"receiptProducerAdmissionState": childState(receiptProducer),
				"requirementBindingState":       requirementResult.Record.State,
				"witnessSchedulerState":         witnessReport.State,
			}},
			{Key: "failures", Value: admit.StringSliceToAny(failures)},
		},
		RuleResults: bundleRuleResults(failures),
		NonClaims:   admit.StringSliceToAny(allNonClaims),
	}
	if state == "passed" {
		return output, 0, nil
	}
	return output, 1, nil
}

func optionalChild(raw any, label string, expectedKind string) (*childReport, error) {
	if raw == nil {
		return nil, nil
	}
	record, ok := raw.(map[string]any)
	if !ok || record["report"] == nil {
		return nil, fmt.Errorf("spec proof bundle %s must be a %s report", label, label)
	}
	allowedKeys := childKeys
	if expectedKind == "proofkit.receipt-producer-admission" {
		allowedKeys = append(slices.Clone(childKeys), producerChildKeys...)
	}
	if err := admit.KnownKeys(record, allowedKeys, "spec proof bundle "+label); err != nil {
		return nil, err
	}
	reportRecord, ok := record["report"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("spec proof bundle %s.report must be an object", label)
	}
	if err := admit.KnownKeys(reportRecord, childReportKeys, "spec proof bundle "+label+".report"); err != nil {
		return nil, err
	}
	if !childReportSchemaVersionOne(reportRecord["schemaVersion"]) {
		return nil, fmt.Errorf("spec proof bundle %s.report schemaVersion must be 1", label)
	}
	if reportRecord["reportKind"] != expectedKind {
		return nil, fmt.Errorf("spec proof bundle %s.reportKind must be %s", label, expectedKind)
	}
	reportID, err := admit.RuleID(reportRecord["reportId"], "spec proof bundle "+label+".reportId")
	if err != nil {
		return nil, err
	}
	nonClaims, ok := record["nonClaims"].([]any)
	if !ok {
		return nil, fmt.Errorf("spec proof bundle %s nonClaims must be an array", label)
	}
	state, err := admit.NonEmptyText(reportRecord["state"], "spec proof bundle "+label+".state")
	if err != nil {
		return nil, err
	}
	receipts, ok := record["receipts"].([]any)
	if !ok {
		return nil, fmt.Errorf("spec proof bundle %s must include producer, receipt, and failure arrays", label)
	}
	rawProducers, ok := record["producers"].([]any)
	if !ok {
		return nil, fmt.Errorf("spec proof bundle %s must include producer, receipt, and failure arrays", label)
	}
	failures, ok := record["failures"].([]any)
	if !ok {
		return nil, fmt.Errorf("spec proof bundle %s must include producer, receipt, and failure arrays", label)
	}
	exitCode, err := binaryExitCode(record["exitCode"], "spec proof bundle "+label+".exitCode")
	if err != nil {
		return nil, err
	}
	if state == "passed" && exitCode != 0 {
		return nil, fmt.Errorf("spec proof bundle %s records passed with non-zero exitCode", label)
	}
	if state == "passed" && len(failures) != 0 {
		return nil, fmt.Errorf("spec proof bundle %s records passed with failures", label)
	}
	if state != "passed" && exitCode == 0 {
		return nil, fmt.Errorf("spec proof bundle %s records %s with zero exitCode", label, state)
	}
	result := make([]map[string]any, 0, len(receipts))
	for _, receipt := range receipts {
		receiptRecord, ok := receipt.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("spec proof bundle %s receipts must be objects", label)
		}
		result = append(result, receiptRecord)
	}
	producers := make([]map[string]any, 0, len(rawProducers))
	for _, producer := range rawProducers {
		producerRecord, ok := producer.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("spec proof bundle %s producers must be objects", label)
		}
		producers = append(producers, producerRecord)
	}
	receiptKinds := []string{}
	environmentClasses := []string{}
	if expectedKind == "proofkit.receipt-producer-admission" {
		receiptKinds, err = sortedRuleIDs(record["receiptKinds"], "spec proof bundle "+label+".receiptKinds", true)
		if err != nil {
			return nil, err
		}
		environmentClasses, err = sortedRuleIDs(record["environmentClasses"], "spec proof bundle "+label+".environmentClasses", true)
		if err != nil {
			return nil, err
		}
	}
	child := &childReport{
		EnvironmentClasses: environmentClasses,
		ExitCode:           exitCode,
		Failures:           failures,
		NonClaims:          nonClaims,
		Producers:          producers,
		ReceiptKinds:       receiptKinds,
		Report:             reportRecord,
		Receipts:           result,
		State:              state,
	}
	receiptProjection, producerProjection, err := validateChildWithOwner(child, label, expectedKind, reportID)
	if err != nil {
		return nil, err
	}
	child.ReceiptProjection = receiptProjection
	child.ProducerProjection = producerProjection
	return child, nil
}

func childReportSchemaVersionOne(raw any) bool {
	if admit.JSONNumberEquals(raw, 1) {
		return true
	}
	if value, ok := raw.(int); ok {
		return value == 1
	}
	return false
}

func validateChildWithOwner(child *childReport, label string, expectedKind string, reportID string) (proofreceiptadmission.Projection, receiptproduceradmission.Projection, error) {
	var (
		ownerReport        report.Record
		ownerExit          int
		receiptProjection  proofreceiptadmission.Projection
		producerProjection receiptproduceradmission.Projection
		err                error
	)
	switch expectedKind {
	case "proofkit.proof-receipt-admission":
		receiptProjection, ownerReport, ownerExit, err = proofreceiptadmission.Evaluate(map[string]any{
			"schemaVersion": json.Number(fmt.Sprint(proofreceiptadmission.InputSchemaVersion)),
			"receiptSetId":  reportID,
			"receipts":      mapsToAny(child.Receipts),
			"nonClaims":     child.NonClaims,
		})
	case "proofkit.receipt-producer-admission":
		producerProjection, ownerReport, ownerExit, err = receiptproduceradmission.Evaluate(map[string]any{
			"schemaVersion":      json.Number("1"),
			"policyId":           reportID,
			"receiptKinds":       admit.StringSliceToAny(child.ReceiptKinds),
			"environmentClasses": admit.StringSliceToAny(child.EnvironmentClasses),
			"producers":          mapsToAny(child.Producers),
			"receipts":           mapsToAny(child.Receipts),
			"nonClaims":          child.NonClaims,
		})
	default:
		return proofreceiptadmission.Projection{}, receiptproduceradmission.Projection{}, fmt.Errorf("spec proof bundle %s has unsupported child report kind: %s", label, expectedKind)
	}
	if err != nil {
		return proofreceiptadmission.Projection{}, receiptproduceradmission.Projection{}, fmt.Errorf("spec proof bundle %s is not admitted by owner validator: %w", label, err)
	}
	if ownerReport.State != child.State || ownerExit != child.ExitCode {
		return proofreceiptadmission.Projection{}, receiptproduceradmission.Projection{}, fmt.Errorf("spec proof bundle %s does not match owner validator result", label)
	}
	if !sameStableJSON(ownerReport.JSONValue(), child.Report) {
		return proofreceiptadmission.Projection{}, receiptproduceradmission.Projection{}, fmt.Errorf("spec proof bundle %s report body does not match owner validator result", label)
	}
	return receiptProjection, producerProjection, nil
}

func sameStableJSON(left any, right any) bool {
	leftBytes, leftErr := stablejson.Marshal(left)
	rightBytes, rightErr := stablejson.Marshal(right)
	return leftErr == nil && rightErr == nil && string(leftBytes) == string(rightBytes)
}

func mapsToAny(records []map[string]any) []any {
	result := make([]any, 0, len(records))
	for _, record := range records {
		result = append(result, record)
	}
	return result
}

type jsonNumber interface {
	String() string
}

func binaryExitCode(raw any, context string) (int, error) {
	exit, ok := raw.(jsonNumber)
	if !ok || (exit.String() != "0" && exit.String() != "1") {
		return 0, fmt.Errorf("%s must be 0 or 1", context)
	}
	if exit.String() == "1" {
		return 1, nil
	}
	return 0, nil
}

type bundleLinks struct {
	planID           string
	planCommands     map[string]witnessschedulerplan.CommandProjection
	boundCommands    map[string]struct{}
	selectorCommands map[string]map[string]struct{}
}

func linkBindings(plan witnessschedulerplan.Projection, input requirementbinding.Input) (bundleLinks, []string) {
	links := bundleLinks{
		planID:           plan.SchedulerPlanID,
		planCommands:     make(map[string]witnessschedulerplan.CommandProjection, len(plan.Commands)),
		boundCommands:    map[string]struct{}{},
		selectorCommands: map[string]map[string]struct{}{},
	}
	for _, command := range plan.Commands {
		links.planCommands[command.ID] = command
	}
	failures := []string{}
	// A plan may expand a command's environments. A scenario-wide union
	// cannot establish whether each command retained its own declarations.
	for _, declaration := range input.WitnessCommands {
		command, ok := links.planCommands[declaration.CommandID]
		if !ok {
			// The binding rows below report missing plan commands.
			continue
		}
		for _, environment := range declaration.EnvironmentClasses {
			if !slices.Contains(command.EnvironmentClasses, environment) {
				failures = append(failures, fmt.Sprintf("witness-plan command %s omits binding environment %s", command.ID, environment))
			}
		}
	}
	// Selectors are untyped. Seed every requirement before accumulating all
	// witnesses, including scenarios that share an ID with a requirement.
	requirements := make(map[string]struct{}, len(input.Requirements))
	for _, requirement := range input.Requirements {
		requirements[requirement.RequirementID] = struct{}{}
		links.selectorCommands[requirement.RequirementID] = map[string]struct{}{}
	}
	for _, binding := range input.Bindings {
		if _, known := requirements[binding.RequirementID]; !known {
			// A scenario alone cannot introduce a requirement. The binding
			// owner reports the unknown requirement on the failed child.
			continue
		}
		requirementCommands := links.selectorCommands[binding.RequirementID]
		scenarioCommands := links.selectorCommands[binding.ScenarioID]
		if scenarioCommands == nil {
			scenarioCommands = map[string]struct{}{}
			links.selectorCommands[binding.ScenarioID] = scenarioCommands
		}
		scenarioEnvironments := map[string]struct{}{}
		for _, commandID := range binding.CommandIDs {
			links.boundCommands[commandID] = struct{}{}
			requirementCommands[commandID] = struct{}{}
			scenarioCommands[commandID] = struct{}{}
			command, planned := links.planCommands[commandID]
			if !planned {
				failures = append(failures, "binding command lacks witness-plan command: "+commandID)
				continue
			}
			for _, environment := range command.EnvironmentClasses {
				scenarioEnvironments[environment] = struct{}{}
				if !slices.Contains(binding.EnvironmentClasses, environment) {
					failures = append(failures, fmt.Sprintf("binding scenario %s omits witness-plan command %s environment %s", binding.ScenarioID, commandID, environment))
				}
			}
		}
		for _, environment := range binding.EnvironmentClasses {
			if _, ok := scenarioEnvironments[environment]; !ok {
				failures = append(failures, fmt.Sprintf("binding scenario %s declares environment %s not present on any witness-plan command", binding.ScenarioID, environment))
			}
		}
	}
	for commandID := range links.planCommands {
		if _, ok := links.boundCommands[commandID]; !ok {
			failures = append(failures, "witness-plan command is not referenced by requirement bindings: "+commandID)
		}
	}
	return links, failures
}

func (links bundleLinks) receiptFailures(receiptAdmission, receiptProducer *childReport, mergeRequiredReceiptIDs []string) []string {
	failures := []string{}
	if receiptAdmission == nil {
		if len(mergeRequiredReceiptIDs) > 0 {
			failures = append(failures, "mergeRequiredReceiptIds require an attached receiptAdmission report")
		}
		return failures
	}
	receiptByID := map[string]proofreceiptadmission.ReceiptProjection{}
	for _, receipt := range receiptAdmission.ReceiptProjection.Receipts {
		receiptByID[receipt.ReceiptID] = receipt
	}
	for _, receiptID := range mergeRequiredReceiptIDs {
		receipt, ok := receiptByID[receiptID]
		if !ok {
			failures = append(failures, "merge-required receipt is missing from receiptAdmission: "+receiptID)
			continue
		}
		if receipt.Status != "passed" {
			failures = append(failures, "merge-required receipt must pass: "+receiptID)
		}
		if receipt.ProducerAdmissionClass != "merge_satisfying" {
			failures = append(failures, "merge-required receipt must use merge_satisfying producer admission: "+receiptID)
		}
	}
	for _, receipt := range receiptAdmission.ReceiptProjection.Receipts {
		receiptID := receipt.ReceiptID
		receiptKind := receipt.ReceiptKind
		if receipt.ProofPlanID != links.planID {
			failures = append(failures, "receipt "+receiptID+" proofPlanId does not match witness scheduler plan")
		}
		// The plan ID is caller-chosen and reusable; the receipt links only to
		// the unchanged execution decision of its own plan node.
		command, planned := links.planCommands[receiptKind]
		if !planned || receipt.ProofNodeDigest != command.ProofNodeDigest {
			failures = append(failures, "receipt "+receiptID+" proofNodeDigest does not match witness scheduler plan node "+receiptKind)
		}
		if _, ok := links.boundCommands[receiptKind]; !ok {
			failures = append(failures, "receipt "+receiptID+" receiptKind must match a requirement binding command id")
		}
		if planned && !slices.Contains(command.EnvironmentClasses, receipt.EnvironmentClass) {
			failures = append(failures, "receipt "+receiptID+" environmentClass must match its witness-plan command")
		}
		for _, selector := range receipt.WitnessSelectors {
			commandSet, ok := links.selectorCommands[selector]
			if !ok {
				failures = append(failures, "receipt "+receiptID+" witness selector is not a requirement or scenario id: "+selector)
				continue
			}
			if _, ok := commandSet[receiptKind]; !ok {
				failures = append(failures, fmt.Sprintf("receipt %s receiptKind %s does not cover witness selector %s", receiptID, receiptKind, selector))
			}
		}
	}
	if receiptProducer == nil {
		for _, receipt := range receiptAdmission.ReceiptProjection.Receipts {
			if receipt.ProducerAdmissionClass == "merge_satisfying" {
				failures = append(failures, "merge_satisfying receipts require an attached receiptProducerAdmission report")
				break
			}
		}
		return failures
	}
	producerReceipts := map[string]receiptproduceradmission.ReceiptProjection{}
	for _, receipt := range receiptProducer.ProducerProjection.Receipts {
		producerReceipts[receipt.ReceiptID] = receipt
	}
	for _, receipt := range receiptAdmission.ReceiptProjection.Receipts {
		if receipt.ProducerAdmissionClass != "merge_satisfying" {
			continue
		}
		receiptID := receipt.ReceiptID
		producerReceipt, ok := producerReceipts[receiptID]
		if !ok {
			failures = append(failures, "merge_satisfying receipt lacks producer admission row: "+receiptID)
			continue
		}
		for _, field := range []struct {
			name  string
			equal bool
		}{
			{"producerId", producerReceipt.ProducerID == receipt.ProducerID},
			{"receiptKind", producerReceipt.ReceiptKind == receipt.ReceiptKind},
			{"environmentClass", producerReceipt.EnvironmentClass == receipt.EnvironmentClass},
			{"status", producerReceipt.Status == receipt.Status},
			{"provenanceRef", producerReceipt.ProvenanceRef != nil && receipt.ProvenanceRef != nil && *producerReceipt.ProvenanceRef == *receipt.ProvenanceRef},
		} {
			if !field.equal {
				failures = append(failures, fmt.Sprintf("merge_satisfying receipt %s does not match producer admission row: %s", field.name, receiptID))
			}
		}
		if !producerReceipt.SatisfiesMergeObligation {
			failures = append(failures, "merge_satisfying receipt producer admission row is not merge-obligation satisfying: "+receiptID)
		}
	}
	return failures
}

func projectedReceipts(child *childReport) []proofreceiptadmission.ReceiptProjection {
	if child == nil {
		return nil
	}
	return child.ReceiptProjection.Receipts
}

func childState(child *childReport) string {
	if child == nil {
		return notAttachedState
	}
	return child.State
}

func bundleRuleResults(failures []string) []report.RuleResult {
	if len(failures) == 0 {
		return []report.RuleResult{{RuleID: acceptedRuleID, Status: "passed", Message: acceptedRuleMessage}}
	}
	result := make([]report.RuleResult, 0, len(failures))
	for index, failure := range failures {
		result = append(result, report.RuleResult{RuleID: fmt.Sprintf("%s%03d", failureRuleIDPrefix, index+1), Status: "failed", Message: failure})
	}
	return result
}

func sortedRuleIDs(raw any, context string, allowEmpty bool) ([]string, error) {
	values, ok := raw.([]any)
	if !ok {
		return nil, fmt.Errorf("%s must be an array", context)
	}
	if !allowEmpty && len(values) == 0 {
		return nil, fmt.Errorf("%s must be non-empty", context)
	}
	result := make([]string, 0, len(values))
	for _, value := range values {
		id, err := admit.RuleID(value, context)
		if err != nil {
			return nil, err
		}
		result = append(result, id)
	}
	sort.Strings(result)
	return result, assertUnique(result, context)
}

func sortedText(raw any, context string, allowEmpty bool) ([]string, error) {
	values, err := admit.TextArray(raw, context, allowEmpty)
	if err != nil {
		return nil, err
	}
	sort.Strings(values)
	return sortedUnique(values), nil
}

func assertUnique(values []string, context string) error {
	for index := 1; index < len(values); index++ {
		if values[index-1] == values[index] {
			return fmt.Errorf("%s must be sorted and unique", context)
		}
	}
	return nil
}

func sortedUnique(values []string) []string {
	sort.Strings(values)
	result := values[:0]
	for _, value := range values {
		if len(result) == 0 || result[len(result)-1] != value {
			result = append(result, value)
		}
	}
	return result
}
