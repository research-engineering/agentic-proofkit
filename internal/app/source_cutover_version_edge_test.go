package app

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// This inventory is reviewed against the archived 0.14.21 public contract.
// Native source byte digests are freshness evidence, not wire semantics.
var sourceCutoverDirectionDeltas = []string{
	"adopt-materialize-apply/input:childDefinitionBindings,compatibilitySummary,contractId,nativeSource,nativeSources,rootDefinitionDigest,rootDefinitionRef,schemaVersion",
	"adopt-materialize-plan/input:childDefinitionBindings,compatibilitySummary,contractId,nativeSource,nativeSources,rootDefinitionDigest,rootDefinitionRef,schemaVersion",
	"evidence-graph/input:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"proof-slice/input:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"requirement-authoring-plan/input:childDefinitionBindings,compatibilitySummary,contractId,rootDefinitionDigest,rootDefinitionRef,schemaVersion",
	"requirement-authoring-plan/output:childDefinitionBindings,compatibilitySummary,contractId,rootDefinitionDigest,rootDefinitionRef,schemaVersion",
	"requirement-bindings/input:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"requirement-browser-server/input:childDefinitionBindings,compatibilitySummary,contractId,nativeAdmissionWitnessSelector,rootDefinitionDigest,rootDefinitionRef,schemaVersion",
	"requirement-browser-server/output:compatibilitySummary,contractId,handoffClauses,rootDefinitionDigest,rootDefinitionRef,schemaVersion",
	"requirement-context-compose/input:compatibilitySummary,contractId,rootDefinitionDigest,rootDefinitionRef,schemaVersion",
	"requirement-context-compose/output:childDefinitionBindings,compatibilitySummary,contractId,nativeOutputWitnessSelector,rootDefinitionDigest,rootDefinitionRef,schemaVersion",
	"requirement-context-slice/input:compatibilitySummary,contractId,rootDefinitionDigest,rootDefinitionRef,schemaVersion",
	"requirement-context-slice/output:compatibilitySummary,contractId,rootDefinitionDigest,rootDefinitionRef,schemaVersion",
	"requirement-coverage-input-compose/input:childDefinitionBindings,commonRequiredFields,compatibilitySummary,contractId,modes,rootDefinitionDigest,rootDefinitionRef,schemaVersion",
	"requirement-coverage-input-compose/output:childDefinitionBindings,compatibilitySummary,contractId,rootDefinitionDigest,rootDefinitionRef,schemaVersion",
	"requirement-coverage-view/input:childDefinitionBindings,compatibilitySummary,contractId,rootDefinitionDigest,rootDefinitionRef,schemaVersion",
	"requirement-coverage-view/output:compatibilitySummary,contractId,rootDefinitionDigest,rootDefinitionRef,schemaVersion",
	"requirement-impact-input-compose/input:childDefinitionBindings,compatibilitySummary,contractId,rootDefinitionDigest,rootDefinitionRef,schemaVersion",
	"requirement-proof-resolver/input:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"requirement-proof-source-set/input:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"requirement-proof-source-set/output:childDefinitionBindings,compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"requirement-proof-view/input:childDefinitionBindings,compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"requirement-proof-view/output:compatibilitySummary,flagChoices,rootDefinitionDigest,rootDefinitionRef",
	"requirement-semantic-diff/input:compatibilitySummary,contractId,nativeAdmissionWitnessSelector,rootDefinitionDigest,rootDefinitionRef,schemaVersion",
	"requirement-semantic-diff/output:compatibilitySummary,contractId,nativeOutputWitnessSelector,rootDefinitionDigest,rootDefinitionRef,schemaVersion",
	"requirement-source-admission/input:compatibilitySummary,contractId,rootDefinitionDigest,rootDefinitionRef,schemaVersion",
	"requirement-source-admission/output:compatibilitySummary,contractId,rootDefinitionDigest,rootDefinitionRef,schemaVersion",
	"requirement-source-transition/input:childDefinitionBindings,compatibilitySummary,contractId,rootDefinitionDigest,rootDefinitionRef,schemaVersion",
	"requirement-source-transition/output:compatibilitySummary,contractId,rootDefinitionDigest,rootDefinitionRef,schemaVersion",
	"requirement-source-view/input:compatibilitySummary,contractId,rootDefinitionDigest,rootDefinitionRef,schemaVersion",
	"requirement-source-view/output:compatibilitySummary,contractId,rootDefinitionDigest,rootDefinitionRef,schemaVersion",
	"requirement-spec-tree-view/input:compatibilitySummary,contractId,rootDefinitionDigest,rootDefinitionRef",
	"requirement-spec-tree-view/output:compatibilitySummary,nativeOutputWitnessSelector,rootDefinitionDigest,rootDefinitionRef",
	"requirement-spec-tree/input:compatibilitySummary,contractId,rootDefinitionDigest,rootDefinitionRef",
	"requirement-spec-tree/output:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"requirement-traceability-graph/input:compatibilitySummary,contractId,nativeAdmissionWitnessSelector,rootDefinitionDigest,rootDefinitionRef,schemaVersion",
	"requirement-traceability-graph/output:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"spec-overview-claims/input:compatibilitySummary,contractId,pathRelations,rootDefinitionDigest,rootDefinitionRef",
	"spec-overview-claims/output:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"test-evidence-inventory/input:childDefinitionBindings,compatibilitySummary,contractId,projectionVariants,rootDefinitionDigest,rootDefinitionRef,schemaVersion",
	"view/output:compatibilitySummary,contractId,handoffClauses,rootDefinitionDigest,rootDefinitionRef",
}

var nativeBoundaryDirectionDeltas = []string{
	"adoption-contract-envelope/input:compatibilitySummary,contractId,rootDefinitionDigest,rootDefinitionRef",
	"adoption-contract-envelope/output:compatibilitySummary,contractId,flagChoices,rootDefinitionDigest,rootDefinitionRef",
	"adoption-workflow-plan/input:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"adoption-workflow-plan/output:compatibilitySummary,contractId,rootDefinitionDigest,rootDefinitionRef",
	"pilot-admission/input:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"pilot-admission/output:compatibilitySummary,flagChoices,rootDefinitionDigest,rootDefinitionRef",
	"gradual-adoption-bootstrap/input:compatibilitySummary,contractId,rootDefinitionDigest,rootDefinitionRef",
	"gradual-adoption-bootstrap/output:compatibilitySummary,contractId,rootDefinitionDigest,rootDefinitionRef",
	"gradual-adoption-guidance/input:compatibilitySummary,contractId,rootDefinitionDigest,rootDefinitionRef",
	"gradual-adoption-guidance/output:compatibilitySummary,contractId,rootDefinitionDigest,rootDefinitionRef",
	"gradual-adoption/input:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"gradual-adoption/output:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"scaffold-project-structure/input:compatibilitySummary,contractId,rootDefinitionDigest,rootDefinitionRef",
	"scaffold-project-structure/output:compatibilitySummary,contractId,rootDefinitionDigest,rootDefinitionRef",
	"adoption-doctor/input:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"adoption-doctor/output:compatibilitySummary,contractId,rootDefinitionDigest,rootDefinitionRef",
	"scaffold-profile-plan/input:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"scaffold-profile-plan/output:compatibilitySummary,contractId,rootDefinitionDigest,rootDefinitionRef",
	"conformance-profile/input:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"conformance-profile/output:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"migration-plan/input:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"migration-plan/output:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"workspace-registry/input:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"workspace-registry/output:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"capability-map-admission/input:compatibilitySummary,contractId,rootDefinitionDigest,rootDefinitionRef",
	"capability-map-admission/output:compatibilitySummary,contractId,rootDefinitionDigest,rootDefinitionRef",
	"deployment-evidence-admission/input:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"deployment-evidence-admission/output:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"repo-profile-admission/input:compatibilitySummary,contractId,rootDefinitionDigest,rootDefinitionRef",
	"repo-profile-admission/output:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"spec-proof-bundle-admission/input:childDefinitionBindings,compatibilitySummary,contractId,rootDefinitionDigest,rootDefinitionRef",
	"spec-proof-bundle-admission/output:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"agent-route/input:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"agent-route/output:compatibilitySummary,contractId,rootDefinitionDigest,rootDefinitionRef",
	"change-workflow-plan/input:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"change-workflow-plan/output:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"native-evidence-guidance/output:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"adopt-plan/output:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"repository-inventory/output:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"migration-parity-admission/input:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"migration-parity-admission/output:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"producer-policy-self-proof/input:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"producer-policy-self-proof/output:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"readiness-closeout/input:compatibilitySummary,nativeAdmissionWitnessSelector,rootDefinitionDigest,rootDefinitionRef",
	"readiness-closeout/output:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"release-authority/input:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"release-authority/output:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"test-evidence-inventory/output:classificationIds,compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"evidence-graph/output:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"proof-slice/output:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"requirement-bindings/output:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"requirement-proof-resolver/output:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"witness-plan/input:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef,variants",
	"witness-plan/output:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"witness-scheduler-plan/input:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"witness-scheduler-plan/output:compatibilitySummary,contractId,rootDefinitionDigest,rootDefinitionRef,schemaVersion",
	"adoption-checklist/input:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"adoption-checklist/output:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"binding-partition/input:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"binding-partition/output:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"completion-criteria/input:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"completion-criteria/output:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"package-runtime-dependency-admission/input:compatibilitySummary,packageResolutionRequiredFields,rootDefinitionDigest,rootDefinitionRef",
	"package-runtime-dependency-admission/output:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"proof-obligation-algebra/input:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"proof-obligation-algebra/output:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"text-policy/input:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"text-policy/output:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"changed-path-set/input:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"changed-path-set/output:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"secret-scan/input:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"secret-scan/output:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"self-check/input:compatibilitySummary,nativeSource,rootDefinitionDigest,rootDefinitionRef",
	"self-check/output:compatibilitySummary,nativeSource,rootDefinitionDigest,rootDefinitionRef",
	"stack-preset/output:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"json-report-cli-adapter-source/output:compatibilitySummary,contractId,rootDefinitionDigest,rootDefinitionRef,schemaVersion",
	"custom-rule-boundary/input:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"custom-rule-boundary/output:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"document-lifecycle-boundary/input:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"document-lifecycle-boundary/output:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"rendered-artifact-freshness/input:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"rendered-artifact-freshness/output:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"proof-receipt-admission/input:compatibilitySummary,contractId,rootDefinitionDigest,rootDefinitionRef,schemaVersion",
	"proof-receipt-admission/output:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"receipt-producer-admission/input:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"receipt-producer-admission/output:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"branch-authority/input:compatibilitySummary,nativeAdmissionWitnessSelector,nativeSource,nativeSources,rootDefinitionDigest,rootDefinitionRef",
	"branch-authority/output:compatibilitySummary,nativeOutputWitnessSelector,nativeSource,nativeSources,rootDefinitionDigest,rootDefinitionRef",
	"receipt-currentness-scope/input:compatibilitySummary,nativeAdmissionWitnessSelector,nativeSource,nativeSources,rootDefinitionDigest,rootDefinitionRef",
	"receipt-currentness-scope/output:compatibilitySummary,nativeOutputWitnessSelector,nativeSource,nativeSources,rootDefinitionDigest,rootDefinitionRef",
	"receipt-trust-class/input:compatibilitySummary,nativeAdmissionWitnessSelector,nativeSource,nativeSources,rootDefinitionDigest,rootDefinitionRef",
	"receipt-trust-class/output:compatibilitySummary,nativeOutputWitnessSelector,nativeSource,nativeSources,rootDefinitionDigest,rootDefinitionRef",
	"selective-gate-plan/input:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"selective-gate-plan/output:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"selective-gate-evidence/input:childDefinitionBindings,compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"selective-gate-evidence/output:compatibilitySummary,contractId,rootDefinitionDigest,rootDefinitionRef",
	"selective-gate-obligation-decision-input/input:childDefinitionBindings,compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"selective-gate-obligation-decision-input/output:childDefinitionBindings,compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"obligation-decision/input:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"obligation-decision/output:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"impact/input:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"impact/output:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"requirement-impact-input-compose/output:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"adopt-materialize-apply/output:compatibilitySummary,contractId,nativeSources,rootDefinitionDigest,rootDefinitionRef",
	"adopt-materialize-plan/output:compatibilitySummary,contractId,nativeSources,rootDefinitionDigest,rootDefinitionRef",
	"adopt-materialize-recover/output:compatibilitySummary,contractId,nativeSources,rootDefinitionDigest,rootDefinitionRef",
	"external-consumer/input:compatibilitySummary,contractId,nativeSource,nativeSources,rootDefinitionDigest,rootDefinitionRef",
	"external-consumer/output:compatibilitySummary,nativeSource,nativeSources,rootDefinitionDigest,rootDefinitionRef",
	"integration-apply/output:compatibilitySummary,contractId,nativeSources,rootDefinitionDigest,rootDefinitionRef",
	"integration-plan/output:compatibilitySummary,contractId,nativeSources,rootDefinitionDigest,rootDefinitionRef",
	"integration-recover/output:compatibilitySummary,contractId,nativeSources,rootDefinitionDigest,rootDefinitionRef",
	"integration-source/output:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"integration-check/output:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"status/output:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"next/output:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"registry-consumer/input:compatibilitySummary,contractId,nativeSource,nativeSources,rootDefinitionDigest,rootDefinitionRef",
	"registry-consumer/output:compatibilitySummary,nativeSource,nativeSources,rootDefinitionDigest,rootDefinitionRef",
	"registry-consumer-proof-input-compose/input:compatibilitySummary,contractId,nativeSource,nativeSources,rootDefinitionDigest,rootDefinitionRef",
	"registry-consumer-proof-input-compose/output:compatibilitySummary,contractId,nativeSource,nativeSources,rootDefinitionDigest,rootDefinitionRef",
	"typescript-public-api-surfaces/input:compatibilitySummary,nonClaims,rootDefinitionDigest,rootDefinitionRef,sourceGrammar",
	"typescript-public-api-surfaces/output:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"workspace-changed-package-plan/input:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"workspace-changed-package-plan/output:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"workspace-manifest-facts/input:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"workspace-manifest-facts/output:compatibilitySummary,rootDefinitionDigest,rootDefinitionRef",
	"workspace-shard-partition/input:compatibilitySummary,contractId,rootDefinitionDigest,rootDefinitionRef",
	"workspace-shard-partition/output:compatibilitySummary,contractId,rootDefinitionDigest,rootDefinitionRef",
}

func TestIntegrityInputSemanticVersionsPreserveWireShapes(t *testing.T) {
	previous := readArchivedSourceCutoverPredecessor(t)
	current := readCLIContractRaw(t)
	before, _, err := indexPublicABIRecords(previous["commands"], "command")
	if err != nil {
		t.Fatal(err)
	}
	after, _, err := indexPublicABIRecords(current["commands"], "command")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"external-consumer", "registry-consumer", "registry-consumer-proof-input-compose"} {
		t.Run(name, func(t *testing.T) {
			prior := before[name]["inputContract"].(map[string]any)
			next := after[name]["inputContract"].(map[string]any)
			if prior["contractId"] != "proofkit."+name+".input.v1" || next["contractId"] != "proofkit."+name+".input.v2" {
				t.Fatal("narrowed integrity domain must have a new input semantic identity")
			}
			for _, field := range []string{"schemaVersion"} {
				if !reflect.DeepEqual(prior[field], next[field]) {
					t.Fatalf("unchanged wire field %s changed", field)
				}
			}
			if prior["rootDefinitionRef"] != "proofkit."+name+".input.v1.root-shape" || next["rootDefinitionRef"] != "proofkit."+name+".input.v2.json-schema" {
				t.Fatal("existing input semantic identity must retain truthful structural refinement")
			}
			oldOutput := before[name]["outputContract"].(map[string]any)
			output := after[name]["outputContract"].(map[string]any)
			version := "v1"
			if name == "registry-consumer-proof-input-compose" {
				// Only the composer changes the published meaning of acceptance.
				version = "v2"
			}
			prefix := "proofkit." + name + ".output."
			if oldOutput["contractId"] != prefix+"v1" || output["contractId"] != prefix+version ||
				output["rootDefinitionRef"] != prefix+version+".json-schema" || oldOutput["schemaVersion"] != output["schemaVersion"] {
				t.Fatal("unexpected output identity, definition or wire version")
			}
		})
	}
}

func TestPublicVersionEdgesCloseDirectionDeltas(t *testing.T) {
	previous := readArchivedSourceCutoverPredecessor(t)
	current := readCLIContractRaw(t)
	got, err := sourceCutoverDirectionDelta(previous, current)
	if err != nil {
		t.Fatal(err)
	}
	want := append(slices.Clone(sourceCutoverDirectionDeltas), nativeBoundaryDirectionDeltas...)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("undeclared public direction delta\n got: %v\nwant: %v", got, want)
	}
	t.Run("mirror occurrence guard is not normalized away", func(t *testing.T) {
		mutated := readCLIContractRaw(t)
		mutatePublicABIRecord(t, mutated, "commands", "command", "requirement-spec-tree-view", func(record map[string]any) {
			record["singleOccurrenceFlags"] = []any{"--format", "--input", "--input-pointer", "--output"}
		})
		if _, err := sourceCutoverDirectionDelta(previous, mutated); err == nil || err.Error() != "requirement-spec-tree-view output mirror flags changed without declaration" {
			t.Fatalf("missing mirror occurrence guard reached the wrong boundary: %v", err)
		}
	})
	previousDefinitions, _, err := indexPublicABIRecords(previous["contractDefinitions"], "definitionId")
	if err != nil {
		t.Fatal(err)
	}
	currentDefinitions, _, err := indexPublicABIRecords(current["contractDefinitions"], "definitionId")
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyResidueDefinitionAdditions(previousDefinitions, currentDefinitions); err != nil {
		t.Fatal(err)
	}
	if err := verifySourceConversionDefinitionAdditions(previousDefinitions, currentDefinitions); err != nil {
		t.Fatal(err)
	}
	// Materialization input replacements were already counted by the source cutover.
	// Adoption, integration and navigation enrichment replace twelve retained output roots.
	// Batch structural enrichment replaces the remaining retained root-shape definitions.
	if removed, added := differenceKeys(previousDefinitions, currentDefinitions), differenceKeys(currentDefinitions, previousDefinitions); len(removed) != 168 || len(added) != 164+len(residueCommandAdditions)+len(sourceConversionCommandAddition.definitions) {
		t.Fatalf("public definition replacement is incomplete: removed=%v added=%v", removed, added)
	}
	for id, prior := range previousDefinitions {
		if next, exists := currentDefinitions[id]; exists && !reflect.DeepEqual(prior, next) {
			t.Fatalf("unchanged definition %s was modified", id)
		}
	}
	commands, _, err := indexPublicABIRecords(current["commands"], "command")
	if err != nil {
		t.Fatal(err)
	}
	used := map[string]struct{}{}
	var visit func(string) error
	visit = func(id string) error {
		if _, exists := used[id]; exists {
			return nil
		}
		definition, exists := currentDefinitions[id]
		if !exists {
			return fmt.Errorf("public direction references missing definition %s", id)
		}
		used[id] = struct{}{}
		for _, raw := range definition["definitionRefs"].([]any) {
			if err := visit(raw.(string)); err != nil {
				return err
			}
		}
		return nil
	}
	for _, command := range commands {
		for _, direction := range []string{"inputContract", "outputContract"} {
			if record, present := command[direction].(map[string]any); present {
				if err := visit(record["rootDefinitionRef"].(string)); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	if len(used) != len(currentDefinitions) {
		t.Fatalf("reachable definitions=%d, public inventory=%d", len(used), len(currentDefinitions))
	}
}

func sourceCutoverDirectionDelta(previous, current map[string]any) ([]string, error) {
	priorEnvelope, nextEnvelope := clonePublicABIRecord(previous), clonePublicABIRecord(current)
	delete(priorEnvelope, "commands")
	delete(priorEnvelope, "contractDefinitions")
	delete(nextEnvelope, "commands")
	delete(nextEnvelope, "contractDefinitions")
	// These later additions have their own process-contract and CLI witnesses.
	// This historical comparison still rejects every other header change.
	if process, ok := nextEnvelope["processContract"].(map[string]any); ok {
		process = clonePublicABIRecord(process)
		delete(process, "flagGrammar")
		delete(process, "versionGrammar")
		priorStdout := priorEnvelope["processContract"].(map[string]any)["stdout"].(string)
		const mirrorClause = "For commands admitting --mirror-output, that flag requires --output and writes the same bytes to stdout only after successful file publication. "
		if process["stdout"] == strings.Replace(priorStdout, "Commands do not write stderr on success.", mirrorClause+"Commands do not write stderr on success.", 1) {
			process["stdout"] = priorStdout
		} else {
			return nil, fmt.Errorf("public stdout contract does not declare the exact output mirror behavior")
		}
		nextEnvelope["processContract"] = process
	}
	if !reflect.DeepEqual(priorEnvelope, nextEnvelope) {
		return nil, fmt.Errorf("public contract header or process changed outside the source cutover")
	}
	priorCommands, priorOrder, err := indexPublicABIRecords(previous["commands"], "command")
	if err != nil {
		return nil, err
	}
	nextCommands, nextOrder, err := indexPublicABIRecords(current["commands"], "command")
	if err != nil {
		return nil, err
	}
	expectedOrder := slices.Clone(priorOrder)
	for _, addition := range residueCommandAdditions {
		if _, exists := priorCommands[addition.command]; exists {
			return nil, fmt.Errorf("declared added command already exists in predecessor")
		}
		expectedOrder = append(expectedOrder, addition.command)
	}
	if _, exists := priorCommands[sourceConversionCommandAddition.command]; exists {
		return nil, fmt.Errorf("declared added command already exists in predecessor")
	}
	expectedOrder = append(expectedOrder, sourceConversionCommandAddition.command)
	slices.Sort(expectedOrder)
	if !slices.Equal(expectedOrder, nextOrder) {
		return nil, fmt.Errorf("public command inventory or order changed without declaration")
	}
	changed := []string{}
	for _, name := range priorOrder {
		prior, err := normalizePublicABICommandFingerprint(priorCommands[name])
		if err != nil {
			return nil, err
		}
		next, err := normalizePublicABICommandFingerprint(nextCommands[name])
		if err != nil {
			return nil, err
		}
		for _, direction := range []string{"inputContract", "outputContract"} {
			before, beforeExists := prior[direction].(map[string]any)
			after, afterExists := next[direction].(map[string]any)
			if beforeExists != afterExists {
				return nil, fmt.Errorf("%s %s presence changed", name, direction)
			}
			if beforeExists {
				fields := []string{}
				for key := range before {
					if !reflect.DeepEqual(before[key], after[key]) {
						fields = append(fields, key)
					}
				}
				for key := range after {
					if _, exists := before[key]; !exists {
						fields = append(fields, key)
					}
				}
				slices.Sort(fields)
				if len(fields) > 0 {
					label := "input"
					if direction == "outputContract" {
						label = "output"
					}
					changed = append(changed, name+"/"+label+":"+strings.Join(fields, ","))
				}
			}
			delete(prior, direction)
			delete(next, direction)
		}
		// Other later grammar is checked against the dispatcher and public
		// command projection by TestCLIContractMatchesDispatcherAndHelp.
		switch name {
		case "change-workflow-plan", "native-evidence-guidance":
			color := []any{map[string]any{
				"flag": "--color", "requiredFlags": []any{},
				"requiredFlagValues": []any{map[string]any{"flag": "--format", "value": "text"}},
			}}
			if !reflect.DeepEqual(next["flagPresenceRequirements"], color) {
				return nil, fmt.Errorf("%s color condition changed without declaration", name)
			}
			delete(next, "flagPresenceRequirements")
		case "requirement-spec-tree-view":
			if !reflect.DeepEqual(next["allowedFlags"], []any{"--format", "--input", "--input-pointer", "--mirror-output", "--output"}) ||
				!reflect.DeepEqual(next["singleOccurrenceFlags"], []any{"--format", "--input", "--input-pointer", "--mirror-output", "--output"}) ||
				!reflect.DeepEqual(next["flagPresenceRequirements"], []any{map[string]any{"flag": "--mirror-output", "requiredFlags": []any{"--output"}}}) {
				return nil, fmt.Errorf("%s output mirror flags changed without declaration", name)
			}
			next["allowedFlags"] = prior["allowedFlags"]
			delete(next, "flagPresenceRequirements")
		case "adoption-contract-envelope", "pilot-admission", "requirement-proof-view":
			for _, field := range []string{"flagChoices", "atMostOneOfFlagGroups"} {
				if priorValue, present := prior[field]; present {
					next[field] = priorValue
				} else {
					delete(next, field)
				}
			}
		}
		// Validate command-specific changes before removing the global flag delta.
		// TestCLIRejectsRepeatedScalarFlagsBeforeInput owns its runtime behavior.
		if previous, present := prior["singleOccurrenceFlags"]; present {
			next["singleOccurrenceFlags"] = previous
		} else {
			delete(next, "singleOccurrenceFlags")
		}
		if !reflect.DeepEqual(prior, next) {
			return nil, fmt.Errorf("%s command-level CLI behavior changed without declaration", name)
		}
	}
	slices.Sort(changed)
	return changed, nil
}
