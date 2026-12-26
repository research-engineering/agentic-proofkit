package main

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/research-engineering/agentic-proofkit/internal/command/gradualadoption"
	"github.com/research-engineering/agentic-proofkit/internal/kernel/admission"
	"github.com/research-engineering/agentic-proofkit/internal/tools/installedclicontract"
)

func TestGradualStructureOwnersConserveSemanticAndWireIdentity(t *testing.T) {
	for _, command := range []string{"gradual-adoption", "gradual-adoption-guidance", "gradual-adoption-bootstrap"} {
		for _, direction := range []string{"input", "output"} {
			version := "1"
			if command == "gradual-adoption-bootstrap" || command == "gradual-adoption-guidance" {
				version = "2"
			}
			if command == "gradual-adoption-guidance" && direction == "input" {
				version = "3"
			}
			id := "proofkit." + command + "." + direction + ".v" + version + ".json-schema"
			owner, exists := nativeStructureOwner(id)
			if !exists {
				t.Fatalf("missing owner %s", id)
			}
			definition, err := owner.definition()
			if err != nil {
				t.Fatal(err)
			}
			wire, err := owner.contractVersion(definition)
			if err != nil || wire != json.Number("1") || owner.contractID(command, wire) != "proofkit."+command+"."+direction+".v"+version {
				t.Fatalf("semantic/wire identity conflated: %s %s %v", id, wire, err)
			}
			if err := admitNativeStructureDefinition(id, definition); err != nil {
				t.Fatal(err)
			}
			if command == "gradual-adoption-guidance" || command == "gradual-adoption-bootstrap" && direction == "output" {
				prefix := "proofkit." + command + "." + direction + ".v1"
				want := []string{prefix + ".json-schema", prefix + ".root-shape"}
				if command == "gradual-adoption-guidance" && direction == "input" {
					want = append(want, "proofkit.gradual-adoption-guidance.input.v2.json-schema")
				}
				actual := slices.Clone(owner.predecessors)
				slices.Sort(actual)
				if !slices.Equal(actual, want) {
					t.Fatalf("%s loses a retired semantic predecessor", id)
				}
			}
		}
	}
}

func TestBootstrapAggregateConsumerIdentityCannotUseFallbackGuard(t *testing.T) {
	root, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	source, _, err := readContract(filepath.Join(root, cliContractPath))
	if err != nil {
		t.Fatal(err)
	}
	for _, mutation := range []string{"positive", "retired identity", "wrong wire version"} {
		value, err := admission.DecodeJSON(bytes.NewReader(source), installedclicontract.MaximumContractBytes)
		if err != nil {
			t.Fatal(err)
		}
		contract := value.(map[string]any)
		definitions, err := admitDefinitions(contract)
		if err != nil {
			t.Fatal(err)
		}
		input := commandAt(contract, "gradual-adoption-bootstrap")["inputContract"].(map[string]any)
		switch mutation {
		case "retired identity":
			input["contractId"] = "proofkit.gradual-adoption-bootstrap.input.v1"
		case "wrong wire version":
			input["schemaVersion"] = json.Number("2")
		}
		err = admitNativeStructureConsumers(contract, definitions)
		if mutation == "positive" {
			if err != nil {
				t.Fatal(err)
			}
		} else if err == nil || !strings.Contains(err.Error(), "gradual-adoption-bootstrap input contract violates native semantic contract identity") {
			t.Fatalf("%s did not reach the exact native consumer guard: %v", mutation, err)
		}
	}
}

func TestGuidanceOverrideVariantsBindEveryIndependentOperand(t *testing.T) {
	variants := gradualGuidanceInputVariants()
	if len(variants) != 9 {
		t.Fatalf("override combinations omitted: %d", len(variants))
	}
	for mask := range 8 {
		got, err := variants[mask+1].schema()
		if err != nil {
			t.Fatal(err)
		}
		want := gradualadoption.GuidanceContractInputStructure(mask&1 != 0, mask&2 != 0, mask&4 != 0)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("override operand drift: %d", mask)
		}
	}
}

func TestTouchedGuidanceRejectsRetiredInputIdentities(t *testing.T) {
	contract := readFixtureContract(t, filepath.Join("..", "..", ".."))
	definitions, err := admitDefinitions(contract)
	if err != nil {
		t.Fatal(err)
	}
	if err := admitNativeStructureConsumers(contract, definitions); err != nil {
		t.Fatalf("current contract: %v", err)
	}
	for _, row := range []struct{ command, retired string }{
		{"gradual-adoption-guidance", "proofkit.gradual-adoption-guidance.input.v2"},
		{"adoption-contract-envelope", "proofkit.adoption-contract-envelope.input.v4"},
	} {
		input := commandAt(contract, row.command)["inputContract"].(map[string]any)
		for _, change := range []struct{ field, value, reason string }{
			{"contractId", row.retired, "native semantic contract identity"},
			{"rootDefinitionRef", row.retired + ".json-schema", "native structure consumer ownership"},
		} {
			t.Run(row.command+"/"+change.field, func(t *testing.T) {
				original := input[change.field]
				defer func() { input[change.field] = original }()
				input[change.field] = change.value
				if err := admitNativeStructureConsumers(contract, definitions); err == nil || !strings.Contains(err.Error(), row.command+" input contract violates "+change.reason) {
					t.Fatalf("retired identity was admitted or failed in the wrong owner: %v", err)
				}
			})
		}
	}
}
