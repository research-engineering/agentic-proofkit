package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"github.com/research-engineering/agentic-proofkit/internal/command/adoptionchecklist"
	"github.com/research-engineering/agentic-proofkit/internal/command/adoptioncontract"
	"github.com/research-engineering/agentic-proofkit/internal/command/adoptiondoctor"
	"github.com/research-engineering/agentic-proofkit/internal/command/adoptionmaterialization"
	"github.com/research-engineering/agentic-proofkit/internal/command/adoptionplan"
	"github.com/research-engineering/agentic-proofkit/internal/command/adoptionworkflow"
	"github.com/research-engineering/agentic-proofkit/internal/command/agentintegration"
	"github.com/research-engineering/agentic-proofkit/internal/command/agentroute"
	"github.com/research-engineering/agentic-proofkit/internal/command/bindingpartition"
	"github.com/research-engineering/agentic-proofkit/internal/command/branchauthority"
	"github.com/research-engineering/agentic-proofkit/internal/command/capabilitymapadmission"
	"github.com/research-engineering/agentic-proofkit/internal/command/changedpathset"
	"github.com/research-engineering/agentic-proofkit/internal/command/changeworkflowplan"
	"github.com/research-engineering/agentic-proofkit/internal/command/completioncriteria"
	"github.com/research-engineering/agentic-proofkit/internal/command/conformanceprofile"
	"github.com/research-engineering/agentic-proofkit/internal/command/customruleboundary"
	"github.com/research-engineering/agentic-proofkit/internal/command/deploymentevidenceadmission"
	"github.com/research-engineering/agentic-proofkit/internal/command/documentlifecycle"
	"github.com/research-engineering/agentic-proofkit/internal/command/externalconsumer"
	"github.com/research-engineering/agentic-proofkit/internal/command/gradualadoption"
	"github.com/research-engineering/agentic-proofkit/internal/command/impact"
	"github.com/research-engineering/agentic-proofkit/internal/command/jsonreportcliadaptersource"
	"github.com/research-engineering/agentic-proofkit/internal/command/migrationparityadmission"
	"github.com/research-engineering/agentic-proofkit/internal/command/migrationplan"
	"github.com/research-engineering/agentic-proofkit/internal/command/nativeevidenceguidance"
	"github.com/research-engineering/agentic-proofkit/internal/command/obligationdecision"
	"github.com/research-engineering/agentic-proofkit/internal/command/packageruntimedependency"
	"github.com/research-engineering/agentic-proofkit/internal/command/pilotadmission"
	"github.com/research-engineering/agentic-proofkit/internal/command/producerpolicyselfproof"
	"github.com/research-engineering/agentic-proofkit/internal/command/projectstatus"
	"github.com/research-engineering/agentic-proofkit/internal/command/projectstructure"
	"github.com/research-engineering/agentic-proofkit/internal/command/proofbindingtestinventory"
	"github.com/research-engineering/agentic-proofkit/internal/command/proofobligationalgebra"
	"github.com/research-engineering/agentic-proofkit/internal/command/proofreceiptadmission"
	"github.com/research-engineering/agentic-proofkit/internal/command/publicapi"
	"github.com/research-engineering/agentic-proofkit/internal/command/readinesscloseout"
	"github.com/research-engineering/agentic-proofkit/internal/command/receiptcurrentnessscope"
	"github.com/research-engineering/agentic-proofkit/internal/command/receiptproduceradmission"
	"github.com/research-engineering/agentic-proofkit/internal/command/receipttrustclass"
	"github.com/research-engineering/agentic-proofkit/internal/command/registryconsumer"
	"github.com/research-engineering/agentic-proofkit/internal/command/registryconsumerinputcompose"
	"github.com/research-engineering/agentic-proofkit/internal/command/releaseauthority"
	"github.com/research-engineering/agentic-proofkit/internal/command/renderedartifactfreshness"
	"github.com/research-engineering/agentic-proofkit/internal/command/repoprofileadmission"
	"github.com/research-engineering/agentic-proofkit/internal/command/repositoryinventory"
	"github.com/research-engineering/agentic-proofkit/internal/command/requirementauthoringplan"
	"github.com/research-engineering/agentic-proofkit/internal/command/requirementbinding"
	"github.com/research-engineering/agentic-proofkit/internal/command/requirementbrowser"
	"github.com/research-engineering/agentic-proofkit/internal/command/requirementcontext"
	"github.com/research-engineering/agentic-proofkit/internal/command/requirementcoverageinput"
	"github.com/research-engineering/agentic-proofkit/internal/command/requirementcoverageview"
	"github.com/research-engineering/agentic-proofkit/internal/command/requirementdiff"
	"github.com/research-engineering/agentic-proofkit/internal/command/requirementgraph"
	"github.com/research-engineering/agentic-proofkit/internal/command/requirementimpactinput"
	"github.com/research-engineering/agentic-proofkit/internal/command/requirementproofsourceset"
	"github.com/research-engineering/agentic-proofkit/internal/command/requirementproofview"
	"github.com/research-engineering/agentic-proofkit/internal/command/requirementsourceadmission"
	"github.com/research-engineering/agentic-proofkit/internal/command/requirementsourceconversion"
	"github.com/research-engineering/agentic-proofkit/internal/command/requirementsourcetransition"
	"github.com/research-engineering/agentic-proofkit/internal/command/requirementsourceview"
	"github.com/research-engineering/agentic-proofkit/internal/command/requirementspectree"
	"github.com/research-engineering/agentic-proofkit/internal/command/scaffoldprofileplan"
	"github.com/research-engineering/agentic-proofkit/internal/command/secretscan"
	"github.com/research-engineering/agentic-proofkit/internal/command/selectivegateevidence"
	"github.com/research-engineering/agentic-proofkit/internal/command/selectivegateplan"
	"github.com/research-engineering/agentic-proofkit/internal/command/selfcheck"
	"github.com/research-engineering/agentic-proofkit/internal/command/specoverviewclaims"
	"github.com/research-engineering/agentic-proofkit/internal/command/specproofbundleadmission"
	"github.com/research-engineering/agentic-proofkit/internal/command/stackpreset"
	"github.com/research-engineering/agentic-proofkit/internal/command/testevidenceinventory"
	"github.com/research-engineering/agentic-proofkit/internal/command/textpolicy"
	"github.com/research-engineering/agentic-proofkit/internal/command/transactionresidue"
	"github.com/research-engineering/agentic-proofkit/internal/command/witnessplan"
	"github.com/research-engineering/agentic-proofkit/internal/command/witnessschedulerplan"
	"github.com/research-engineering/agentic-proofkit/internal/command/workspacemanifestfacts"
	"github.com/research-engineering/agentic-proofkit/internal/command/workspaceplanning"
	"github.com/research-engineering/agentic-proofkit/internal/command/workspaceregistry"
	"github.com/research-engineering/agentic-proofkit/internal/kernel/agentenvelope"
	"github.com/research-engineering/agentic-proofkit/internal/kernel/compactproofcontract"
	"github.com/research-engineering/agentic-proofkit/internal/kernel/requirementsourcecodec"
	"github.com/research-engineering/agentic-proofkit/internal/kernel/requirementsourcemodel"
	"github.com/research-engineering/agentic-proofkit/internal/kernel/schemadefs"
)

type nativeStructure struct {
	id                   string
	direction            string
	predecessors         []string
	commands             []string
	schema               func() (map[string]any, error)
	variants             []nativeStructureVariant
	wireVersion          json.Number
	versionField         string
	outOfBandVersion     json.Number
	aggregateVersion     json.Number // Contract version for variants with independent wire headers.
	optionalInputVersion bool
	jsonValueInput       bool // Unconstrained JSON input; its contract version is metadata only.
	semanticVersion      uint // Zero follows the wire version; nonzero identifies changed semantics.
	conditionModel       string
}

type nativeStructureVariant struct {
	id     string
	when   string
	also   []string // Further disjoint CLI conditions selecting the same schema.
	array  bool     // An array root carries no inline header; only aggregate outputs admit it.
	schema func() (map[string]any, error)
}

// This registry binds native structure owners to their exact public consumers.
// It is not a second schema interpreter or a replacement for native semantics.
func nativeStructures() []nativeStructure {
	return []nativeStructure{{
		id: "proofkit.requirement-bindings.input.v1.json-schema", direction: "input",
		predecessors: []string{"proofkit.requirement-bindings.input.v1.root-shape"}, commands: []string{"evidence-graph", "proof-slice", "requirement-bindings"},
		schema: func() (map[string]any, error) { return requirementbinding.InputStructure(), nil },
	}, {
		id: "proofkit.requirement-bindings.output.v1.json-schema", direction: "output",
		predecessors: []string{"proofkit.requirement-bindings.output.v1.root-shape"}, commands: []string{"requirement-bindings"},
		schema: func() (map[string]any, error) { return requirementbinding.ReportOutputStructure(), nil },
	}, {
		id: "proofkit.evidence-graph.output.v1.json-schema", direction: "output",
		predecessors: []string{"proofkit.evidence-graph.output.v1.root-shape"}, commands: []string{"evidence-graph"},
		schema: func() (map[string]any, error) { return requirementbinding.EvidenceGraphOutputStructure(), nil },
	}, {
		id: "proofkit.proof-slice.output.v1.json-schema", direction: "output",
		predecessors: []string{"proofkit.proof-slice.output.v1.root-shape"}, commands: []string{"proof-slice"},
		schema: func() (map[string]any, error) { return requirementbinding.ProofSliceOutputStructure(), nil },
	}, {
		id: "proofkit.requirement-proof-resolver.output.v2.json-schema", direction: "output", wireVersion: json.Number("2"),
		predecessors: []string{"proofkit.requirement-proof-resolver.output.v2.root-shape"}, commands: []string{"requirement-proof-resolver"},
		schema: func() (map[string]any, error) { return compactproofcontract.ResolverOutputStructure(), nil },
	}, {
		id: "proofkit.witness-plan.input.v1.json-schema", direction: "input",
		predecessors: []string{"proofkit.witness-plan.input.v1.root-shape"}, commands: []string{"witness-plan"},
		optionalInputVersion: true,
		variants: []nativeStructureVariant{
			{id: "01-direct", when: "without projection", schema: func() (map[string]any, error) { return witnessplan.DirectInputStructure(), nil }},
			{id: "02-requirement-bindings-projection", when: "projection=requirement-bindings", schema: func() (map[string]any, error) { return witnessplan.ProjectedInputStructure(), nil }},
		},
	}, {
		id: "proofkit.witness-plan.output.v1.json-schema", direction: "output",
		predecessors: []string{"proofkit.witness-plan.output.v1.root-shape"}, commands: []string{"witness-plan"},
		outOfBandVersion: json.Number("1"),
		schema:           func() (map[string]any, error) { return witnessplan.OutputStructure(), nil },
	}, {
		id: "proofkit.witness-scheduler-plan.input.v1.json-schema", direction: "input",
		predecessors: []string{"proofkit.witness-scheduler-plan.input.v1.root-shape"}, commands: []string{"witness-scheduler-plan"},
		schema: func() (map[string]any, error) { return witnessschedulerplan.InputStructure(), nil },
	}, {
		id: "proofkit.witness-scheduler-plan.output.v3.json-schema", direction: "output",
		predecessors: []string{"proofkit.witness-scheduler-plan.output.v2.json-schema"}, commands: []string{"witness-scheduler-plan"},
		schema: func() (map[string]any, error) { return witnessschedulerplan.OutputStructure(), nil },
	}, {
		id:           "proofkit.requirement-source.input.v2.json-schema",
		direction:    "input",
		predecessors: []string{"proofkit.requirement-source-admission.input.v1.root-shape", "proofkit.requirement-source-view.input.v1.root-shape"},
		commands:     []string{"requirement-source-admission", "requirement-source-view"},
		schema: func() (map[string]any, error) {
			return requirementsourcecodec.InputStructure(requirementsourcemodel.DefaultLimits())
		},
	}, {
		id:           "proofkit.requirement-source-admission.output.v3.json-schema",
		direction:    "output",
		predecessors: []string{"proofkit.requirement-source-admission.output.v2.json-schema"},
		commands:     []string{"requirement-source-admission"},
		schema:       func() (map[string]any, error) { return requirementsourceadmission.OutputStructure(), nil },
	}, {
		id:           "proofkit.requirement-source-view.output.v2.json-schema",
		direction:    "output",
		predecessors: []string{"proofkit.requirement-source-view.output.v2.root-shape"},
		commands:     []string{"requirement-source-view"},
		schema:       func() (map[string]any, error) { return requirementsourceview.OutputStructure(), nil },
	}, {
		id: "proofkit.requirement-source-conversion.input.v1.json-schema", direction: "input", aggregateVersion: "1",
		commands: []string{"requirement-source-conversion"},
		variants: []nativeStructureVariant{
			{id: "01-grouped-source", when: "--to flat", schema: func() (map[string]any, error) { return requirementsourceconversion.GroupedStructure(), nil }},
			{id: "02-flat-document", when: "--to grouped with --baseline naming the grouped source of basisDigest", schema: func() (map[string]any, error) { return requirementsourceconversion.FlatStructure(), nil }},
		},
	}, {
		id: "proofkit.requirement-source-conversion.output.v1.json-schema", direction: "output", aggregateVersion: "1",
		commands: []string{"requirement-source-conversion"},
		variants: []nativeStructureVariant{
			{id: "01-flat-document", when: "--to flat without --output", also: []string{"--to flat --output --mirror-output"}, schema: func() (map[string]any, error) { return requirementsourceconversion.FlatStructure(), nil }},
			{id: "02-grouped-source", when: "--to grouped without --output", also: []string{"--to grouped --output --mirror-output"}, schema: func() (map[string]any, error) { return requirementsourceconversion.GroupedStructure(), nil }},
		},
	}, {
		id:           "proofkit.requirement-source-transition.input.v2.json-schema",
		direction:    "input",
		predecessors: []string{"proofkit.requirement-source-transition.input.v2.root-shape"},
		commands:     []string{"requirement-source-transition"},
		schema:       func() (map[string]any, error) { return requirementsourcetransition.InputStructure(), nil },
	}, {
		id:           "proofkit.requirement-source-transition.output.v3.json-schema",
		direction:    "output",
		predecessors: []string{"proofkit.requirement-source-transition.output.v2.json-schema"},
		commands:     []string{"requirement-source-transition"},
		schema:       func() (map[string]any, error) { return requirementsourcetransition.OutputStructure(), nil },
	}, {
		id: "proofkit.requirement-authoring-plan.input.v2.json-schema", direction: "input",
		predecessors: []string{"proofkit.requirement-authoring-plan.input.v2.root-shape"}, commands: []string{"requirement-authoring-plan"},
		schema: func() (map[string]any, error) { return requirementauthoringplan.InputStructure(), nil },
	}, {
		id: "proofkit.requirement-authoring-plan.output.v3.json-schema", direction: "output",
		predecessors: []string{"proofkit.requirement-authoring-plan.output.v3.root-shape"}, commands: []string{"requirement-authoring-plan"},
		schema: func() (map[string]any, error) { return requirementauthoringplan.OutputStructure(), nil },
	}, {
		id: "proofkit.requirement-context-compose.input.v2.json-schema", direction: "input",
		predecessors: []string{"proofkit.requirement-context-compose.input.v2.root-shape"}, commands: []string{"requirement-context-compose"},
		schema: func() (map[string]any, error) { return requirementcontext.CatalogInputStructure(), nil },
	}, {
		id: "proofkit.requirement-spec-tree.input.v2.json-schema", direction: "input",
		predecessors: []string{"proofkit.requirement-spec-tree.input.v1.root-shape", "proofkit.requirement-spec-tree-view.input.v1.root-shape"},
		commands:     []string{"requirement-spec-tree", "requirement-spec-tree-view"},
		schema:       func() (map[string]any, error) { return requirementspectree.InputStructure(), nil },
	}, {
		id: "proofkit.requirement-spec-tree.output.v1.json-schema", direction: "output",
		predecessors: []string{"proofkit.requirement-spec-tree.output.v1.root-shape"}, commands: []string{"requirement-spec-tree"},
		schema: func() (map[string]any, error) { return requirementspectree.OutputStructure(), nil },
	}, {
		id: "proofkit.requirement-spec-tree-view.output.v2.json-schema", direction: "output",
		predecessors: []string{"proofkit.requirement-spec-tree-view.output.v2.root-shape"}, commands: []string{"requirement-spec-tree-view"},
		schema: func() (map[string]any, error) { return requirementspectree.ViewOutputStructure(), nil },
	}, {
		id: "proofkit.requirement-coverage-view.output.v4.json-schema", direction: "output",
		predecessors: []string{"proofkit.requirement-coverage-view.output.v4.root-shape"}, commands: []string{"requirement-coverage-view"},
		wireVersion: json.Number("4"),
		variants: []nativeStructureVariant{
			{id: "01-agent-envelope", when: "--agent-envelope", schema: func() (map[string]any, error) { return requirementcoverageview.EnvelopeStructure(), nil }},
			{id: "02-report", when: "without --agent-envelope", schema: func() (map[string]any, error) { return requirementcoverageview.OutputStructure(), nil }},
		},
	}, {
		id: "proofkit.requirement-context-compose.output.v4.json-schema", direction: "output",
		predecessors: []string{"proofkit.requirement-context-compose.output.v4.root-shape"}, commands: []string{"requirement-context-compose"},
		schema: func() (map[string]any, error) { return requirementcontext.CatalogSnapshotStructure(), nil },
	}, {
		id: "proofkit.requirement-context-slice.input.v2.json-schema", direction: "input",
		predecessors: []string{"proofkit.requirement-context-slice.input.v2.root-shape"}, commands: []string{"requirement-context-slice"},
		schema: func() (map[string]any, error) { return requirementcontext.SliceInputStructure(), nil },
	}, {
		id: "proofkit.requirement-semantic-diff.input.v3.json-schema", direction: "input",
		predecessors: []string{"proofkit.requirement-semantic-diff.input.v3.root-shape"}, commands: []string{"requirement-semantic-diff"},
		schema: func() (map[string]any, error) { return requirementdiff.InputStructure(), nil },
	}, {
		id: "proofkit.requirement-traceability-graph.input.v3.json-schema", direction: "input",
		predecessors: []string{"proofkit.requirement-traceability-graph.input.v3.root-shape"}, commands: []string{"requirement-traceability-graph"},
		schema: func() (map[string]any, error) { return requirementgraph.InputStructure(), nil },
	}, {
		id: "proofkit.requirement-traceability-graph.output.v1.json-schema", direction: "output",
		predecessors: []string{"proofkit.requirement-traceability-graph.output.v1.root-shape"}, commands: []string{"requirement-traceability-graph"},
		schema: func() (map[string]any, error) { return requirementgraph.OutputStructure(), nil },
	}, {
		id: "proofkit.requirement-context-slice.output.v2.json-schema", direction: "output",
		predecessors: []string{"proofkit.requirement-context-slice.output.v2.root-shape"}, commands: []string{"requirement-context-slice"},
		schema: func() (map[string]any, error) { return requirementcontext.SliceOutputStructure(), nil },
	}, {
		id: "proofkit.requirement-semantic-diff.output.v4.json-schema", direction: "output",
		predecessors: []string{"proofkit.requirement-semantic-diff.output.v3.json-schema"}, commands: []string{"requirement-semantic-diff"},
		schema: func() (map[string]any, error) { return requirementdiff.OutputStructure(), nil },
	}, {
		id: "proofkit.transaction-inspect-residue.output.v1.json-schema", direction: "output",
		commands: []string{"transaction-inspect-residue"},
		schema:   func() (map[string]any, error) { return transactionresidue.InspectionOutputStructure(), nil },
	}, {
		id: "proofkit.transaction-quarantine-residue.output.v1.json-schema", direction: "output",
		commands: []string{"transaction-quarantine-residue"},
		schema:   func() (map[string]any, error) { return transactionresidue.RelocationOutputStructure(), nil },
	}, {
		id: "proofkit.branch-authority.input.v1.json-schema", direction: "input",
		predecessors: []string{"proofkit.branch-authority.input.v1.root-shape"}, commands: []string{"branch-authority"},
		schema: func() (map[string]any, error) { return branchauthority.InputStructure(), nil },
	}, {
		id: "proofkit.branch-authority.output.v1.json-schema", direction: "output",
		predecessors: []string{"proofkit.branch-authority.output.v1.root-shape"}, commands: []string{"branch-authority"},
		schema: func() (map[string]any, error) { return branchauthority.OutputStructure(), nil },
	}, {
		id: "proofkit.receipt-currentness-scope.input.v1.json-schema", direction: "input",
		predecessors: []string{"proofkit.receipt-currentness-scope.input.v1.root-shape"}, commands: []string{"receipt-currentness-scope"},
		schema: func() (map[string]any, error) { return receiptcurrentnessscope.InputStructure(), nil },
	}, {
		id: "proofkit.receipt-currentness-scope.output.v1.json-schema", direction: "output",
		predecessors: []string{"proofkit.receipt-currentness-scope.output.v1.root-shape"}, commands: []string{"receipt-currentness-scope"},
		schema: func() (map[string]any, error) { return receiptcurrentnessscope.OutputStructure(), nil },
	}, {
		id: "proofkit.receipt-trust-class.input.v1.json-schema", direction: "input",
		predecessors: []string{"proofkit.receipt-trust-class.input.v1.root-shape"}, commands: []string{"receipt-trust-class"},
		schema: func() (map[string]any, error) { return receipttrustclass.InputStructure(), nil },
	}, {
		id: "proofkit.receipt-trust-class.output.v1.json-schema", direction: "output",
		predecessors: []string{"proofkit.receipt-trust-class.output.v1.root-shape"}, commands: []string{"receipt-trust-class"},
		schema: func() (map[string]any, error) { return receipttrustclass.OutputStructure(), nil },
	}, {
		id: compactV2DefinitionID, direction: "input", versionField: "schema_version",
		predecessors: []string{"proofkit.requirement-proof-resolver.input.v2.root-shape"},
		commands:     []string{"requirement-proof-resolver"},
		variants: []nativeStructureVariant{{id: "01-compact", when: "default JSON mode", schema: func() (map[string]any, error) {
			return compactproofcontract.InputStructure(), nil
		}}},
	}, {
		id: "proofkit.proof-receipt-admission.input.v2.json-schema", direction: "input",
		predecessors: []string{"proofkit.proof-receipt-admission.input.v1.json-schema"}, commands: []string{"proof-receipt-admission"},
		schema: func() (map[string]any, error) { return proofreceiptadmission.InputStructure(), nil },
	}, {
		id: "proofkit.proof-receipt-admission.output.v1.json-schema", direction: "output",
		predecessors: []string{"proofkit.proof-receipt-admission.output.v1.root-shape"}, commands: []string{"proof-receipt-admission"},
		schema: func() (map[string]any, error) { return proofreceiptadmission.OutputStructure(), nil },
	}, {
		id: "proofkit.receipt-producer-admission.input.v1.json-schema", direction: "input",
		predecessors: []string{"proofkit.receipt-producer-admission.input.v1.root-shape"}, commands: []string{"receipt-producer-admission"},
		schema: func() (map[string]any, error) { return receiptproduceradmission.InputStructure(), nil },
	}, {
		id: "proofkit.receipt-producer-admission.output.v1.json-schema", direction: "output",
		predecessors: []string{"proofkit.receipt-producer-admission.output.v1.root-shape"}, commands: []string{"receipt-producer-admission"},
		schema: func() (map[string]any, error) { return receiptproduceradmission.OutputStructure(), nil },
	}, {
		id: "proofkit.custom-rule-boundary.input.v1.json-schema", direction: "input",
		predecessors: []string{"proofkit.custom-rule-boundary.input.v1.root-shape"}, commands: []string{"custom-rule-boundary"},
		schema: func() (map[string]any, error) { return customruleboundary.InputStructure(), nil },
	}, {
		id: "proofkit.custom-rule-boundary.output.v1.json-schema", direction: "output",
		predecessors: []string{"proofkit.custom-rule-boundary.output.v1.root-shape"}, commands: []string{"custom-rule-boundary"},
		schema: func() (map[string]any, error) { return customruleboundary.OutputStructure(), nil },
	}, {
		id: "proofkit.document-lifecycle-boundary.input.v1.json-schema", direction: "input",
		predecessors: []string{"proofkit.document-lifecycle-boundary.input.v1.root-shape"}, commands: []string{"document-lifecycle-boundary"},
		schema: func() (map[string]any, error) { return documentlifecycle.InputStructure(), nil },
	}, {
		id: "proofkit.document-lifecycle-boundary.output.v1.json-schema", direction: "output",
		predecessors: []string{"proofkit.document-lifecycle-boundary.output.v1.root-shape"}, commands: []string{"document-lifecycle-boundary"},
		schema: func() (map[string]any, error) { return documentlifecycle.OutputStructure(), nil },
	}, {
		id: "proofkit.rendered-artifact-freshness.input.v1.json-schema", direction: "input",
		predecessors: []string{"proofkit.rendered-artifact-freshness.input.v1.root-shape"}, commands: []string{"rendered-artifact-freshness"},
		schema: func() (map[string]any, error) { return renderedartifactfreshness.InputStructure(), nil },
	}, {
		id: "proofkit.rendered-artifact-freshness.output.v1.json-schema", direction: "output",
		predecessors: []string{"proofkit.rendered-artifact-freshness.output.v1.root-shape"}, commands: []string{"rendered-artifact-freshness"},
		schema: func() (map[string]any, error) { return renderedartifactfreshness.OutputStructure(), nil },
	}, {
		id: "proofkit.adoption-checklist.input.v1.json-schema", direction: "input",
		predecessors: []string{"proofkit.adoption-checklist.input.v1.root-shape"}, commands: []string{"adoption-checklist"},
		schema: func() (map[string]any, error) { return adoptionchecklist.InputStructure(), nil },
	}, {
		id: "proofkit.adoption-checklist.output.v1.json-schema", direction: "output",
		predecessors: []string{"proofkit.adoption-checklist.output.v1.root-shape"}, commands: []string{"adoption-checklist"},
		schema: func() (map[string]any, error) { return adoptionchecklist.OutputStructure(), nil },
	}, {
		id: "proofkit.binding-partition.input.v1.json-schema", direction: "input",
		predecessors: []string{"proofkit.binding-partition.input.v1.root-shape"}, commands: []string{"binding-partition"},
		schema: func() (map[string]any, error) { return bindingpartition.InputStructure(), nil },
	}, {
		id: "proofkit.binding-partition.output.v1.json-schema", direction: "output",
		predecessors: []string{"proofkit.binding-partition.output.v1.root-shape"}, commands: []string{"binding-partition"},
		schema: func() (map[string]any, error) { return bindingpartition.OutputStructure(), nil },
	}, {
		id: "proofkit.completion-criteria.input.v1.json-schema", direction: "input",
		predecessors: []string{"proofkit.completion-criteria.input.v1.root-shape"}, commands: []string{"completion-criteria"},
		schema: func() (map[string]any, error) { return completioncriteria.InputStructure(), nil },
	}, {
		id: "proofkit.completion-criteria.output.v1.json-schema", direction: "output",
		predecessors: []string{"proofkit.completion-criteria.output.v1.root-shape"}, commands: []string{"completion-criteria"},
		schema: func() (map[string]any, error) { return completioncriteria.OutputStructure(), nil },
	}, {
		id: "proofkit.package-runtime-dependency-admission.input.v1.json-schema", direction: "input",
		predecessors: []string{"proofkit.package-runtime-dependency-admission.input.v1.root-shape"}, commands: []string{"package-runtime-dependency-admission"},
		schema: func() (map[string]any, error) { return packageruntimedependency.InputStructure(), nil },
	}, {
		id: "proofkit.package-runtime-dependency-admission.output.v1.json-schema", direction: "output",
		predecessors: []string{"proofkit.package-runtime-dependency-admission.output.v1.root-shape"}, commands: []string{"package-runtime-dependency-admission"},
		schema: func() (map[string]any, error) { return packageruntimedependency.OutputStructure(), nil },
	}, {
		id: "proofkit.proof-obligation-algebra.input.v1.json-schema", direction: "input",
		predecessors: []string{"proofkit.proof-obligation-algebra.input.v1.root-shape"}, commands: []string{"proof-obligation-algebra"},
		schema: func() (map[string]any, error) { return proofobligationalgebra.InputStructure(), nil },
	}, {
		id: "proofkit.proof-obligation-algebra.output.v1.json-schema", direction: "output",
		predecessors: []string{"proofkit.proof-obligation-algebra.output.v1.root-shape"}, commands: []string{"proof-obligation-algebra"},
		schema: func() (map[string]any, error) { return proofobligationalgebra.OutputStructure(), nil },
	}, {
		id: "proofkit.text-policy.input.v1.json-schema", direction: "input",
		predecessors: []string{"proofkit.text-policy.input.v1.root-shape"}, commands: []string{"text-policy"},
		schema: func() (map[string]any, error) { return textpolicy.InputStructure(), nil },
	}, {
		id: "proofkit.text-policy.output.v1.json-schema", direction: "output",
		predecessors: []string{"proofkit.text-policy.output.v1.root-shape"}, commands: []string{"text-policy"},
		schema: func() (map[string]any, error) { return textpolicy.OutputStructure(), nil },
	}, {
		id: "proofkit.workspace-manifest-facts.input.v1.json-schema", direction: "input",
		predecessors: []string{"proofkit.workspace-manifest-facts.input.v1.root-shape"}, commands: []string{"workspace-manifest-facts"},
		schema: func() (map[string]any, error) { return workspacemanifestfacts.InputStructure(), nil },
	}, {
		id: "proofkit.workspace-manifest-facts.output.v1.json-schema", direction: "output",
		predecessors: []string{"proofkit.workspace-manifest-facts.output.v1.root-shape"}, commands: []string{"workspace-manifest-facts"},
		schema: func() (map[string]any, error) { return workspacemanifestfacts.OutputStructure(), nil },
	}, {
		id: "proofkit.workspace-changed-package-plan.input.v1.json-schema", direction: "input",
		predecessors: []string{"proofkit.workspace-changed-package-plan.input.v1.root-shape"}, commands: []string{"workspace-changed-package-plan"},
		schema: func() (map[string]any, error) { return workspaceplanning.ChangedPlanInputStructure(), nil },
	}, {
		id: "proofkit.workspace-changed-package-plan.output.v1.json-schema", direction: "output",
		predecessors: []string{"proofkit.workspace-changed-package-plan.output.v1.root-shape"}, commands: []string{"workspace-changed-package-plan"},
		wireVersion: json.Number("1"),
		variants: []nativeStructureVariant{
			{id: "01-agent-envelope", when: "--agent-envelope", schema: func() (map[string]any, error) { return workspaceplanning.ChangedPlanEnvelopeStructure(), nil }},
			{id: "02-plan", when: "without --agent-envelope", schema: func() (map[string]any, error) { return workspaceplanning.ChangedPlanOutputStructure(), nil }},
		},
	}, {
		id: "proofkit.workspace-shard-partition.input.v2.json-schema", direction: "input", semanticVersion: 2,
		predecessors: []string{"proofkit.workspace-shard-partition.input.v1.root-shape", "proofkit.workspace-shard-partition.input.v1.json-schema"}, commands: []string{"workspace-shard-partition"},
		schema: func() (map[string]any, error) { return workspaceplanning.ShardInputStructure(), nil },
	}, {
		id: "proofkit.workspace-shard-partition.output.v2.json-schema", direction: "output", semanticVersion: 2,
		predecessors: []string{"proofkit.workspace-shard-partition.output.v1.root-shape", "proofkit.workspace-shard-partition.output.v1.json-schema"}, commands: []string{"workspace-shard-partition"},
		wireVersion: json.Number("1"),
		variants: []nativeStructureVariant{
			{id: "01-agent-envelope", when: "--agent-envelope", schema: func() (map[string]any, error) { return workspaceplanning.ShardEnvelopeStructure(), nil }},
			{id: "02-partition", when: "without --agent-envelope", schema: func() (map[string]any, error) { return workspaceplanning.ShardOutputStructure(), nil }},
		},
	}, {
		id: "proofkit.typescript-public-api-surfaces.input.v1.json-schema", direction: "input",
		predecessors: []string{"proofkit.typescript-public-api-surfaces.input.v1.root-shape"}, commands: []string{"typescript-public-api-surfaces"},
		schema: func() (map[string]any, error) { return publicapi.InputStructure(), nil },
	}, {
		id: "proofkit.typescript-public-api-surfaces.output.v1.json-schema", direction: "output",
		predecessors: []string{"proofkit.typescript-public-api-surfaces.output.v1.root-shape"}, commands: []string{"typescript-public-api-surfaces"},
		outOfBandVersion: json.Number("1"),
		schema:           func() (map[string]any, error) { return publicapi.OutputStructure(), nil },
	}, {
		id: "proofkit.selective-gate-plan.input.v1.json-schema", direction: "input",
		predecessors: []string{"proofkit.selective-gate-plan.input.v1.root-shape"}, commands: []string{"selective-gate-plan"},
		schema: func() (map[string]any, error) { return selectivegateplan.InputStructure(), nil },
	}, {
		id: "proofkit.selective-gate-plan.output.v1.json-schema", direction: "output",
		predecessors: []string{"proofkit.selective-gate-plan.output.v1.root-shape"}, commands: []string{"selective-gate-plan"},
		variants: []nativeStructureVariant{
			{id: "01-agent-envelope", when: "--agent-envelope with admitted input", schema: func() (map[string]any, error) { return selectivegateplan.EnvelopeStructure(), nil }},
			{id: "02-invalid-input-envelope", when: "--agent-envelope after command admission rejects decoded input; JSON framing and argument errors use stderr", schema: func() (map[string]any, error) { return agentenvelope.InvalidInputStructure(), nil }},
			{id: "03-plan", when: "without --agent-envelope", schema: func() (map[string]any, error) { return selectivegateplan.OutputStructure(), nil }},
		},
	}, {
		id: "proofkit.selective-gate-evidence.input.v1.json-schema", direction: "input",
		predecessors: []string{"proofkit.selective-gate-evidence.input.v1.root-shape"}, commands: []string{"selective-gate-evidence"},
		schema: func() (map[string]any, error) { return selectivegateevidence.InputStructure(), nil },
	}, {
		id: "proofkit.selective-gate-evidence.output.v2.json-schema", direction: "output", semanticVersion: 2,
		predecessors: []string{"proofkit.selective-gate-evidence.output.v1.root-shape", "proofkit.selective-gate-evidence.output.v1.json-schema"}, commands: []string{"selective-gate-evidence"},
		variants: []nativeStructureVariant{
			{id: "01-agent-envelope", when: "--agent-envelope with admitted input", schema: func() (map[string]any, error) { return selectivegateevidence.EnvelopeStructure(), nil }},
			{id: "02-invalid-input-envelope", when: "--agent-envelope after command admission rejects decoded input; JSON framing and argument errors use stderr", schema: func() (map[string]any, error) { return agentenvelope.InvalidInputStructure(), nil }},
			{id: "03-report", when: "without --agent-envelope", schema: func() (map[string]any, error) { return selectivegateevidence.OutputStructure(), nil }},
		},
	}, {
		id: "proofkit.selective-gate-obligation-decision-input.input.v1.json-schema", direction: "input",
		predecessors: []string{"proofkit.selective-gate-obligation-decision-input.input.v1.root-shape"}, commands: []string{"selective-gate-obligation-decision-input"},
		schema: func() (map[string]any, error) { return selectivegateevidence.ProjectionInputStructure(), nil },
	}, {
		id: "proofkit.selective-gate-obligation-decision-input.output.v1.json-schema", direction: "output",
		predecessors: []string{"proofkit.selective-gate-obligation-decision-input.output.v1.root-shape"}, commands: []string{"selective-gate-obligation-decision-input"},
		schema: func() (map[string]any, error) { return obligationdecision.InputStructure(), nil },
	}, {
		id: "proofkit.obligation-decision.input.v1.json-schema", direction: "input",
		predecessors: []string{"proofkit.obligation-decision.input.v1.root-shape"}, commands: []string{"obligation-decision"},
		schema: func() (map[string]any, error) { return obligationdecision.InputStructure(), nil },
	}, {
		id: "proofkit.obligation-decision.output.v1.json-schema", direction: "output",
		predecessors: []string{"proofkit.obligation-decision.output.v1.root-shape"}, commands: []string{"obligation-decision"},
		variants: []nativeStructureVariant{
			{id: "01-agent-envelope", when: "--agent-envelope with admitted input", schema: func() (map[string]any, error) { return obligationdecision.EnvelopeStructure(), nil }},
			{id: "02-invalid-input-envelope", when: "--agent-envelope after command admission rejects decoded input; JSON framing and argument errors use stderr", schema: func() (map[string]any, error) { return agentenvelope.InvalidInputStructure(), nil }},
			{id: "03-report", when: "without --agent-envelope", schema: func() (map[string]any, error) { return obligationdecision.OutputStructure(), nil }},
		},
	}, {
		id: "proofkit.impact.input.v2.json-schema", direction: "input", wireVersion: json.Number("2"),
		predecessors: []string{"proofkit.impact.input.v2.root-shape"}, commands: []string{"impact"},
		schema: func() (map[string]any, error) { return impact.InputStructure(), nil },
	}, {
		id: "proofkit.impact.output.v2.json-schema", direction: "output", wireVersion: json.Number("2"),
		predecessors: []string{"proofkit.impact.output.v2.root-shape"}, commands: []string{"impact"},
		schema: func() (map[string]any, error) { return impact.OutputStructure(), nil },
	}, {
		id: "proofkit.requirement-impact-input-compose.input.v3.json-schema", direction: "input", wireVersion: json.Number("3"),
		predecessors: []string{"proofkit.requirement-impact-input-compose.input.v3.root-shape"}, commands: []string{"requirement-impact-input-compose"},
		schema: requirementimpactinput.InputStructure,
	}, {
		id: "proofkit.requirement-impact-input-compose.output.v2.json-schema", direction: "output", wireVersion: json.Number("2"),
		predecessors: []string{"proofkit.requirement-impact-input-compose.output.v2.root-shape"}, commands: []string{"requirement-impact-input-compose"},
		schema: func() (map[string]any, error) { return requirementimpactinput.OutputStructure(), nil },
	}, {
		id: "proofkit.test-evidence-inventory.input.v3.json-schema", direction: "input", aggregateVersion: "3",
		predecessors: []string{"proofkit.test-evidence-inventory.input.v3.root-shape"}, commands: []string{"test-evidence-inventory"},
		variants: []nativeStructureVariant{
			{id: "01-direct-inventory", when: "without --projection; direct inventory", schema: func() (map[string]any, error) { return testevidenceinventory.DirectInputShape().JSONSchema(), nil }},
			{id: "02-discovery-draft", when: "--projection discovery-draft", schema: func() (map[string]any, error) { return testevidenceinventory.DiscoveryInputShape().JSONSchema(), nil }},
			{id: "03-proof-binding-derived", when: "--projection proof-binding-derived", schema: proofbindingtestinventory.InputStructure},
			{id: "04-source-set", when: "without --projection; source-set inventory", schema: func() (map[string]any, error) { return testevidenceinventory.SourceSetInputShape().JSONSchema(), nil }},
			{id: "05-wrapped-inventory", when: "without --projection; wrapped inventory", schema: func() (map[string]any, error) { return testevidenceinventory.WrappedInputShape().JSONSchema(), nil }},
		},
	}, {
		id: "proofkit.test-evidence-inventory.output.v2.json-schema", direction: "output", aggregateVersion: "2",
		predecessors: []string{"proofkit.test-evidence-inventory.output.v2.root-shape"}, commands: []string{"test-evidence-inventory"},
		variants: []nativeStructureVariant{
			{id: "01-normalized-direct", when: "--normalized-inventory without --projection; passed inventory", schema: func() (map[string]any, error) { return testevidenceinventory.NormalizedOutputStructure(), nil }},
			{id: "02-normalized-proof-binding", when: "--normalized-inventory --projection proof-binding-derived; passed inventory", schema: func() (map[string]any, error) {
				return testevidenceinventory.ProofBindingNormalizedOutputStructure(), nil
			}},
			{id: "03-report", when: "without --normalized-inventory except --projection discovery-draft; or --normalized-inventory failure report", schema: func() (map[string]any, error) { return testevidenceinventory.ReportOutputShape().JSONSchema(), nil }},
			{id: "04-discovery-report", when: "--projection discovery-draft without --normalized-inventory", schema: func() (map[string]any, error) { return testevidenceinventory.DiscoveryOutputShape().JSONSchema(), nil }},
		},
	}, {
		id: "proofkit.requirement-coverage-input-compose.input.v3.json-schema", direction: "input",
		predecessors: []string{"proofkit.requirement-coverage-input-compose.input.v3.root-shape"}, commands: []string{"requirement-coverage-input-compose"},
		schema: requirementcoverageinput.InputStructure,
	}, {
		id: "proofkit.requirement-coverage-input-compose.output.v3.json-schema", direction: "output",
		predecessors: []string{"proofkit.requirement-coverage-input-compose.output.v3.root-shape"}, commands: []string{"requirement-coverage-input-compose"},
		schema: requirementcoverageinput.OutputStructure,
	}, {
		id: "proofkit.requirement-coverage-view.input.v3.json-schema", direction: "input",
		predecessors: []string{"proofkit.requirement-coverage-view.input.v3.root-shape"}, commands: []string{"requirement-coverage-view"},
		schema: requirementcoverageview.InputStructure,
	}, {
		id: "proofkit.changed-path-set.input.v1.json-schema", direction: "input",
		predecessors: []string{"proofkit.changed-path-set.input.v1.root-shape"}, commands: []string{"changed-path-set"},
		schema: func() (map[string]any, error) { return changedpathset.InputStructure(), nil },
	}, {
		id: "proofkit.changed-path-set.output.v1.json-schema", direction: "output",
		predecessors: []string{"proofkit.changed-path-set.output.v1.root-shape"}, commands: []string{"changed-path-set"},
		variants: []nativeStructureVariant{
			{id: "01-report", when: "without --agent-envelope", schema: func() (map[string]any, error) { return changedpathset.OutputStructure(), nil }},
			{id: "02-agent-envelope", when: "--agent-envelope with admitted input", schema: func() (map[string]any, error) { return changedpathset.EnvelopeStructure(), nil }},
			{id: "03-invalid-input-envelope", when: "--agent-envelope after command admission rejects decoded input; JSON framing and argument errors use stderr", schema: func() (map[string]any, error) { return agentenvelope.InvalidInputStructure(), nil }},
		},
	}, {
		id: "proofkit.secret-scan.input.v1.json-schema", direction: "input",
		predecessors: []string{"proofkit.secret-scan.input.v1.root-shape"}, commands: []string{"secret-scan"},
		schema: func() (map[string]any, error) { return secretscan.InputStructure(), nil },
	}, {
		id: "proofkit.secret-scan.output.v1.json-schema", direction: "output",
		predecessors: []string{"proofkit.secret-scan.output.v1.root-shape"}, commands: []string{"secret-scan"},
		schema: func() (map[string]any, error) { return secretscan.OutputStructure(), nil },
	}, {
		id: "proofkit.self-check.input.v1.json-schema", direction: "input",
		predecessors: []string{"proofkit.self-check.input.v1.root-shape"}, commands: []string{"self-check"},
		jsonValueInput: true, outOfBandVersion: json.Number("1"),
		schema: func() (map[string]any, error) { return selfcheck.InputStructure(), nil },
	}, {
		id: "proofkit.self-check.output.v1.json-schema", direction: "output",
		predecessors: []string{"proofkit.self-check.output.v1.root-shape"}, commands: []string{"self-check"},
		schema: func() (map[string]any, error) { return selfcheck.OutputStructure(), nil },
	}, {
		id: "proofkit.stack-preset.output.v1.json-schema", direction: "output",
		predecessors: []string{"proofkit.stack-preset.output.v1.root-shape"}, commands: []string{"stack-preset"},
		schema: func() (map[string]any, error) { return stackpreset.OutputStructure(), nil },
	}, {
		id: "proofkit.json-report-cli-adapter-source.output.v3.json-schema", direction: "output",
		predecessors: []string{"proofkit.json-report-cli-adapter-source.output.v2.json-schema"}, commands: []string{"json-report-cli-adapter-source"},
		schema: func() (map[string]any, error) { return jsonreportcliadaptersource.OutputStructure(), nil },
	}, {
		id: "proofkit.spec-overview-claims.input.v2.json-schema", direction: "input", semanticVersion: 2,
		predecessors: []string{"proofkit.spec-overview-claims.input.v1.root-shape"}, commands: []string{"spec-overview-claims"},
		schema: func() (map[string]any, error) { return specoverviewclaims.InputStructure(), nil },
	}, {
		id: "proofkit.spec-overview-claims.output.v1.json-schema", direction: "output",
		predecessors: []string{"proofkit.spec-overview-claims.output.v1.root-shape"}, commands: []string{"spec-overview-claims"},
		schema: func() (map[string]any, error) { return specoverviewclaims.OutputStructure(), nil },
	}, {
		id: "proofkit.release-authority.input.v1.json-schema", direction: "input", aggregateVersion: "1",
		predecessors: []string{"proofkit.release-authority.input.v1.root-shape"}, commands: []string{"release-authority"},
		variants: []nativeStructureVariant{
			{id: "01-legacy-registry", when: "schemaVersion1", schema: func() (map[string]any, error) { return releaseauthority.InputStructure(1) }},
			{id: "02-source-registry", when: "schemaVersion2", schema: func() (map[string]any, error) { return releaseauthority.InputStructure(2) }},
			{id: "03-dry-run-registry", when: "schemaVersion3", schema: func() (map[string]any, error) { return releaseauthority.InputStructure(3) }},
		},
	}, {
		id: "proofkit.release-authority.output.v1.json-schema", direction: "output",
		predecessors: []string{"proofkit.release-authority.output.v1.root-shape"}, commands: []string{"release-authority"},
		schema: func() (map[string]any, error) { return releaseauthority.OutputStructure(), nil },
	}, {
		id: "proofkit.readiness-closeout.input.v1.json-schema", direction: "input",
		predecessors: []string{"proofkit.readiness-closeout.input.v1.root-shape"}, commands: []string{"readiness-closeout"},
		schema: func() (map[string]any, error) { return readinesscloseout.InputStructure(), nil },
	}, {
		id: "proofkit.readiness-closeout.output.v1.json-schema", direction: "output",
		predecessors: []string{"proofkit.readiness-closeout.output.v1.root-shape"}, commands: []string{"readiness-closeout"},
		schema: func() (map[string]any, error) { return readinesscloseout.OutputStructure(), nil },
	}, {
		id: "proofkit.external-consumer.input.v2.json-schema", direction: "input", semanticVersion: 2,
		predecessors: []string{"proofkit.external-consumer.input.v1.root-shape"}, commands: []string{"external-consumer"},
		schema: func() (map[string]any, error) { return externalconsumer.InputStructure(), nil },
	}, {
		id: "proofkit.external-consumer.output.v1.json-schema", direction: "output",
		predecessors: []string{"proofkit.external-consumer.output.v1.root-shape"}, commands: []string{"external-consumer"},
		schema: func() (map[string]any, error) { return externalconsumer.OutputStructure(), nil },
	}, {
		id: "proofkit.registry-consumer.input.v2.json-schema", direction: "input", semanticVersion: 2,
		predecessors: []string{"proofkit.registry-consumer.input.v1.root-shape"}, commands: []string{"registry-consumer"},
		schema: func() (map[string]any, error) { return registryconsumer.InputStructure(), nil },
	}, {
		id: "proofkit.registry-consumer.output.v1.json-schema", direction: "output",
		predecessors: []string{"proofkit.registry-consumer.output.v1.root-shape"}, commands: []string{"registry-consumer"},
		schema: func() (map[string]any, error) { return registryconsumer.OutputStructure(), nil },
	}, {
		id: "proofkit.registry-consumer-proof-input-compose.input.v2.json-schema", direction: "input", semanticVersion: 2,
		predecessors: []string{"proofkit.registry-consumer-proof-input-compose.input.v1.root-shape"}, commands: []string{"registry-consumer-proof-input-compose"},
		schema: func() (map[string]any, error) { return registryconsumerinputcompose.InputStructure(), nil },
	}, {
		id: "proofkit.registry-consumer-proof-input-compose.output.v2.json-schema", direction: "output", semanticVersion: 2,
		predecessors: []string{"proofkit.registry-consumer-proof-input-compose.output.v1.root-shape", "proofkit.registry-consumer-proof-input-compose.output.v1.json-schema"}, commands: []string{"registry-consumer-proof-input-compose"},
		schema: func() (map[string]any, error) { return registryconsumerinputcompose.OutputStructure(), nil },
	}, {
		id: "proofkit.producer-policy-self-proof.input.v1.json-schema", direction: "input",
		predecessors: []string{"proofkit.producer-policy-self-proof.input.v1.root-shape"}, commands: []string{"producer-policy-self-proof"},
		schema: func() (map[string]any, error) { return producerpolicyselfproof.InputStructure(), nil },
	}, {
		id: "proofkit.producer-policy-self-proof.output.v1.json-schema", direction: "output",
		predecessors: []string{"proofkit.producer-policy-self-proof.output.v1.root-shape"}, commands: []string{"producer-policy-self-proof"},
		schema: func() (map[string]any, error) { return producerpolicyselfproof.OutputStructure(), nil },
	}, {
		id: "proofkit.migration-parity-admission.input.v1.json-schema", direction: "input",
		predecessors: []string{"proofkit.migration-parity-admission.input.v1.root-shape"}, commands: []string{"migration-parity-admission"},
		schema: func() (map[string]any, error) { return migrationparityadmission.InputStructure(), nil },
	}, {
		id: "proofkit.migration-parity-admission.output.v1.json-schema", direction: "output",
		predecessors: []string{"proofkit.migration-parity-admission.output.v1.root-shape"}, commands: []string{"migration-parity-admission"},
		schema: func() (map[string]any, error) { return migrationparityadmission.OutputStructure(), nil },
	}, {
		id: "proofkit.requirement-proof-source-set.input.v2.json-schema", direction: "input", wireVersion: "2",
		predecessors: []string{"proofkit.requirement-proof-source-set.input.v2.root-shape"}, commands: []string{"requirement-proof-source-set"},
		schema: func() (map[string]any, error) { return requirementproofsourceset.InputStructure(), nil },
	}, {
		id: "proofkit.requirement-proof-source-set.output.v2.json-schema", direction: "output", wireVersion: "2",
		predecessors: []string{"proofkit.requirement-proof-source-set.output.v2.root-shape"}, commands: []string{"requirement-proof-source-set"},
		variants: []nativeStructureVariant{
			{id: "01-canonical-contract", when: "projection.kind=canonical_contract", schema: func() (map[string]any, error) { return requirementproofsourceset.CanonicalOutputStructure(), nil }},
			{id: "02-resolver-input", when: "projection.kind=resolver_input", schema: func() (map[string]any, error) { return requirementproofsourceset.ResolverOutputStructure(), nil }},
		},
	}, {
		id: "proofkit.requirement-proof-view.input.v2.json-schema", direction: "input", aggregateVersion: "2",
		predecessors: []string{"proofkit.requirement-proof-view.input.v2.root-shape"}, commands: []string{"requirement-proof-view"},
		variants: []nativeStructureVariant{
			{id: "01-compact", when: "compact proof contract root", schema: func() (map[string]any, error) { return requirementproofview.CompactInputStructure(), nil }},
			{id: "02-structured", when: "structured requirement proof binding root", schema: func() (map[string]any, error) { return requirementproofview.StructuredInputStructure(), nil }},
		},
	}, {
		id: "proofkit.requirement-proof-view.output.v2.json-schema", direction: "output", aggregateVersion: "2",
		predecessors: []string{"proofkit.requirement-proof-view.output.v2.root-shape"}, commands: []string{"requirement-proof-view"},
		variants: []nativeStructureVariant{
			{id: "01-compact", when: "compact proof contract root", schema: func() (map[string]any, error) { return requirementproofview.CompactOutputStructure(), nil }},
			{id: "02-structured", when: "structured requirement proof binding root", schema: func() (map[string]any, error) { return requirementproofview.StructuredOutputStructure(), nil }},
		},
	}, {
		id: "proofkit.repository-inventory.output.v1.json-schema", direction: "output",
		predecessors: []string{"proofkit.repository-inventory.output.v1.root-shape"}, commands: []string{"repository-inventory"},
		schema: func() (map[string]any, error) { return repositoryinventory.OutputStructure(), nil },
	}, {
		id: "proofkit.adopt-plan.output.v1.json-schema", direction: "output",
		predecessors: []string{"proofkit.adopt-plan.output.v1.root-shape"}, commands: []string{"adopt-plan"},
		schema: adoptionplan.OutputStructure,
	}, {
		id: "proofkit.adoption-materialization.plan-input.v2.json-schema", direction: "input", semanticVersion: 3,
		predecessors: []string{"proofkit.adoption-materialization.plan-input.v2.root-shape"}, commands: []string{"adopt-materialize-plan"},
		schema: adoptionmaterialization.InputStructure,
	}, {
		id: "proofkit.adoption-materialization.apply-input.v2.json-schema", direction: "input", semanticVersion: 3,
		predecessors: []string{"proofkit.adoption-materialization.apply-input.v2.root-shape"}, commands: []string{"adopt-materialize-apply"},
		schema: adoptionmaterialization.InputStructure,
	}, {
		id: "proofkit.adoption-materialization.plan-output.v1.json-schema", direction: "output", semanticVersion: 2,
		predecessors: []string{"proofkit.adoption-materialization.plan-output.v1.root-shape"}, commands: []string{"adopt-materialize-plan"},
		schema: func() (map[string]any, error) { return adoptionmaterialization.PlanOutputStructure(), nil },
	}, {
		id: "proofkit.adoption-materialization.apply-output.v1.json-schema", direction: "output", semanticVersion: 2,
		predecessors: []string{"proofkit.adoption-materialization.apply-output.v1.root-shape"}, commands: []string{"adopt-materialize-apply"},
		schema: func() (map[string]any, error) {
			return adoptionmaterialization.ReceiptOutputStructure(adoptionmaterialization.OperationApply)
		},
	}, {
		id: "proofkit.adoption-materialization.recover-output.v1.json-schema", direction: "output", semanticVersion: 2,
		predecessors: []string{"proofkit.adoption-materialization.recover-output.v1.root-shape"}, commands: []string{"adopt-materialize-recover"},
		schema: func() (map[string]any, error) {
			return adoptionmaterialization.ReceiptOutputStructure(adoptionmaterialization.OperationRecover)
		},
	}, {
		id: "proofkit.integration-source.output.v1.json-schema", direction: "output",
		predecessors: []string{"proofkit.integration-source.output.v1.root-shape"}, commands: []string{"integration-source"},
		schema: func() (map[string]any, error) { return agentintegration.SourceOutputStructure(), nil },
	}, {
		id: "proofkit.integration-check.output.v1.json-schema", direction: "output",
		predecessors: []string{"proofkit.integration-check.output.v1.root-shape"}, commands: []string{"integration-check"},
		schema: func() (map[string]any, error) { return agentintegration.CheckOutputStructure(), nil },
	}, {
		id: "proofkit.integration-plan.output.v1.json-schema", direction: "output", semanticVersion: 2,
		predecessors: []string{"proofkit.integration-plan.output.v1.root-shape"}, commands: []string{"integration-plan"},
		schema: func() (map[string]any, error) { return agentintegration.PlanOutputStructure(), nil },
	}, {
		id: "proofkit.integration-apply.output.v1.json-schema", direction: "output", semanticVersion: 2,
		predecessors: []string{"proofkit.integration-apply.output.v1.root-shape"}, commands: []string{"integration-apply"},
		schema: func() (map[string]any, error) { return agentintegration.ApplyOutputStructure(), nil },
	}, {
		id: "proofkit.integration-recover.output.v1.json-schema", direction: "output", semanticVersion: 2,
		predecessors: []string{"proofkit.integration-recover.output.v1.root-shape"}, commands: []string{"integration-recover"},
		schema: func() (map[string]any, error) { return agentintegration.RecoverOutputStructure(), nil },
	}, {
		id: "proofkit.status.output.v1.json-schema", direction: "output",
		predecessors: []string{"proofkit.status.output.v1.root-shape"}, commands: []string{"status"},
		schema: func() (map[string]any, error) { return projectstatus.StatusOutputStructure(), nil },
	}, {
		id: "proofkit.next.output.v1.json-schema", direction: "output",
		predecessors: []string{"proofkit.next.output.v1.root-shape"}, commands: []string{"next"},
		schema: func() (map[string]any, error) { return projectstatus.NextOutputStructure(), nil },
	}, {
		id: "proofkit.gradual-adoption.input.v1.json-schema", direction: "input", aggregateVersion: "1",
		predecessors: []string{"proofkit.gradual-adoption.input.v1.root-shape"}, commands: []string{"gradual-adoption"},
		variants: []nativeStructureVariant{
			{id: "01-direct", when: "without --contract-envelope", schema: func() (map[string]any, error) { return gradualadoption.InputStructure(), nil }},
			{id: "02-contract", when: "--contract-envelope", schema: func() (map[string]any, error) { return gradualadoption.ContractInputStructure(), nil }},
		},
	}, {
		id: "proofkit.gradual-adoption.output.v1.json-schema", direction: "output",
		predecessors: []string{"proofkit.gradual-adoption.output.v1.root-shape"}, commands: []string{"gradual-adoption"},
		schema: func() (map[string]any, error) { return gradualadoption.OutputStructure(), nil },
	}, {
		id: "proofkit.gradual-adoption-guidance.input.v3.json-schema", direction: "input", aggregateVersion: "1", semanticVersion: 3,
		predecessors: []string{"proofkit.gradual-adoption-guidance.input.v1.root-shape", "proofkit.gradual-adoption-guidance.input.v1.json-schema", "proofkit.gradual-adoption-guidance.input.v2.json-schema"}, commands: []string{"gradual-adoption-guidance"},
		variants: gradualGuidanceInputVariants(),
	}, {
		id: "proofkit.gradual-adoption-guidance.output.v2.json-schema", direction: "output", aggregateVersion: "1", semanticVersion: 2,
		predecessors: []string{"proofkit.gradual-adoption-guidance.output.v1.root-shape", "proofkit.gradual-adoption-guidance.output.v1.json-schema"}, commands: []string{"gradual-adoption-guidance"},
		variants: []nativeStructureVariant{
			{id: "01-report", when: "without --agent-envelope", schema: func() (map[string]any, error) { return gradualadoption.GuidanceOutputStructure(), nil }},
			{id: "02-envelope", when: "--agent-envelope and admitted input", schema: func() (map[string]any, error) { return gradualadoption.GuidanceEnvelopeStructure(), nil }},
			{id: "03-invalid-input-envelope", when: "--agent-envelope and refused input", schema: func() (map[string]any, error) { return agentenvelope.InvalidInputStructure(), nil }},
		},
	}, {
		id: "proofkit.gradual-adoption-bootstrap.input.v2.json-schema", direction: "input", aggregateVersion: "1", semanticVersion: 2,
		predecessors: []string{"proofkit.gradual-adoption-bootstrap.input.v1.root-shape"}, commands: []string{"gradual-adoption-bootstrap"},
		variants: []nativeStructureVariant{
			{id: "01-direct", when: "without --contract-envelope", schema: func() (map[string]any, error) { return gradualadoption.BootstrapInputStructure(), nil }},
			{id: "02-contract", when: "--contract-envelope", schema: func() (map[string]any, error) { return gradualadoption.BootstrapContractInputStructure(), nil }},
		},
	}, {
		id: "proofkit.gradual-adoption-bootstrap.output.v2.json-schema", direction: "output", aggregateVersion: "1", semanticVersion: 2,
		predecessors: []string{"proofkit.gradual-adoption-bootstrap.output.v1.root-shape", "proofkit.gradual-adoption-bootstrap.output.v1.json-schema"}, commands: []string{"gradual-adoption-bootstrap"},
		variants: []nativeStructureVariant{
			{id: "01-payloads", when: "without --agent-envelope or --materialization-manifest", schema: func() (map[string]any, error) { return gradualadoption.BootstrapOutputStructure(), nil }},
			{id: "02-materialization-manifest", when: "--materialization-manifest", schema: func() (map[string]any, error) { return gradualadoption.BootstrapMaterializationStructure(), nil }},
			{id: "03-envelope", when: "--agent-envelope and admitted input", schema: func() (map[string]any, error) { return gradualadoption.BootstrapEnvelopeStructure(), nil }},
			{id: "04-invalid-input-envelope", when: "--agent-envelope and refused input", schema: func() (map[string]any, error) { return agentenvelope.InvalidInputStructure(), nil }},
		},
	}, {
		id: "proofkit.adoption-doctor.input.v1.json-schema", direction: "input",
		predecessors: []string{"proofkit.adoption-doctor.input.v1.root-shape"}, commands: []string{"adoption-doctor"},
		schema: func() (map[string]any, error) { return adoptiondoctor.InputStructure(), nil },
	}, {
		id: "proofkit.adoption-doctor.output.v2.json-schema", direction: "output", semanticVersion: 2,
		predecessors: []string{"proofkit.adoption-doctor.output.v1.root-shape", "proofkit.adoption-doctor.output.v1.json-schema"}, commands: []string{"adoption-doctor"},
		variants: []nativeStructureVariant{
			{id: "01-agent-envelope", when: "--agent-envelope with admitted input", schema: func() (map[string]any, error) { return adoptiondoctor.EnvelopeStructure(), nil }},
			{id: "02-report", when: "without --agent-envelope", schema: func() (map[string]any, error) { return adoptiondoctor.OutputStructure(), nil }},
			{id: "03-invalid-input-envelope", when: "--agent-envelope after command admission rejects decoded input; JSON framing and argument errors use stderr", schema: func() (map[string]any, error) { return agentenvelope.InvalidInputStructure(), nil }},
		},
	}, {
		id: "proofkit.scaffold-project-structure.input.v3.json-schema", direction: "input", semanticVersion: 3,
		predecessors: []string{"proofkit.scaffold-project-structure.input.v1.root-shape", "proofkit.scaffold-project-structure.input.v2.root-shape", "proofkit.scaffold-project-structure.input.v2.json-schema"}, commands: []string{"scaffold-project-structure"},
		schema: func() (map[string]any, error) { return projectstructure.InputStructure(), nil },
	}, {
		id: "proofkit.scaffold-project-structure.output.v3.json-schema", direction: "output", aggregateVersion: "1", semanticVersion: 3,
		predecessors: []string{"proofkit.scaffold-project-structure.output.v1.root-shape", "proofkit.scaffold-project-structure.output.v1.json-schema", "proofkit.scaffold-project-structure.output.v2.json-schema"}, commands: []string{"scaffold-project-structure"},
		variants: []nativeStructureVariant{
			{id: "01-agent-envelope", when: "--agent-envelope with admitted input", schema: func() (map[string]any, error) { return projectstructure.EnvelopeStructure(), nil }},
			{id: "02-scaffold", when: "without --agent-envelope", schema: func() (map[string]any, error) { return projectstructure.OutputStructure(), nil }},
			{id: "03-invalid-input-envelope", when: "--agent-envelope after command admission rejects decoded input; JSON framing and argument errors use stderr", schema: func() (map[string]any, error) { return agentenvelope.InvalidInputStructure(), nil }},
		},
	}, {
		id: "proofkit.scaffold-profile-plan.input.v1.json-schema", direction: "input",
		predecessors: []string{"proofkit.scaffold-profile-plan.input.v1.root-shape"}, commands: []string{"scaffold-profile-plan"},
		schema: func() (map[string]any, error) { return scaffoldprofileplan.InputStructure(), nil },
	}, {
		id: "proofkit.scaffold-profile-plan.output.v2.json-schema", direction: "output", semanticVersion: 2,
		predecessors: []string{"proofkit.scaffold-profile-plan.output.v1.root-shape", "proofkit.scaffold-profile-plan.output.v1.json-schema"}, commands: []string{"scaffold-profile-plan"},
		variants: []nativeStructureVariant{
			{id: "01-plan", when: "default JSON mode", schema: func() (map[string]any, error) { return scaffoldprofileplan.OutputStructure(), nil }},
		},
	}, {
		id: "proofkit.conformance-profile.input.v2.json-schema", direction: "input",
		predecessors: []string{"proofkit.conformance-profile.input.v2.root-shape"}, commands: []string{"conformance-profile"},
		schema: func() (map[string]any, error) { return conformanceprofile.InputStructure(), nil },
	}, {
		id: "proofkit.conformance-profile.output.v2.json-schema", direction: "output", aggregateVersion: "2",
		predecessors: []string{"proofkit.conformance-profile.output.v2.root-shape"}, commands: []string{"conformance-profile"},
		variants: []nativeStructureVariant{
			{id: "01-list", when: "--list", schema: func() (map[string]any, error) { return conformanceprofile.ListOutputStructure(), nil }},
			{id: "02-profile", when: "--profile <id> with --format json or without --format (defaults json)", schema: func() (map[string]any, error) { return conformanceprofile.ProfileOutputStructure(), nil }},
			{id: "03-verify", when: "--verify", schema: func() (map[string]any, error) { return conformanceprofile.VerifyOutputStructure(), nil }},
		},
	}, {
		id: "proofkit.migration-plan.input.v1.json-schema", direction: "input",
		predecessors: []string{"proofkit.migration-plan.input.v1.root-shape"}, commands: []string{"migration-plan"},
		schema: func() (map[string]any, error) { return migrationplan.InputStructure(), nil },
	}, {
		id: "proofkit.migration-plan.output.v1.json-schema", direction: "output",
		predecessors: []string{"proofkit.migration-plan.output.v1.root-shape"}, commands: []string{"migration-plan"},
		schema: func() (map[string]any, error) { return migrationplan.OutputStructure(), nil },
	}, {
		id: "proofkit.workspace-registry.input.v1.json-schema", direction: "input",
		predecessors: []string{"proofkit.workspace-registry.input.v1.root-shape"}, commands: []string{"workspace-registry"},
		schema: func() (map[string]any, error) { return workspaceregistry.InputStructure(), nil },
	}, {
		id: "proofkit.workspace-registry.output.v1.json-schema", direction: "output",
		predecessors: []string{"proofkit.workspace-registry.output.v1.root-shape"}, commands: []string{"workspace-registry"},
		schema: func() (map[string]any, error) { return workspaceregistry.OutputStructure(), nil },
	}, {
		id: "proofkit.requirement-browser-server.input.v4.json-schema", direction: "input", aggregateVersion: "4",
		predecessors: []string{"proofkit.requirement-browser-server.input.v4.root-shape"}, commands: []string{"requirement-browser-server"},
		variants: []nativeStructureVariant{
			{id: "01-coverage-compact", when: "--view coverage; compact proof", schema: func() (map[string]any, error) { return requirementbrowser.CoverageInputStructure(true) }},
			{id: "02-coverage-structured", when: "--view coverage; structured proof", schema: func() (map[string]any, error) { return requirementbrowser.CoverageInputStructure(false) }},
			{id: "03-proof-compact", when: "--view proof; compact proof", schema: func() (map[string]any, error) { return requirementbrowser.CompactProofInputStructure(), nil }},
			{id: "04-proof-structured", when: "--view proof; structured proof", schema: func() (map[string]any, error) { return requirementbrowser.StructuredProofInputStructure(), nil }},
			{id: "05-source", when: "--view source", schema: requirementbrowser.SourceInputStructure},
			{id: "06-spec-tree", when: "--view spec-tree", schema: func() (map[string]any, error) { return requirementbrowser.SpecTreeInputStructure(), nil }},
			{id: "07-workspace", when: "--view workspace", schema: requirementbrowser.WorkspaceInputStructure},
		},
	}, {
		id: "proofkit.requirement-browser-server.output.v2.json-schema", direction: "output", aggregateVersion: "2",
		predecessors: []string{"proofkit.requirement-browser-server.output.v2.root-shape"}, commands: []string{"requirement-browser-server"},
		variants: requirementBrowserOutputVariants(),
	}, {
		id: "proofkit.view.output.v2.json-schema", direction: "output", aggregateVersion: "1", semanticVersion: 2,
		predecessors: []string{"proofkit.view.output.v1.root-shape"}, commands: []string{"view"},
		variants: []nativeStructureVariant{
			{id: "01-plan", when: "without --serve", schema: func() (map[string]any, error) { return requirementbrowser.PlanOutputStructure("workspace") }},
			{id: "02-one-shot-terminal", when: "--open; --serve; --session-mode one-shot-question; state=cancelled|expired", schema: func() (map[string]any, error) { return requirementbrowser.TerminalOutputStructure(), nil }},
			{id: "03-one-shot-submitted", when: "--open; --serve; --session-mode one-shot-question; state=submitted", schema: requirementbrowser.SubmittedOutputStructure},
		},
	}, {
		id: "proofkit.capability-map-admission.input.v2.json-schema", direction: "input", semanticVersion: 2,
		predecessors: []string{"proofkit.capability-map-admission.input.v1.json-schema"}, commands: []string{"capability-map-admission"},
		schema: func() (map[string]any, error) { return capabilitymapadmission.InputStructure(), nil },
	}, {
		id: "proofkit.capability-map-admission.output.v2.json-schema", direction: "output", semanticVersion: 2,
		predecessors: []string{"proofkit.capability-map-admission.output.v1.json-schema"}, commands: []string{"capability-map-admission"},
		schema: func() (map[string]any, error) { return capabilitymapadmission.OutputStructure(), nil },
	}, {
		id: "proofkit.deployment-evidence-admission.input.v1.json-schema", direction: "input",
		predecessors: []string{"proofkit.deployment-evidence-admission.input.v1.root-shape"}, commands: []string{"deployment-evidence-admission"},
		schema: func() (map[string]any, error) { return deploymentevidenceadmission.InputStructure(), nil },
	}, {
		id: "proofkit.deployment-evidence-admission.output.v1.json-schema", direction: "output",
		predecessors: []string{"proofkit.deployment-evidence-admission.output.v1.root-shape"}, commands: []string{"deployment-evidence-admission"},
		schema: func() (map[string]any, error) { return deploymentevidenceadmission.OutputStructure(), nil },
	}, {
		id: "proofkit.repo-profile-admission.input.v2.json-schema", direction: "input", optionalInputVersion: true, semanticVersion: 2,
		predecessors: []string{"proofkit.repo-profile-admission.input.v1.json-schema"}, commands: []string{"repo-profile-admission"},
		schema: func() (map[string]any, error) { return repoprofileadmission.InputStructure(), nil },
	}, {
		id: "proofkit.repo-profile-admission.output.v1.json-schema", direction: "output",
		predecessors: []string{"proofkit.repo-profile-admission.output.v1.root-shape"}, commands: []string{"repo-profile-admission"},
		schema: func() (map[string]any, error) { return repoprofileadmission.OutputStructure(), nil },
	}, {
		id: "proofkit.spec-proof-bundle-admission.input.v2.json-schema", direction: "input", semanticVersion: 2,
		predecessors: []string{"proofkit.spec-proof-bundle-admission.input.v1.json-schema"}, commands: []string{"spec-proof-bundle-admission"},
		schema: func() (map[string]any, error) { return specproofbundleadmission.InputStructure(), nil },
	}, {
		id: "proofkit.spec-proof-bundle-admission.output.v1.json-schema", direction: "output",
		predecessors: []string{"proofkit.spec-proof-bundle-admission.output.v1.root-shape"}, commands: []string{"spec-proof-bundle-admission"},
		schema: func() (map[string]any, error) { return specproofbundleadmission.OutputStructure(), nil },
	}, {
		id: "proofkit.agent-route.input.v2.json-schema", direction: "input", semanticVersion: 2,
		predecessors: []string{"proofkit.agent-route.input.v2.root-shape"}, commands: []string{"agent-route"},
		variants: []nativeStructureVariant{
			{id: "01-direct", when: "default JSON mode", schema: func() (map[string]any, error) { return agentroute.InputStructure(), nil }},
		},
	}, {
		id: "proofkit.agent-route.output.v4.json-schema", direction: "output", aggregateVersion: "3", semanticVersion: 4,
		predecessors: []string{"proofkit.agent-route.output.v3.root-shape", "proofkit.agent-route.output.v3.json-schema"}, commands: []string{"agent-route"},
		variants: []nativeStructureVariant{
			{id: "01-agent-brief", when: "--agent-envelope=present --agent-envelope-mode=absent|brief; admitted route input", schema: func() (map[string]any, error) { return agentroute.BriefStructure(), nil }},
			{id: "02-agent-envelope-full", when: "--agent-envelope=present --agent-envelope-mode=full; admitted route input", schema: func() (map[string]any, error) { return agentroute.FullEnvelopeStructure(), nil }},
			{id: "03-invalid-input-repair", when: "--agent-envelope=present; route input or input-pointer admission failed", schema: func() (map[string]any, error) { return agentenvelope.InvalidInputStructure(), nil }},
			{id: "04-routed", when: "without --agent-envelope; known goal", schema: func() (map[string]any, error) { return agentroute.RoutedReportStructure(), nil }},
			{id: "05-unknown-goal", when: "without --agent-envelope; goal=unknown", schema: func() (map[string]any, error) { return agentroute.UnknownGoalReportStructure(), nil }},
		},
	}, {
		id: "proofkit.change-workflow-plan.input.v1.json-schema", direction: "input",
		predecessors: []string{"proofkit.change-workflow-plan.input.v1.root-shape"}, commands: []string{"change-workflow-plan"},
		variants: []nativeStructureVariant{
			{id: "01-root", when: "default JSON input", schema: func() (map[string]any, error) { return changeworkflowplan.InputStructure(), nil }},
		},
	}, {
		id: "proofkit.change-workflow-plan.output.v1.json-schema", direction: "output",
		predecessors: []string{"proofkit.change-workflow-plan.output.v1.root-shape"}, commands: []string{"change-workflow-plan"},
		variants: []nativeStructureVariant{
			{id: "01-agent-envelope", when: "--agent-envelope", schema: func() (map[string]any, error) { return changeworkflowplan.EnvelopeStructure(), nil }},
			{id: "02-next-action", when: "without --agent-envelope; outputKind=next_action; without successorStateDelta", schema: func() (map[string]any, error) { return changeworkflowplan.NextActionOutputStructure(), nil }},
			{id: "03-accept-stage", when: "without --agent-envelope; outputKind=next_action; successorStateDelta", schema: func() (map[string]any, error) { return changeworkflowplan.AcceptStageOutputStructure(), nil }},
			{id: "04-workflow-complete", when: "without --agent-envelope; outputKind=workflow_complete", schema: func() (map[string]any, error) { return changeworkflowplan.WorkflowCompleteOutputStructure(), nil }},
		},
	}, {
		id: "proofkit.native-evidence-guidance.output.v1.json-schema", direction: "output",
		predecessors: []string{"proofkit.native-evidence-guidance.output.v1.root-shape"}, commands: []string{"native-evidence-guidance"},
		schema: nativeevidenceguidance.OutputStructure,
	}, {
		id: "proofkit.adoption-workflow-plan.input.v1.json-schema", direction: "input", aggregateVersion: "1",
		predecessors: []string{"proofkit.adoption-workflow-plan.input.v1.root-shape"}, commands: []string{"adoption-workflow-plan"},
		variants: []nativeStructureVariant{
			{id: "01-contract-envelope", when: "--contract-envelope", schema: func() (map[string]any, error) { return adoptionworkflow.ContractInputStructure(), nil }},
			{id: "02-direct", when: "without --contract-envelope", schema: func() (map[string]any, error) { return adoptionworkflow.InputStructure(), nil }},
		},
	}, {
		id: "proofkit.adoption-workflow-plan.output.v2.json-schema", direction: "output", semanticVersion: 2,
		predecessors: []string{"proofkit.adoption-workflow-plan.output.v1.root-shape", "proofkit.adoption-workflow-plan.output.v1.json-schema"}, commands: []string{"adoption-workflow-plan"},
		variants: []nativeStructureVariant{
			{id: "01-agent-envelope", when: "--agent-envelope", schema: func() (map[string]any, error) { return adoptionworkflow.EnvelopeOutputStructure(), nil }},
			{id: "02-workflow-plan", when: "without --agent-envelope", schema: func() (map[string]any, error) { return adoptionworkflow.OutputStructure(), nil }},
		},
	}, {
		id: "proofkit.pilot-admission.input.v2.json-schema", direction: "input", aggregateVersion: "2",
		predecessors: []string{"proofkit.pilot-admission.input.v2.root-shape"}, commands: []string{"pilot-admission"},
		variants: []nativeStructureVariant{
			{id: "01-contract-all", when: "--contract-envelope --pilot all", schema: func() (map[string]any, error) {
				return pilotadmission.ContractInputStructure("input", "stackDiverseInput"), nil
			}},
			{id: "02-contract-first", when: "--contract-envelope --pilot first", also: []string{"--contract-envelope without --pilot (defaults first)"}, schema: func() (map[string]any, error) {
				return pilotadmission.ContractInputStructure("input"), nil
			}},
			{id: "03-contract-stack-diverse", when: "--contract-envelope --pilot stack-diverse", also: []string{"--contract-envelope --stack-diverse"}, schema: func() (map[string]any, error) {
				return pilotadmission.ContractInputStructure("stackDiverseInput"), nil
			}},
			// Stack-diverse requirements add failures only, so both selections share one admission domain.
			{id: "04-direct", when: "without --contract-envelope; --pilot first", also: []string{
				"without --contract-envelope; without --pilot (defaults first)", "without --contract-envelope; --pilot stack-diverse", "without --contract-envelope; --stack-diverse",
			}, schema: func() (map[string]any, error) { return pilotadmission.InputStructure(), nil }},
		},
	}, {
		id: "proofkit.pilot-admission.output.v1.json-schema", direction: "output", aggregateVersion: "1",
		predecessors: []string{"proofkit.pilot-admission.output.v1.root-shape"}, commands: []string{"pilot-admission"},
		variants: []nativeStructureVariant{
			{id: "01-all", when: "--contract-envelope --pilot all", array: true, schema: func() (map[string]any, error) { return pilotadmission.AllOutputStructure(), nil }},
			{id: "02-report", when: "--contract-envelope --pilot first", also: []string{
				"--contract-envelope --pilot stack-diverse", "--contract-envelope --stack-diverse", "--contract-envelope without --pilot (defaults first)", "direct input",
			}, schema: func() (map[string]any, error) { return pilotadmission.ReportStructure(), nil }},
		},
	}, {
		id: "proofkit.adoption-contract-envelope.input.v5.json-schema", direction: "input", aggregateVersion: "2", semanticVersion: 5,
		predecessors: []string{"proofkit.adoption-contract-envelope.input.v2.root-shape", "proofkit.adoption-contract-envelope.input.v3.root-shape", "proofkit.adoption-contract-envelope.input.v3.json-schema", "proofkit.adoption-contract-envelope.input.v4.json-schema"}, commands: []string{"adoption-contract-envelope"},
		variants: adoptionContractInputVariants(),
	}, {
		id: "proofkit.adoption-contract-envelope.output.v2.json-schema", direction: "output", aggregateVersion: "1", semanticVersion: 2, conditionModel: "cli_flag_conjunction_v1",
		predecessors: []string{"proofkit.adoption-contract-envelope.output.v1.root-shape", "proofkit.adoption-contract-envelope.output.v1.json-schema"}, commands: []string{"adoption-contract-envelope"},
		variants: adoptionContractOutputVariants(),
	}}
}

// Each --view value renders a distinct owner-fixed plan; serving modes emit
// one-shot packets only for the workspace view and otherwise no JSON at all.
func requirementBrowserOutputVariants() []nativeStructureVariant {
	variants := []nativeStructureVariant{}
	for _, view := range requirementbrowser.ViewChoices() {
		variants = append(variants, nativeStructureVariant{
			id: "01-plan-" + view, when: "without --serve; --view " + view,
			schema: func() (map[string]any, error) { return requirementbrowser.PlanOutputStructure(view) },
		})
	}
	return append(variants,
		nativeStructureVariant{id: "02-one-shot-terminal", when: "--open; --serve; --session-mode one-shot-question; --view workspace; state=cancelled|expired", schema: func() (map[string]any, error) { return requirementbrowser.TerminalOutputStructure(), nil }},
		nativeStructureVariant{id: "03-one-shot-submitted", when: "--open; --serve; --session-mode one-shot-question; --view workspace; state=submitted", schema: requirementbrowser.SubmittedOutputStructure},
	)
}

// Delegated admission depends on --mode, the pilot selection and each guidance
// override; --agent-envelope and --materialization-manifest select outputs only.
func adoptionContractInputVariants() []nativeStructureVariant {
	variants := []nativeStructureVariant{
		{id: "01-adoption", when: "--mode adoption", schema: func() (map[string]any, error) { return adoptioncontract.AdoptionInputStructure(), nil }},
		{id: "02-bootstrap", when: "--mode bootstrap", schema: func() (map[string]any, error) { return adoptioncontract.BootstrapInputStructure(), nil }},
	}
	for mask := range 8 {
		mode, scope, touched := mask&1 != 0, mask&2 != 0, mask&4 != 0
		variants = append(variants, nativeStructureVariant{
			id:   fmt.Sprintf("%02d-guidance-%03b", mask+3, mask),
			when: fmt.Sprintf("--mode guidance; guidance-mode override=%t, checked-scope override=%t, touched-rule-id override=%t", mode, scope, touched),
			schema: func() (map[string]any, error) {
				return adoptioncontract.GuidanceInputStructure(mode, scope, touched), nil
			},
		})
	}
	return append(variants,
		nativeStructureVariant{id: "11-pilot-all", when: "--mode pilot --pilot all", schema: func() (map[string]any, error) { return adoptioncontract.PilotInputStructure("all"), nil }},
		nativeStructureVariant{id: "12-pilot-first", when: "--mode pilot --pilot first", also: []string{"--mode pilot without --pilot (defaults first)"}, schema: func() (map[string]any, error) {
			return adoptioncontract.PilotInputStructure("first"), nil
		}},
		nativeStructureVariant{id: "13-pilot-stack-diverse", when: "--mode pilot --pilot stack-diverse", schema: func() (map[string]any, error) {
			return adoptioncontract.PilotInputStructure("stack-diverse"), nil
		}},
		nativeStructureVariant{id: "14-workflow", when: "--mode workflow", schema: func() (map[string]any, error) { return adoptioncontract.WorkflowInputStructure(), nil }},
	)
}

// The output conditions are the closed cli_flag_conjunction_v1 cases.
func adoptionContractOutputVariants() []nativeStructureVariant {
	condition := func(agent, manifest, mode, pilot string) string {
		return "--agent-envelope=" + agent + " --materialization-manifest=" + manifest + " --mode=" + mode + " --pilot=" + pilot
	}
	return []nativeStructureVariant{
		{id: "01-adoption-report", when: condition("absent", "absent", "adoption", "absent"), schema: func() (map[string]any, error) { return gradualadoption.OutputStructure(), nil }},
		{id: "02-bootstrap", when: condition("absent", "absent", "bootstrap", "absent"), schema: func() (map[string]any, error) { return gradualadoption.BootstrapOutputStructure(), nil }},
		{id: "03-bootstrap-agent", when: condition("present", "absent", "bootstrap", "absent"), schema: func() (map[string]any, error) { return adoptioncontract.AgentOutputStructure("bootstrap"), nil }},
		{id: "04-bootstrap-materialization", when: condition("absent", "present", "bootstrap", "absent"), schema: func() (map[string]any, error) {
			return gradualadoption.BootstrapMaterializationStructure(), nil
		}},
		{id: "05-guidance-agent", when: condition("present", "absent", "guidance", "absent"), schema: func() (map[string]any, error) { return adoptioncontract.AgentOutputStructure("guidance"), nil }},
		{id: "06-guidance-report", when: condition("absent", "absent", "guidance", "absent"), schema: func() (map[string]any, error) { return gradualadoption.GuidanceOutputStructure(), nil }},
		{id: "07-pilot-all", when: condition("absent", "absent", "pilot", "all"), array: true, schema: func() (map[string]any, error) { return pilotadmission.AllOutputStructure(), nil }},
		{id: "08-pilot-first", when: condition("absent", "absent", "pilot", "absent"), also: []string{condition("absent", "absent", "pilot", "first")}, schema: func() (map[string]any, error) {
			return pilotadmission.ReportStructure(), nil
		}},
		{id: "09-pilot-stack-diverse", when: condition("absent", "absent", "pilot", "stack-diverse"), schema: func() (map[string]any, error) { return pilotadmission.ReportStructure(), nil }},
		{id: "10-workflow-agent", when: condition("present", "absent", "workflow", "absent"), schema: func() (map[string]any, error) { return adoptioncontract.AgentOutputStructure("workflow"), nil }},
		{id: "11-workflow-plan", when: condition("absent", "absent", "workflow", "absent"), schema: func() (map[string]any, error) { return adoptionworkflow.OutputStructure(), nil }},
	}
}

func gradualGuidanceInputVariants() []nativeStructureVariant {
	variants := []nativeStructureVariant{{id: "01-direct", when: "without --contract-envelope or override flags", schema: func() (map[string]any, error) { return gradualadoption.GuidanceInputStructure(), nil }}}
	for mask := range 8 {
		mode, scope, touched := mask&1 != 0, mask&2 != 0, mask&4 != 0
		variants = append(variants, nativeStructureVariant{
			id:   fmt.Sprintf("%02d-contract-%03b", mask+2, mask),
			when: fmt.Sprintf("--contract-envelope; guidance-mode override=%t, checked-scope override=%t, touched-rule-id override=%t", mode, scope, touched),
			schema: func() (map[string]any, error) {
				return gradualadoption.GuidanceContractInputStructure(mode, scope, touched), nil
			},
		})
	}
	return variants
}

func (owner nativeStructure) schemaVersionField() string {
	if owner.versionField != "" {
		return owner.versionField
	}
	return "schemaVersion"
}

func (owner nativeStructure) definition() (map[string]any, error) {
	if owner.direction != "input" && owner.direction != "output" {
		return nil, fmt.Errorf("native structure has an invalid direction")
	}
	rootKind := "object"
	if owner.jsonValueInput {
		rootKind = "json_value"
	}
	variants := owner.variants
	if len(variants) == 0 {
		variants = []nativeStructureVariant{{id: "01-root", when: "default JSON mode", schema: owner.schema}}
	}
	wireVariants := make([]any, 0, len(variants))
	kinds := map[string]struct{}{}
	owners := map[string]string{}
	var conditionCases []rootShapeConditionCase
	for _, variant := range variants {
		if variant.id == "" || variant.when == "" || variant.schema == nil {
			return nil, fmt.Errorf("native structure %s has an invalid variant", owner.id)
		}
		conditions := []any{}
		for _, condition := range append([]string{variant.when}, variant.also...) {
			if condition == "" {
				return nil, fmt.Errorf("native structure %s has an invalid variant", owner.id)
			}
			if previous, duplicate := owners[condition]; duplicate {
				return nil, fmt.Errorf("native structure %s condition %q is owned by %s and %s", owner.id, condition, previous, variant.id)
			}
			owners[condition] = variant.id
			conditions = append(conditions, condition)
			if owner.conditionModel != "" {
				dimensions, err := parseCLIFlagCondition(condition)
				if err != nil {
					return nil, fmt.Errorf("native structure %s condition %q: %w", owner.id, condition, err)
				}
				conditionCases = append(conditionCases, rootShapeConditionCase{Dimensions: dimensions, Raw: condition, VariantID: variant.id})
			}
		}
		schema, err := variant.schema()
		if err != nil {
			return nil, fmt.Errorf("native structure %s: %w", owner.id, err)
		}
		kind, allowed, required := rootKind, []any{}, any([]any{})
		if variant.array {
			if owner.direction != "output" || owner.aggregateVersion == "" {
				return nil, fmt.Errorf("native structure %s array root requires an aggregate output owner", owner.id)
			}
			if err := validateNativeArrayRoot(schema); err != nil {
				return nil, fmt.Errorf("native structure %s: %w", owner.id, err)
			}
			kind = "array"
		} else {
			root, err := owner.root(schema)
			if err != nil {
				return nil, err
			}
			for _, key := range sortedKeys(root["properties"].(map[string]any)) {
				allowed = append(allowed, key)
			}
			required = root["required"]
		}
		kinds[kind] = struct{}{}
		// Root projections above read the native schema. Normalize repeated
		// dialect declarations before sharing publication subtrees.
		schema, err = schemadefs.NormalizeDialectDeclarations(schema)
		if err != nil {
			return nil, fmt.Errorf("native structure %s variant %s: %w", owner.id, variant.id, err)
		}
		published, err := schemadefs.Hoist(schema)
		if err != nil {
			return nil, fmt.Errorf("native structure %s variant %s: %w", owner.id, variant.id, err)
		}
		wireVariants = append(wireVariants, map[string]any{
			"variantId": variant.id, "when": conditions, "rootKind": kind,
			"allowedFields": allowed, "requiredFields": required, "schema": published,
		})
	}
	rootType := rootKind
	if _, object := kinds[rootKind]; !object {
		return nil, fmt.Errorf("native structure %s requires an object root variant", owner.id)
	} else if len(kinds) > 1 {
		rootType = "union"
	}
	fieldTree := map[string]any{
		"kind": "structural_json_schema",
		"nonClaims": []any{
			"Structural JSON Schema does not replace native canonicalization, semantic admission, or numeric representation checks.",
			"Structural JSON Schema does not replace direct public-CLI runtime witnesses for variant selection.",
		},
		"variants": wireVariants,
	}
	if owner.conditionModel != "" {
		if owner.conditionModel != "cli_flag_conjunction_v1" || owner.id != cliFlagConditionModelDefinitionID {
			return nil, fmt.Errorf("native structure %s condition model has no admitted native closure owner", owner.id)
		}
		if err := admitCLIFlagConditionCases(owner.id, conditionCases); err != nil {
			return nil, err
		}
		fieldTree["conditionModel"] = owner.conditionModel
	}
	record := map[string]any{
		"definitionId": owner.id, "schemaVersion": json.Number("1"),
		"rootType": rootType, "closed": true, "definitionRefs": []any{},
		"fieldTree": fieldTree,
	}
	encoded, err := canonicalJSON(record)
	if err != nil {
		return nil, err
	}
	record["canonicalDigest"] = sha256Digest(encoded)
	return record, nil
}

func (owner nativeStructure) contractID(command string, wireVersion json.Number) string {
	version := wireVersion.String()
	if owner.semanticVersion != 0 {
		version = fmt.Sprint(owner.semanticVersion)
	}
	return "proofkit." + command + "." + owner.direction + ".v" + version
}

func (owner nativeStructure) contractVersion(definition map[string]any) (json.Number, error) {
	variants, err := expandedVariants(definition)
	if err != nil {
		return "", err
	}
	if owner.jsonValueInput {
		if len(variants) != 1 {
			return "", fmt.Errorf("arbitrary JSON input requires one variant")
		}
		_, err := owner.root(variants[0].(map[string]any)["schema"].(map[string]any))
		return owner.outOfBandVersion, err
	}
	if owner.aggregateVersion != "" {
		for _, raw := range variants {
			variant := raw.(map[string]any)
			schema := variant["schema"].(map[string]any)
			if variant["rootKind"] == "array" {
				if err := validateNativeArrayRoot(schema); err != nil {
					return "", err
				}
				continue
			}
			if _, err := owner.root(schema); err != nil {
				return "", err
			}
		}
		return owner.aggregateVersion, nil
	}
	if owner.optionalInputVersion {
		var version json.Number
		for _, raw := range variants {
			root, err := owner.root(raw.(map[string]any)["schema"].(map[string]any))
			if err != nil {
				return "", err
			}
			value, err := nativeObjectVersion(root, owner.schemaVersionField(), true)
			if err != nil || (version != "" && version != value) {
				return "", fmt.Errorf("optional input versions must agree across variants")
			}
			version = value
		}
		return version, nil
	}
	if owner.outOfBandVersion != "" {
		for _, raw := range variants {
			if _, err := owner.root(raw.(map[string]any)["schema"].(map[string]any)); err != nil {
				return "", err
			}
		}
		return owner.outOfBandVersion, nil
	}
	if owner.wireVersion != "" {
		for _, raw := range variants {
			version, err := nativeSchemaVersion(raw.(map[string]any)["schema"].(map[string]any), owner.schemaVersionField())
			if err != nil {
				return "", err
			}
			if version == owner.wireVersion {
				return version, nil
			}
		}
		return "", fmt.Errorf("native structure %s has no variant with wire version %s", owner.id, owner.wireVersion)
	}
	return nativeSchemaVersion(variants[0].(map[string]any)["schema"].(map[string]any), owner.schemaVersionField())
}

func (owner nativeStructure) summary(version json.Number) []any {
	identity := owner.schemaVersionField() + "=" + version.String()
	if owner.outOfBandVersion != "" {
		identity = "contractSchemaVersion=" + version.String() + " (out-of-band; no serialized schemaVersion field)"
	}
	if owner.jsonValueInput {
		identity = "contractSchemaVersion=" + version.String() + " (out-of-band; arbitrary input members are not version headers)"
	}
	if owner.aggregateVersion != "" {
		identity = "contractSchemaVersion=" + version.String() + " (aggregate; wire headers are defined per variant)"
	}
	return []any{identity, "structural JSON Schema definition " + owner.id + "; canonicalization and semantic validity remain native admission obligations"}
}

// Human field navigation is derived separately from the machine contract digest.
func nativeInputRootSummary(id string, definition map[string]any) ([]string, error) {
	owner, ok := nativeStructureOwner(id)
	if !ok {
		return nil, nil
	}
	return owner.inputRootSummary(definition)
}

func (owner nativeStructure) inputRootSummary(definition map[string]any) ([]string, error) {
	if owner.jsonValueInput {
		if _, err := owner.contractVersion(definition); err != nil {
			return nil, err
		}
		return []string{"any JSON value; no required fields or inline version header"}, nil
	}
	variants, err := expandedVariants(definition)
	if err != nil {
		return nil, err
	}
	result := make([]string, 0, len(variants))
	for _, raw := range variants {
		variant := raw.(map[string]any)
		schema := variant["schema"].(map[string]any)
		root, err := owner.root(schema)
		if err != nil {
			return nil, err
		}
		properties := root["properties"].(map[string]any)
		fields := make([]string, 0, len(properties))
		for _, name := range sortedKeys(properties) {
			if name == owner.schemaVersionField() && owner.aggregateVersion == "" {
				continue
			}
			field, _ := properties[name].(map[string]any)
			if value, literal := field["const"]; literal && owner.aggregateVersion != "" {
				encoded, err := canonicalJSON(value)
				if err != nil {
					return nil, err
				}
				fields = append(fields, name+"="+string(encoded))
				continue
			}
			if schema["type"] == "object" {
				switch field["type"] {
				case "array":
					name += "[]"
				case "object":
					name += "{}"
				}
			}
			fields = append(fields, name)
		}
		label := "root fields"
		if len(variants) > 1 {
			label += " (" + variant["variantId"].(string) + ")"
		}
		result = append(result, label+": "+strings.Join(fields, ", "))
	}
	return result, nil
}

// Published variant schemas share repeated subtrees through $defs. Root
// navigation reads the expanded form, which equals the native owner schema.
func expandedVariants(definition map[string]any) ([]any, error) {
	variants := definition["fieldTree"].(map[string]any)["variants"].([]any)
	expanded := make([]any, len(variants))
	for index, raw := range variants {
		variant := cloneRecord(raw.(map[string]any))
		schema, ok := variant["schema"].(map[string]any)
		if !ok {
			return nil, fmt.Errorf("structural variant schema must be an object")
		}
		var err error
		if variant["schema"], err = schemadefs.Expand(schema); err != nil {
			return nil, err
		}
		expanded[index] = variant
	}
	return expanded, nil
}

func nativeSchemaVersion(schema map[string]any, versionField string) (json.Number, error) {
	root, err := nativeStructureRoot(schema, versionField)
	if err != nil {
		return "", err
	}
	return nativeObjectSchemaVersion(root, versionField)
}

func (owner nativeStructure) root(schema map[string]any) (map[string]any, error) {
	if owner.jsonValueInput {
		if owner.direction != "input" || owner.schema == nil || len(owner.variants) != 0 ||
			owner.versionField != "" || owner.wireVersion != "" || owner.aggregateVersion != "" ||
			owner.optionalInputVersion || owner.semanticVersion != 0 {
			return nil, fmt.Errorf("arbitrary JSON input requires one input schema and only an out-of-band version")
		}
		if err := validateNativeVersion(owner.outOfBandVersion); err != nil {
			return nil, err
		}
		if err := rejectUnknownKeys(schema, []string{"$schema", "description"}, "arbitrary JSON input schema"); err != nil {
			return nil, err
		}
		if schema["$schema"] != "https://json-schema.org/draft/2020-12/schema" {
			return nil, fmt.Errorf("arbitrary JSON input requires the declared dialect")
		}
		if raw, present := schema["description"]; present {
			description, ok := raw.(string)
			if !ok || strings.TrimSpace(description) == "" {
				return nil, fmt.Errorf("arbitrary JSON input description must be nonempty text when present")
			}
		}
		// This is a field-navigation summary, not an object constraint on input.
		return map[string]any{"properties": map[string]any{}, "required": []any{}}, nil
	}
	if owner.aggregateVersion != "" {
		if len(owner.variants) < 2 || owner.schema != nil || owner.versionField != "" || owner.wireVersion != "" ||
			owner.outOfBandVersion != "" || owner.optionalInputVersion {
			return nil, fmt.Errorf("aggregate contract version requires multiple variants without other version modes")
		}
		if err := validateNativeVersion(owner.aggregateVersion); err != nil {
			return nil, err
		}
		if _, sum := schema["oneOf"]; sum && schema["type"] == nil {
			return nativeAggregateSumRoot(schema)
		}
		return schema, validateNativeClosedObject(schema)
	}
	if owner.optionalInputVersion {
		if owner.direction != "input" || owner.outOfBandVersion != "" || owner.wireVersion != "" {
			return nil, fmt.Errorf("optional inline version requires an input owner without version overrides")
		}
		_, err := nativeObjectVersion(schema, owner.schemaVersionField(), true)
		return schema, err
	}
	if owner.outOfBandVersion == "" {
		return nativeStructureRoot(schema, owner.schemaVersionField())
	}
	if owner.versionField != "" || owner.wireVersion != "" || len(owner.variants) != 0 {
		return nil, fmt.Errorf("out-of-band contract version cannot select inline versions or variants")
	}
	if err := validateNativeVersion(owner.outOfBandVersion); err != nil {
		return nil, err
	}
	if err := validateNativeClosedObject(schema); err != nil {
		return nil, err
	}
	if _, exists := schema["properties"].(map[string]any)["schemaVersion"]; exists {
		return nil, fmt.Errorf("out-of-band contract version cannot coexist with a schemaVersion field")
	}
	return schema, nil
}

// A structural sum retains its full schema. Only its common root summary is
// projected; branches with different roots or wire versions need separate owners.
func nativeStructureRoot(schema map[string]any, versionField string) (map[string]any, error) {
	if schema["type"] == "object" {
		if _, err := nativeObjectSchemaVersion(schema, versionField); err != nil {
			return nil, err
		}
		return schema, nil
	}
	for key := range schema {
		if key != "$schema" && key != "oneOf" {
			return nil, fmt.Errorf("native structure requires a closed object projection or object alternatives")
		}
	}
	alternatives, ok := schema["oneOf"].([]any)
	if !ok || len(alternatives) < 2 {
		return nil, fmt.Errorf("native structure requires at least two closed object alternatives")
	}
	var root map[string]any
	var version json.Number
	for _, raw := range alternatives {
		branch, ok := raw.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("native structure alternative must be an object schema")
		}
		nextVersion, err := nativeObjectSchemaVersion(branch, versionField)
		if err != nil {
			return nil, err
		}
		if root == nil {
			root, version = branch, nextVersion
			continue
		}
		if nextVersion != version || !reflect.DeepEqual(root["required"], branch["required"]) ||
			!slices.Equal(sortedKeys(root["properties"].(map[string]any)), sortedKeys(branch["properties"].(map[string]any))) {
			return nil, fmt.Errorf("native structure alternatives must share root fields and schemaVersion")
		}
	}
	return root, nil
}

// Aggregate variants own their wire headers, so an exclusive sum needs only one
// shared closed root projection, not a common inline version.
func nativeAggregateSumRoot(schema map[string]any) (map[string]any, error) {
	if err := rejectUnknownKeys(schema, []string{"$schema", "oneOf"}, "native aggregate sum"); err != nil {
		return nil, err
	}
	alternatives, ok := schema["oneOf"].([]any)
	if !ok || len(alternatives) < 2 {
		return nil, fmt.Errorf("native aggregate sum requires at least two closed object alternatives")
	}
	var root map[string]any
	for _, raw := range alternatives {
		branch, ok := raw.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("native aggregate sum alternative must be an object schema")
		}
		if err := validateNativeClosedObject(branch); err != nil {
			return nil, err
		}
		if root == nil {
			root = branch
			continue
		}
		if !reflect.DeepEqual(root["required"], branch["required"]) ||
			!slices.Equal(sortedKeys(root["properties"].(map[string]any)), sortedKeys(branch["properties"].(map[string]any))) {
			return nil, fmt.Errorf("native aggregate sum alternatives must share root fields")
		}
	}
	return root, nil
}

// An array root is closed by its item declaration; it has no root fields.
func validateNativeArrayRoot(schema map[string]any) error {
	items, declared := schema["items"]
	if _, object := items.(map[string]any); schema["type"] != "array" || !declared || (items != false && !object) {
		return fmt.Errorf("native array root requires a declared item domain")
	}
	if items == false {
		if _, ok := schema["prefixItems"].([]any); !ok {
			return fmt.Errorf("native closed tuple root requires prefixItems")
		}
	}
	return nil
}

func nativeObjectSchemaVersion(schema map[string]any, versionField string) (json.Number, error) {
	return nativeObjectVersion(schema, versionField, false)
}

func nativeObjectVersion(schema map[string]any, versionField string, optional bool) (json.Number, error) {
	if err := validateNativeClosedObject(schema); err != nil {
		return "", err
	}
	properties, _ := schema["properties"].(map[string]any)
	field, _ := properties[versionField].(map[string]any)
	version, ok := field["const"].(json.Number)
	required, _ := schema["required"].([]any)
	if !ok || field["type"] != "integer" || (!optional && !slices.Contains(required, any(versionField))) {
		return "", fmt.Errorf("native structure requires a required literal integer %s", versionField)
	}
	if err := validateNativeVersion(version); err != nil {
		return "", err
	}
	return version, nil
}

func validateNativeClosedObject(schema map[string]any) error {
	if _, ok := schema["properties"].(map[string]any); !ok || schema["type"] != "object" || schema["additionalProperties"] != false {
		return fmt.Errorf("native structure requires a closed object projection")
	}
	return nil
}

func validateNativeVersion(version json.Number) error {
	number, err := version.Int64()
	if err != nil || number < 1 || version.String() != fmt.Sprint(number) {
		return fmt.Errorf("native structure schemaVersion must be a positive canonical integer")
	}
	return nil
}

func admitNativeStructureDefinition(id string, record map[string]any) error {
	owner, ok := nativeStructureOwner(id)
	if !ok {
		return fmt.Errorf("contract definition %s has no registered native structural owner", id)
	}
	expected, err := owner.definition()
	if err != nil {
		return err
	}
	actualBytes, err := canonicalJSON(record)
	if err != nil {
		return err
	}
	expectedBytes, err := canonicalJSON(expected)
	if err != nil {
		return err
	}
	if !bytes.Equal(actualBytes, expectedBytes) {
		return fmt.Errorf("contract definition %s differs from its native structural owner; use --refresh-structures", id)
	}
	return nil
}

func nativeStructureOwner(id string) (nativeStructure, bool) {
	for _, owner := range nativeStructures() {
		if owner.id == id {
			return owner, true
		}
	}
	return nativeStructure{}, false
}

func admitNativeStructureConsumers(contract map[string]any, definitions map[string]definitionRecord) error {
	commands, ok := contract["commands"].([]any)
	if !ok {
		return fmt.Errorf("CLI contract commands must be an array")
	}
	for _, owner := range nativeStructures() {
		seen := map[string]bool{}
		for _, raw := range commands {
			command, ok := raw.(map[string]any)
			if !ok {
				return fmt.Errorf("CLI contract command must be an object")
			}
			name, _ := command["command"].(string)
			for _, direction := range []string{"input", "output"} {
				binding, _ := command[direction+"Contract"].(map[string]any)
				isConsumer := direction == owner.direction && slices.Contains(owner.commands, name)
				usesOwner := binding["rootDefinitionRef"] == owner.id
				if isConsumer != usesOwner {
					return fmt.Errorf("%s %s contract violates native structure consumer ownership", name, direction)
				}
				if isConsumer {
					definition, exists := definitions[owner.id]
					if !exists || definition.Content == nil {
						return fmt.Errorf("%s %s contract lacks its native structural owner", name, direction)
					}
					wireVersion, err := owner.contractVersion(definition.Content)
					if err != nil {
						return err
					}
					if binding["schemaVersion"] != wireVersion || binding["contractId"] != owner.contractID(name, wireVersion) {
						return fmt.Errorf("%s %s contract violates native semantic contract identity", name, direction)
					}
					seen[name] = true
				}
			}
		}
		_, defined := definitions[owner.id]
		if defined != (len(seen) > 0) || (len(seen) != 0 && len(seen) != len(owner.commands)) {
			return fmt.Errorf("native structure %s must have its complete consumer set", owner.id)
		}
		for _, predecessor := range owner.predecessors {
			if _, old := definitions[predecessor]; old {
				return fmt.Errorf("obsolete native structure %s remains", predecessor)
			}
		}
	}
	return nil
}
