package requirementcontext

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/research-engineering/agentic-proofkit/internal/command/requirementbinding"
	"github.com/research-engineering/agentic-proofkit/internal/command/requirementcoverageview"
	"github.com/research-engineering/agentic-proofkit/internal/command/requirementsourceadmission"
	"github.com/research-engineering/agentic-proofkit/internal/command/requirementspectree"
	"github.com/research-engineering/agentic-proofkit/internal/kernel/admit"
	"github.com/research-engineering/agentic-proofkit/internal/kernel/digest"
	"github.com/research-engineering/agentic-proofkit/internal/kernel/stablejson"
)

const (
	ContextKind           = "proofkit.requirement-context"
	SnapshotSchemaVersion = 4
	maxSnapshotBytes      = 8 << 20
)

var boundaryNonClaims = []string{
	"Requirement context is a derived projection and is not requirement, proof, coverage, merge, release, rollout, or readiness authority.",
	"Requirement context does not execute native witnesses or prove source freshness after composition.",
	"Expected-digest coverage records caller-supplied expected/current equality only and does not authenticate a producer, baseline, checkout, or freshness.",
}

type Source struct {
	CurrentDigest  string
	ExpectedDigest string
	Kind           string
	NodeID         string
	Path           string
	SourceRef      string
	SourceRole     string
}

type Snapshot struct {
	CatalogID              string
	Coverage               map[string]any
	ExpectedDigestCoverage string
	ProofBinding           *requirementbinding.Input
	Projections            map[string]any
	RequirementSources     []requirementsourceadmission.Source
	SnapshotID             string
	Sources                []Source
	Tree                   requirementspectree.Tree
	projectOrigin          *projectOrigin
}

func SnapshotValue(snapshot Snapshot) map[string]any {
	sources := make([]any, 0, len(snapshot.Sources))
	for _, source := range snapshot.Sources {
		record := map[string]any{
			"currentDigest": source.CurrentDigest,
			"kind":          source.Kind,
			"path":          source.Path,
			"sourceRef":     source.SourceRef,
		}
		if source.ExpectedDigest != "" {
			record["expectedDigest"] = source.ExpectedDigest
		}
		if source.NodeID != "" {
			record["nodeId"] = source.NodeID
		}
		if source.SourceRole != "" {
			record["sourceRole"] = source.SourceRole
		}
		sources = append(sources, record)
	}
	value := map[string]any{
		"catalogId":              snapshot.CatalogID,
		"contextKind":            ContextKind,
		"expectedDigestCoverage": snapshot.ExpectedDigestCoverage,
		"nonClaims":              admit.StringSliceToAny(boundaryNonClaims),
		"projections":            snapshot.Projections,
		"schemaVersion":          json.Number(fmt.Sprint(SnapshotSchemaVersion)),
		"snapshotId":             snapshot.SnapshotID,
		"sources":                sources,
	}
	if snapshot.projectOrigin != nil {
		value["projectOrigin"] = snapshot.projectOrigin.value()
	}
	return value
}

func AdmitSnapshot(raw any) (Snapshot, error) {
	record, ok := raw.(map[string]any)
	if !ok {
		return Snapshot{}, fmt.Errorf("requirement context must be an object")
	}
	if !admit.JSONNumberEquals(record["schemaVersion"], SnapshotSchemaVersion) {
		return Snapshot{}, fmt.Errorf("requirement context schemaVersion must be 4")
	}
	if _, present := record["projectOrigin"]; present {
		return admitProjectSnapshot(record)
	}
	return admitCatalogSnapshot(record)
}

func admitCatalogSnapshot(record map[string]any) (Snapshot, error) {
	if err := admit.KnownKeys(record, []string{"catalogId", "contextKind", "expectedDigestCoverage", "nonClaims", "projections", "schemaVersion", "snapshotId", "sources"}, "requirement context"); err != nil {
		return Snapshot{}, err
	}
	if record["contextKind"] != ContextKind {
		return Snapshot{}, fmt.Errorf("requirement context identity is invalid")
	}
	coverage, err := admit.Enum(record["expectedDigestCoverage"], map[string]struct{}{"all": {}, "none": {}, "partial": {}}, "requirement context expectedDigestCoverage")
	if err != nil {
		return Snapshot{}, err
	}
	snapshot, err := admitSnapshotRecord(record, boundaryNonClaims)
	if err != nil {
		return Snapshot{}, err
	}
	if coverage != expectedDigestCoverage(snapshot.Sources) {
		return Snapshot{}, fmt.Errorf("requirement context expectedDigestCoverage does not match admitted sources")
	}
	snapshot.ExpectedDigestCoverage = coverage
	return validateSnapshotSize(snapshot)
}

func admitSnapshotRecord(record map[string]any, expectedNonClaims []string) (Snapshot, error) {
	catalogID, err := admit.RuleID(record["catalogId"], "requirement context catalogId")
	if err != nil {
		return Snapshot{}, err
	}
	snapshotID, err := admitDigestRef(record["snapshotId"], "requirement context snapshotId")
	if err != nil {
		return Snapshot{}, err
	}
	projections, ok := record["projections"].(map[string]any)
	if !ok {
		return Snapshot{}, fmt.Errorf("requirement context projections must be an object")
	}
	if err := admit.KnownKeys(projections, []string{"coverage", "proofBinding", "requirementSources", "specTree"}, "requirement context projections"); err != nil {
		return Snapshot{}, err
	}
	tree, requirementSources, proofBinding, coverage, canonicalProjections, err := admitSnapshotProjections(projections)
	if err != nil {
		return Snapshot{}, err
	}
	sources, err := admitSources(record["sources"])
	if err != nil {
		return Snapshot{}, err
	}
	if err := validateProjectionSources(tree, requirementSources, proofBinding, coverage, sources); err != nil {
		return Snapshot{}, err
	}
	if err := admitExactNonClaims(record["nonClaims"], expectedNonClaims); err != nil {
		return Snapshot{}, err
	}
	identityValue := map[string]any{"catalogId": catalogID, "projections": canonicalProjections, "sources": sourceIdentityValues(sources)}
	encoded, err := stablejson.Marshal(identityValue)
	if err != nil {
		return Snapshot{}, err
	}
	if digest.SHA256TextRef(string(encoded)) != snapshotID {
		return Snapshot{}, fmt.Errorf("requirement context snapshotId does not match admitted content")
	}
	snapshot := Snapshot{
		CatalogID:          catalogID,
		Coverage:           coverage,
		ProofBinding:       proofBinding,
		Projections:        canonicalProjections,
		RequirementSources: requirementSources,
		SnapshotID:         snapshotID,
		Sources:            sources,
		Tree:               tree,
	}
	return snapshot, nil
}

func validateSnapshotSize(snapshot Snapshot) (Snapshot, error) {
	return validateSnapshotSizeLimit(snapshot, maxSnapshotBytes)
}

func validateSnapshotSizeLimit(snapshot Snapshot, limit int) (Snapshot, error) {
	value := SnapshotValue(snapshot)
	shape := catalogSnapshotShape
	if snapshot.projectOrigin != nil {
		shape = projectSnapshotShape
	}
	if err := shape.CheckGenerated(value, "requirement context"); err != nil {
		return Snapshot{}, err
	}
	fullValue, err := stablejson.Marshal(value)
	if err != nil {
		return Snapshot{}, err
	}
	if len(fullValue) > limit {
		return Snapshot{}, fmt.Errorf("requirement context snapshot exceeds byte limit")
	}
	return snapshot, nil
}

func validateProjectionSources(tree requirementspectree.Tree, requirementSources []requirementsourceadmission.Source, proofBinding *requirementbinding.Input, coverage map[string]any, sources []Source) error {
	expected := map[string]string{"spec_tree": "spec_tree:" + tree.TreeID}
	requirementNodes := map[string]map[string]struct{}{}
	for _, node := range tree.Nodes {
		for _, ref := range node.SourceRefs {
			if ref.SourceRole != "requirements" || ref.SourceID == "" {
				continue
			}
			if requirementNodes[ref.SourceID] == nil {
				requirementNodes[ref.SourceID] = map[string]struct{}{}
			}
			requirementNodes[ref.SourceID][node.NodeID] = struct{}{}
		}
	}
	for _, source := range requirementSources {
		expected["requirement_source:"+source.SourceID()] = source.SourceID()
	}
	if len(requirementNodes) != len(requirementSources) {
		return fmt.Errorf("requirement context specification tree requirement refs do not match requirement projections")
	}
	if proofBinding != nil {
		expected["proof_binding"] = "proof_binding:" + proofBinding.BindingID
	}
	if coverage != nil {
		viewInputID, err := admit.RuleID(coverage["viewInputId"], "requirement context coverage viewInputId")
		if err != nil {
			return err
		}
		expected["coverage"] = "coverage:" + viewInputID
	}
	seen := map[string]struct{}{}
	for _, source := range sources {
		key := source.Kind
		if source.Kind == "requirement_source" {
			key += ":" + source.SourceRef
			if _, ok := requirementNodes[source.SourceRef][source.NodeID]; !ok || source.SourceRole != "requirements" {
				return fmt.Errorf("requirement context requirement source node does not match the specification tree")
			}
		}
		ref, ok := expected[key]
		if !ok || ref != source.SourceRef {
			return fmt.Errorf("requirement context source inventory does not match projections")
		}
		if _, duplicate := seen[key]; duplicate {
			return fmt.Errorf("requirement context source inventory contains duplicate projection owners")
		}
		seen[key] = struct{}{}
	}
	if len(seen) != len(expected) {
		return fmt.Errorf("requirement context source inventory does not match requirement projections")
	}
	knownRequirements := map[string]struct{}{}
	for _, source := range requirementSources {
		if _, ok := requirementNodes[source.SourceID()]; !ok {
			return fmt.Errorf("requirement context requirement projection is not referenced by the specification tree")
		}
		for _, requirement := range source.Requirements() {
			knownRequirements[requirement.RequirementID] = struct{}{}
		}
	}
	if proofBinding != nil {
		links := make([]requirementsourceadmission.ScenarioLink, 0, len(proofBinding.Bindings))
		for _, binding := range proofBinding.Bindings {
			links = append(links, requirementsourceadmission.ScenarioLink{RequirementID: binding.RequirementID, ScenarioID: binding.ScenarioID})
		}
		if err := requirementsourceadmission.AdmitScenarioLinks(requirementSources, links); err != nil {
			return err
		}
		bindingLinks := make([]requirementsourceadmission.BindingRequirementLink, 0, len(proofBinding.Requirements))
		for _, requirement := range proofBinding.Requirements {
			bindingLinks = append(bindingLinks, requirementsourceadmission.BindingRequirementLink{
				RequirementID: requirement.RequirementID, OwnerID: requirement.OwnerID,
				ClaimLevel: requirement.ClaimLevel, SpecPath: requirement.SpecPath,
			})
		}
		if err := requirementsourceadmission.AdmitBindingRequirementLinks(requirementSources, bindingLinks); err != nil {
			return fmt.Errorf("requirement context proof binding: %w", err)
		}
		for _, binding := range proofBinding.Bindings {
			if _, ok := knownRequirements[binding.RequirementID]; !ok {
				return fmt.Errorf("requirement context proof binding references a requirement outside the context")
			}
		}
	}
	if coverage != nil {
		var coverageSource *requirementsourceadmission.Source
		for index := range requirementSources {
			if requirementSources[index].SourceID() == coverage["sourceId"] {
				coverageSource = &requirementSources[index]
				break
			}
		}
		if coverageSource == nil {
			if len(coverage["requirementCoverage"].([]any)) != 0 {
				return fmt.Errorf("requirement context coverage source is outside the context")
			}
		} else {
			if err := requirementcoverageview.AdmitSourceLink(coverage, *coverageSource); err != nil {
				return err
			}
		}
		for _, raw := range coverage["requirementCoverage"].([]any) {
			if _, ok := knownRequirements[raw.(map[string]any)["requirementId"].(string)]; !ok {
				return fmt.Errorf("requirement context coverage references a requirement outside the context")
			}
		}
	}
	return nil
}

func admitSnapshotProjections(projections map[string]any) (requirementspectree.Tree, []requirementsourceadmission.Source, *requirementbinding.Input, map[string]any, map[string]any, error) {
	treeResult, err := requirementspectree.Evaluate(projections["specTree"])
	if err != nil || treeResult.ExitCode != 0 {
		return requirementspectree.Tree{}, nil, nil, nil, nil, fmt.Errorf("requirement context spec tree projection is invalid")
	}
	rawSources, ok := projections["requirementSources"].([]any)
	if !ok || len(rawSources) == 0 {
		return requirementspectree.Tree{}, nil, nil, nil, nil, fmt.Errorf("requirement context requirementSources must be a non-empty array")
	}
	seen := map[string]struct{}{}
	seenRequirements := map[string]struct{}{}
	requirementSources := make([]requirementsourceadmission.Source, 0, len(rawSources))
	for _, rawSource := range rawSources {
		result, err := requirementsourceadmission.Evaluate(rawSource)
		if err != nil {
			return requirementspectree.Tree{}, nil, nil, nil, nil, fmt.Errorf("requirement context requirement source projection is invalid: %w", err)
		}
		if result.ExitCode != 0 {
			return requirementspectree.Tree{}, nil, nil, nil, nil, fmt.Errorf("requirement context requirement source projection failed admission")
		}
		if _, exists := seen[result.Source.SourceID()]; exists {
			return requirementspectree.Tree{}, nil, nil, nil, nil, fmt.Errorf("requirement context requirement source ids must be unique")
		}
		seen[result.Source.SourceID()] = struct{}{}
		for _, requirement := range result.Source.Requirements() {
			if _, duplicate := seenRequirements[requirement.RequirementID]; duplicate {
				return requirementspectree.Tree{}, nil, nil, nil, nil, fmt.Errorf("requirement context requirement ids must be unique across sources")
			}
			seenRequirements[requirement.RequirementID] = struct{}{}
		}
		requirementSources = append(requirementSources, result.Source)
	}
	sort.Slice(requirementSources, func(left, right int) bool {
		return requirementSources[left].SourceID() < requirementSources[right].SourceID()
	})
	var proofBinding *requirementbinding.Input
	if rawProof, ok := projections["proofBinding"]; ok {
		result, err := requirementbinding.Build(rawProof)
		if err != nil || result.Record.State != "passed" {
			return requirementspectree.Tree{}, nil, nil, nil, nil, fmt.Errorf("requirement context proof binding projection is invalid")
		}
		proofBinding = &result.Input
	}
	var coverage map[string]any
	if rawCoverage, ok := projections["coverage"]; ok {
		coverage, err = requirementcoverageview.AdmitOutput(rawCoverage)
		if err != nil {
			return requirementspectree.Tree{}, nil, nil, nil, nil, fmt.Errorf("requirement context coverage projection is invalid: %w", err)
		}
	}
	sourceValues, err := requirementSourceValues(requirementSources)
	if err != nil {
		return requirementspectree.Tree{}, nil, nil, nil, nil, err
	}
	canonical := map[string]any{
		"requirementSources": sourceValues,
		"specTree":           requirementspectree.TreeValue(treeResult.Tree),
	}
	if proofBinding != nil {
		canonical["proofBinding"] = requirementbinding.InputValue(*proofBinding)
	}
	if coverage != nil {
		canonical["coverage"] = coverage
	}
	return treeResult.Tree, requirementSources, proofBinding, coverage, canonical, nil
}

func requirementSourceValues(sources []requirementsourceadmission.Source) ([]any, error) {
	values := make([]any, 0, len(sources))
	for _, source := range sources {
		value, err := requirementsourceadmission.SourceValue(source)
		if err != nil {
			return nil, err
		}
		values = append(values, value)
	}
	return values, nil
}

func admitExactNonClaims(raw any, expectedNonClaims []string) error {
	values, ok := raw.([]any)
	if !ok || len(values) != len(expectedNonClaims) {
		return fmt.Errorf("requirement context nonClaims must equal the command-owned boundary")
	}
	for index, expected := range expectedNonClaims {
		if values[index] != expected {
			return fmt.Errorf("requirement context nonClaims must equal the command-owned boundary")
		}
	}
	return nil
}

func admitSources(raw any) ([]Source, error) {
	return admitSourceInventory(raw, false)
}

func admitSourceInventory(raw any, fromProject bool) ([]Source, error) {
	values, ok := raw.([]any)
	if !ok || len(values) == 0 {
		return nil, fmt.Errorf("requirement context sources must be a non-empty array")
	}
	result := make([]Source, 0, len(values))
	seenPaths := map[string]struct{}{}
	seenRefs := map[[2]string]struct{}{}
	kinds := map[string]struct{}{"coverage": {}, "proof_binding": {}, "requirement_source": {}, "spec_tree": {}}
	if fromProject {
		kinds = map[string]struct{}{"project_manifest": {}, "test_inventory": {}, "proof_binding": {}, "requirement_source": {}}
	}
	for index, value := range values {
		record, ok := value.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("requirement context sources[%d] must be an object", index)
		}
		if err := admit.KnownKeys(record, []string{"currentDigest", "expectedDigest", "kind", "nodeId", "path", "sourceRef", "sourceRole"}, "requirement context source"); err != nil {
			return nil, err
		}
		path, err := admit.RepoRelativePath(record["path"], "requirement context source path")
		if err != nil {
			return nil, err
		}
		if _, exists := seenPaths[path]; exists {
			return nil, fmt.Errorf("requirement context source paths must be unique")
		}
		seenPaths[path] = struct{}{}
		currentDigest, err := admitDigestRef(record["currentDigest"], "requirement context source currentDigest")
		if err != nil {
			return nil, err
		}
		expectedDigest := ""
		if record["expectedDigest"] != nil {
			expectedDigest, err = admitDigestRef(record["expectedDigest"], "requirement context source expectedDigest")
			if err != nil {
				return nil, err
			}
		}
		kind, err := admit.Enum(record["kind"], kinds, "requirement context source kind")
		if err != nil {
			return nil, err
		}
		// For non-requirement catalog entries the kind is a separate
		// coordinate. Only the original ID consumes the RuleID budget.
		sourceRef, _ := record["sourceRef"].(string)
		id := sourceRef
		if !fromProject && kind != "requirement_source" {
			var found bool
			id, found = strings.CutPrefix(sourceRef, kind+":")
			if !found {
				return nil, fmt.Errorf("requirement context source sourceRef must include its kind prefix")
			}
		}
		if _, err := admit.RuleID(id, "requirement context source sourceRef"); err != nil {
			return nil, err
		}
		key := [2]string{"", sourceRef}
		if fromProject {
			key[0] = kind
		}
		if _, exists := seenRefs[key]; exists {
			return nil, fmt.Errorf("requirement context source refs must be unique")
		}
		seenRefs[key] = struct{}{}
		if expectedDigest != "" && expectedDigest != currentDigest {
			return nil, fmt.Errorf("requirement context source expectedDigest must equal currentDigest")
		}
		nodeID := ""
		sourceRole := ""
		if kind == "requirement_source" {
			nodeID, err = admit.RuleID(record["nodeId"], "requirement context source nodeId")
			if err != nil {
				return nil, err
			}
			sourceRole, err = admit.Enum(record["sourceRole"], map[string]struct{}{"requirements": {}}, "requirement context source sourceRole")
			if err != nil {
				return nil, err
			}
		} else if record["nodeId"] != nil || record["sourceRole"] != nil {
			return nil, fmt.Errorf("requirement context non-requirement sources must not declare nodeId or sourceRole")
		}
		result = append(result, Source{CurrentDigest: currentDigest, ExpectedDigest: expectedDigest, Kind: kind, NodeID: nodeID, Path: path, SourceRef: sourceRef, SourceRole: sourceRole})
	}
	sortSourceInventory(result, fromProject)
	return result, nil
}

func sortSourceInventory(values []Source, fromProject bool) {
	sort.Slice(values, func(left, right int) bool {
		if fromProject && values[left].Kind != values[right].Kind {
			return values[left].Kind < values[right].Kind
		}
		return values[left].SourceRef < values[right].SourceRef
	})
}

func admitDigestRef(raw any, context string) (string, error) {
	value, err := admit.SHA256Ref(raw, context)
	if err != nil {
		return "", err
	}
	if raw != value {
		return "", fmt.Errorf("%s must be a canonical sha256 digest reference", context)
	}
	return value, nil
}
