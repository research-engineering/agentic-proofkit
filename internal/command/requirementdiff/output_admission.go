package requirementdiff

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"strings"

	"github.com/research-engineering/agentic-proofkit/internal/kernel/admission"
	"github.com/research-engineering/agentic-proofkit/internal/kernel/admit"
	"github.com/research-engineering/agentic-proofkit/internal/kernel/digest"
	"github.com/research-engineering/agentic-proofkit/internal/kernel/scenarioidentity"
	"github.com/research-engineering/agentic-proofkit/internal/kernel/secretjson"
	"github.com/research-engineering/agentic-proofkit/internal/kernel/stablejson"
)

var entityKinds = map[string]struct{}{"requirement": {}, "scenario": {}}

var changeClasses = map[string]struct{}{
	"entity_added": {}, "entity_removed": {}, "lifecycle_transition": {},
	"opaque_value_changed": {}, "reference_changed": {}, "scalar_changed": {},
	"sequence_changed": {}, "set_membership_changed": {}, "tree_parent_changed": {},
}

func AdmitOutput(raw any, currentSnapshotID string) (map[string]any, error) {
	record, ok := raw.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("requirement semantic diff output must be an object")
	}
	if err := admit.KnownKeys(record, []string{"baseExpectedDigestCoverage", "baseSnapshotId", "changeCount", "changes", "currentExpectedDigestCoverage", "currentSnapshotId", "diffId", "diffKind", "nonClaims", "schemaVersion"}, "requirement semantic diff output"); err != nil {
		return nil, err
	}
	if !admit.JSONNumberEquals(record["schemaVersion"], outputSchemaVersion) {
		return nil, fmt.Errorf("requirement semantic diff output schemaVersion must be %d", outputSchemaVersion)
	}
	if record["diffKind"] != "proofkit.requirement-semantic-diff" || record["currentSnapshotId"] != currentSnapshotID {
		return nil, fmt.Errorf("requirement semantic diff output identity is invalid")
	}
	for _, key := range []string{"baseExpectedDigestCoverage", "currentExpectedDigestCoverage"} {
		if _, err := admit.Enum(record[key], map[string]struct{}{"all": {}, "none": {}, "partial": {}}, "requirement semantic diff output "+key); err != nil {
			return nil, err
		}
	}
	return admitOutputRecord(record)
}

func admitOutputRecord(record map[string]any) (map[string]any, error) {
	if _, err := admit.RuleID(record["diffId"], "requirement semantic diff output diffId"); err != nil {
		return nil, err
	}
	for _, key := range []string{"baseSnapshotId", "currentSnapshotId"} {
		if _, err := digestRef(record[key], "requirement semantic diff output "+key); err != nil {
			return nil, err
		}
	}
	changes, ok := record["changes"].([]any)
	if !ok || !countEquals(record["changeCount"], len(changes)) {
		return nil, fmt.Errorf("requirement semantic diff changeCount must match changes")
	}
	seen := map[string]struct{}{}
	var previousOrder *changeOrderKey
	for index, rawChange := range changes {
		change, ok := rawChange.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("requirement semantic diff changes[%d] must be an object", index)
		}
		if err := admit.KnownKeys(change, []string{"after", "baseSourceDigest", "before", "changeClass", "changeId", "currentSourceDigest", "entityId", "entityKind", "jsonPointer"}, "requirement semantic diff change"); err != nil {
			return nil, err
		}
		changeID, err := digestRef(change["changeId"], "requirement semantic diff changeId")
		if err != nil {
			return nil, err
		}
		if _, exists := seen[changeID]; exists {
			return nil, fmt.Errorf("requirement semantic diff change ids must be unique")
		}
		seen[changeID] = struct{}{}
		changeClass, err := admit.Enum(change["changeClass"], changeClasses, "requirement semantic diff changeClass")
		if err != nil {
			return nil, err
		}
		entityKind, err := admit.Enum(change["entityKind"], entityKinds, "requirement semantic diff entityKind")
		if err != nil {
			return nil, err
		}
		entityID, err := admitEntityID(entityKind, change["entityId"])
		if err != nil {
			return nil, err
		}
		pointer, err := admit.NonEmptyText(change["jsonPointer"], "requirement semantic diff jsonPointer")
		if err != nil || !pointerTargetsEntity(pointer, entityKind, entityID) {
			return nil, fmt.Errorf("requirement semantic diff jsonPointer must target its entity")
		}
		order := changeOrderKey{EntityKind: entityKind, EntityID: entityID, JSONPointer: pointer, ChangeClass: changeClass, ChangeID: changeID}
		if previousOrder != nil && !changeOrderLess(*previousOrder, order) {
			return nil, fmt.Errorf("requirement semantic diff changes must use canonical semantic order")
		}
		previousOrder = &order
		identity := map[string]any{"after": change["after"], "baseSnapshotId": record["baseSnapshotId"], "baseSourceDigest": change["baseSourceDigest"], "before": change["before"], "changeClass": changeClass, "currentSnapshotId": record["currentSnapshotId"], "currentSourceDigest": change["currentSourceDigest"], "entityId": entityID, "entityKind": entityKind, "jsonPointer": pointer}
		encodedIdentity, err := stablejson.Marshal(identity)
		if err != nil || digest.SHA256TextRef(string(encodedIdentity)) != changeID {
			return nil, fmt.Errorf("requirement semantic diff changeId does not match change identity")
		}
		if err := admitOptionalDigest(change["baseSourceDigest"], "requirement semantic diff baseSourceDigest"); err != nil {
			return nil, err
		}
		if err := admitOptionalDigest(change["currentSourceDigest"], "requirement semantic diff currentSourceDigest"); err != nil {
			return nil, err
		}
		if changeClass == "entity_added" && change["before"] != nil {
			return nil, fmt.Errorf("added requirement semantic diff change must not have a before value")
		}
		if changeClass == "entity_removed" && change["after"] != nil {
			return nil, fmt.Errorf("removed requirement semantic diff change must not have an after value")
		}
	}
	if err := diffOutputShape.CheckGenerated(record, "requirement semantic diff output"); err != nil {
		return nil, err
	}
	scan := maps.Clone(record)
	textChanges := make([]any, len(changes))
	for i, raw := range changes {
		change, err := changeForTextScan(raw.(map[string]any))
		if err != nil {
			return nil, err
		}
		textChanges[i] = change
	}
	scan["changes"] = textChanges
	findings, err := secretjson.Scan(scan, "semantic_diff")
	if err != nil {
		return nil, err
	}
	if len(findings) > 0 {
		return nil, fmt.Errorf("requirement semantic diff output contains secret-shaped data")
	}
	if err := exactNonClaims(record["nonClaims"]); err != nil {
		return nil, err
	}
	return canonicalCopy(record)
}

// Only exact requirement coordinates carry filesystem paths. Check these
// with the source path policy and leave every other value in the text scan.
// Copy only the objects on the affected branches; the wire record stays intact.
func changeForTextScan(change map[string]any) (map[string]any, error) {
	if change["entityKind"] != "requirement" {
		return change, nil
	}
	root := requirementPointer(change["entityId"].(string))
	pointer := change["jsonPointer"].(string)
	class := change["changeClass"].(string)
	whole := pointer == root && (class == "entity_added" || class == "entity_removed")
	bindings := pointer == root+"/proofBindingRefs" && class == "set_membership_changed"
	lifecycle := pointer == root+"/lifecycle" && class == "lifecycle_transition"
	deferral := pointer == root+"/deferral" && class == "opaque_value_changed"
	if !whole && !bindings && !lifecycle && !deferral {
		return change, nil
	}
	scan := maps.Clone(change)
	for _, side := range []string{"before", "after"} {
		if change[side] == nil && (whole || deferral) {
			continue
		}
		if bindings {
			if err := omitValidatedPaths(scan, side); err != nil {
				return nil, err
			}
			continue
		}
		value, ok := change[side].(map[string]any)
		if !ok {
			return nil, fmt.Errorf("requirement semantic diff expected a requirement record or field")
		}
		projection := maps.Clone(value)
		scan[side] = projection
		if !whole {
			if err := omitValidatedPaths(projection, "evidenceRefs"); err != nil {
				return nil, err
			}
			continue
		}
		if err := omitValidatedPaths(projection, "proofBindingRefs"); err != nil {
			return nil, err
		}
		for _, field := range []string{"lifecycle", "deferral"} {
			if nested, ok := value[field].(map[string]any); ok {
				part := maps.Clone(nested)
				if err := omitValidatedPaths(part, "evidenceRefs"); err != nil {
					return nil, err
				}
				projection[field] = part
			}
		}
	}
	return scan, nil
}

func omitValidatedPaths(scan map[string]any, field string) error {
	if _, err := admit.PreserveSortedPathArray(scan[field], "requirement semantic diff path references", true); err != nil {
		return err
	}
	scan[field] = nil
	return nil
}

// admitEntityID applies the identity grammar of the entity's owner: rule IDs
// for requirements, and rule IDs or surface_id::stable_anchor for scenarios.
func admitEntityID(kind string, raw any) (string, error) {
	const context = "requirement semantic diff entityId"
	if kind != "scenario" {
		return admit.RuleID(raw, context)
	}
	// A non-string is rejected by the grammar as the empty identity.
	value, _ := raw.(string)
	return scenarioidentity.AdmitSourceID(value, context)
}

// pointerTargetsEntity binds a change pointer to its entity: a requirement
// under /requirements/<id>, a scenario under
// /requirementSources/<sourceId>/scenarios/<id>.
func pointerTargetsEntity(pointer, kind, entityID string) bool {
	within := func(prefix string) bool { return pointer == prefix || strings.HasPrefix(pointer, prefix+"/") }
	if kind == "requirement" {
		return within(requirementPointer(entityID))
	}
	rest, ok := strings.CutPrefix(pointer, "/requirementSources/")
	sourceSegment, _, _ := strings.Cut(rest, "/")
	return ok && sourceSegment != "" && within("/requirementSources/"+sourceSegment+"/scenarios/"+escapePointer(entityID))
}

func exactNonClaims(raw any) error {
	values, ok := raw.([]any)
	if !ok || len(values) != len(nonClaims) {
		return fmt.Errorf("requirement semantic diff nonClaims must equal the command-owned boundary")
	}
	for index, expected := range nonClaims {
		if values[index] != expected {
			return fmt.Errorf("requirement semantic diff nonClaims must equal the command-owned boundary")
		}
	}
	return nil
}

func canonicalCopy(record map[string]any) (map[string]any, error) {
	encoded, err := stablejson.Marshal(record)
	if err != nil {
		return nil, err
	}
	decoded, err := admission.DecodeJSON(bytes.NewReader(encoded), int64(len(encoded)))
	if err != nil {
		return nil, err
	}
	return decoded.(map[string]any), nil
}

func admitOptionalDigest(raw any, context string) error {
	if raw == nil || raw == "" {
		return nil
	}
	_, err := digestRef(raw, context)
	return err
}

func digestRef(raw any, context string) (string, error) {
	return admit.SHA256Ref(raw, context)
}

func countEquals(raw any, expected int) bool {
	if value, ok := raw.(int); ok {
		return value == expected
	}
	number, ok := raw.(json.Number)
	if !ok {
		return false
	}
	if expected == 0 {
		return admit.JSONNumberEquals(number, 0)
	}
	value, err := admit.PositiveInteger(number, "semantic diff count")
	return err == nil && value == expected
}
