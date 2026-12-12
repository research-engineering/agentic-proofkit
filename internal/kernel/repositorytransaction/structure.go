package repositorytransaction

import (
	"github.com/research-engineering/agentic-proofkit/internal/kernel/jsonshape"
	"github.com/research-engineering/agentic-proofkit/internal/kernel/pathidentity"
)

func PlanShape() jsonshape.Shape {
	digest := jsonshape.StringGrammar(`sha256:[0-9a-f]{64}`)
	// A path may have significant edge spaces. Native admission additionally
	// checks canonical components, exact UTF-8 byte length and path identity.
	path := jsonshape.BoundedStringGrammar(`[^/\\\x00-\x1f\x7f]+(?:/[^/\\\x00-\x1f\x7f]+)*`, pathidentity.MaximumBytes)
	snapshot := snapshotShape()
	return jsonshape.Object(
		jsonshape.Required("createdDirectories", jsonshape.Array(path, 0)),
		jsonshape.Required("desiredStateId", digest),
		jsonshape.Required("nonClaims", transactionNonClaimsShape()),
		jsonshape.Required("operations", jsonshape.BoundedArray(jsonshape.Object(
			jsonshape.Required("action", jsonshape.Enum(map[string]struct{}{
				ActionCreate: {}, ActionReplace: {}, ActionDelete: {}, ActionUnchanged: {},
			})),
			jsonshape.Required("after", snapshot),
			jsonshape.Required("before", snapshot),
			jsonshape.Required("path", path),
		), 1, MaximumOperations)),
		jsonshape.Required("rootId", digest),
		jsonshape.Required("schemaVersion", jsonshape.OneOf(
			jsonshape.IntegerLiteral(1), jsonshape.IntegerLiteral(2), jsonshape.IntegerLiteral(3))),
		jsonshape.Required("transactionId", digest),
		jsonshape.Required("transactionKind", jsonshape.StringLiteral("proofkit.repository-write-plan")),
	)
}

func ResultShape() jsonshape.Shape {
	return jsonshape.Object(
		jsonshape.Required("appliedCount", jsonshape.Nullable(jsonshape.IntegerRange(0, MaximumOperations))),
		jsonshape.Required("failureClass", jsonshape.Nullable(transactionTextShape())),
		jsonshape.Required("nonClaims", transactionNonClaimsShape()),
		jsonshape.Required("recoveredBy", jsonshape.Nullable(jsonshape.Enum(map[string]struct{}{
			RecoveryResume: {}, RecoveryRollback: {},
		}))),
		jsonshape.Required("schemaVersion", jsonshape.IntegerLiteral(1)),
		jsonshape.Required("state", jsonshape.Enum(resultStateSet)),
		jsonshape.Required("transactionId", jsonshape.Nullable(jsonshape.StringGrammar(`sha256:[0-9a-f]{64}`))),
	)
}

func snapshotShape() jsonshape.Shape {
	return jsonshape.OneOf(
		jsonshape.Object(
			jsonshape.Required("byteCount", jsonshape.IntegerLiteral(0)),
			jsonshape.Required("exists", jsonshape.BooleanLiteral(false)),
			jsonshape.Required("mode", jsonshape.StringLiteral("0000")),
			jsonshape.Required("sha256", jsonshape.Null()),
		),
		jsonshape.Object(
			jsonshape.Required("byteCount", jsonshape.IntegerRange(0, MaximumFileBytes)),
			jsonshape.Required("exists", jsonshape.BooleanLiteral(true)),
			jsonshape.Required("mode", jsonshape.StringGrammar(`0[4-7][0-7]{2}`)),
			jsonshape.Required("sha256", jsonshape.StringGrammar(`sha256:[0-9a-f]{64}`)),
		),
	)
}

func transactionNonClaimsShape() jsonshape.Shape {
	claims := make([]jsonshape.Shape, len(boundaryNonClaims))
	for i, claim := range boundaryNonClaims {
		claims[i] = jsonshape.StringLiteral(claim)
	}
	return jsonshape.Tuple(claims...)
}

func transactionTextShape() jsonshape.Shape {
	return jsonshape.WhitespaceStringGrammar(func(space string) string {
		return `[^` + space + `](?:[\s\S]*[^` + space + `])?`
	})
}
