package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"testing"
)

func writeFixtureProvenance(t *testing.T, root, revision string, hosted bool) {
	t.Helper()
	inputs := map[string]any{"GITHUB_ACTIONS": nil, "GITHUB_RUN_ID": nil, "GITHUB_RUN_ATTEMPT": nil, "GITHUB_SERVER_URL": nil, "GITHUB_REPOSITORY": nil}
	provenance := map[string]any{
		"ciTrustInputs":          inputs,
		"generatedAt":            "2026-07-01T10:00:02Z",
		"producerAdmissionClass": "advisory",
		"producerId":             "local.developer",
		"sourceRevision":         revision,
		"runId":                  nil, "runAttempt": nil, "runUrl": nil,
	}
	if hosted {
		inputs["GITHUB_ACTIONS"] = "true"
		inputs["GITHUB_SERVER_URL"] = "https://github.com"
		inputs["GITHUB_REPOSITORY"] = "example/repo"
		inputs["GITHUB_RUN_ID"] = "123"
		inputs["GITHUB_RUN_ATTEMPT"] = "2"
		provenance["producerId"] = "github.actions.package"
		provenance["runId"] = "123"
		provenance["runAttempt"] = "2"
		provenance["runUrl"] = "https://github.com/example/repo/actions/runs/123"
	}
	writeJSON(t, filepath.Join(root, ciProvenancePath), provenance)
}

func bindFixtureArtifacts(t *testing.T, root string, receipt, producer map[string]any) {
	t.Helper()
	paths := []string{"artifacts/package/npm-pack.json", "artifacts/package/" + testNPMTarballName, "artifacts/pypi/python-packages.json"}
	for _, wheel := range closeoutWheels() {
		paths = append(paths, "artifacts/pypi/"+wheel.Filename)
	}
	sort.Strings(paths)
	refs := make([]any, 0, len(paths))
	for _, path := range paths {
		content, err := os.ReadFile(filepath.Join(root, path))
		if err != nil {
			t.Fatal(err)
		}
		kind := "artifact"
		if filepath.Ext(path) == ".json" {
			kind = "report"
		}
		refs = append(refs, map[string]any{"kind": kind, "path": path, "sha256": fmt.Sprintf("sha256:%x", sha256.Sum256(content))})
	}
	receipt["artifactRefs"] = refs
	producer["artifactRefs"] = paths
}

func writeFixtureRequirementSource(t *testing.T, root string) {
	t.Helper()
	writeFile(t, filepath.Join(root, "docs/specs/proofkit-package-boundary/requirements.v2.json"), `{
    "kind":"proofkit.requirement-source","schemaVersion":2,
    "sourceId":"proofkit.package-boundary.requirements","specPackagePath":"docs/specs/proofkit-package-boundary",
    "sourceNonClaims":["Fixture source does not prove execution."],
    "groups":[{"groupId":"RGRP-FIXTURE","profileId":"","statementStem":"","sharedPremises":[],
      "members":[{"requirementId":"REQ-PROOFKIT-PACKAGE-003","statementCompletion":"Fixture package must have a bound active requirement.",
        "fields":{"ownerId":"proofkit.package-boundary","claimLevel":"blocking","riskClass":"medium",
          "proofBindingRefs":["proofkit/requirement-bindings.json"],"nonClaims":["Fixture requirement does not claim publication."],
          "lifecycle":{"state":"active"},"deferral":null,"nonClaimRefs":[],"externalNonClaimRefs":[],
          "updatePolicy":{"reviewOwnerId":"proofkit.package-boundary","requiresImpactDeclaration":true,"requiresProofBindingReview":true}}}]}]
  }`)
}

func assertSelfEvidenceRejected(t *testing.T, root string) {
	t.Helper()
	input, err := buildInput(root)
	if err != nil {
		t.Fatal(err)
	}
	assertCriterionStatus(t, input, "proofkit.release_closeout.self_evidence", "missing_evidence")
	assertCloseoutOutcome(t, input, 1, "failed")
}

func TestSelfEvidenceRequiresObservedExecutionExit(t *testing.T) {
	for _, name := range []string{"absent", "null", "string", "nonzero"} {
		t.Run(name, func(t *testing.T) {
			root := completeFixture(t)
			path := filepath.Join(root, "artifacts/proofkit/package-artifact-execution.json")
			record := readJSONMap(t, path)
			switch name {
			case "absent":
				delete(record, "exitCode")
			case "null":
				record["exitCode"] = nil
			case "string":
				record["exitCode"] = "0"
			case "nonzero":
				record["exitCode"] = 1
			}
			writeJSON(t, path, record)
			assertSelfEvidenceRejected(t, root)
		})
	}
}

func TestSelfEvidenceRejectsCorrelatedArtifactReferenceDrift(t *testing.T) {
	for _, name := range []string{"missing", "extra", "renamed", "digest", "report digest", "kind", "producer only"} {
		t.Run(name, func(t *testing.T) {
			root := completeFixture(t)
			proof := readJSONMap(t, filepath.Join(root, proofReceiptsPath))
			refs := proof["receipts"].([]any)[0].(map[string]any)["artifactRefs"].([]any)
			switch name {
			case "missing":
				refs = refs[1:]
			case "extra":
				refs = append(refs, map[string]any{"kind": "artifact", "path": "artifacts/pypi/z.whl", "sha256": testDigest("extra")})
			case "renamed":
				refs[1].(map[string]any)["path"] = "artifacts/package/other.tgz"
			case "digest":
				refs[1].(map[string]any)["sha256"] = testDigest("archive")
			case "report digest":
				refs[0].(map[string]any)["sha256"] = testDigest("report")
			case "kind":
				refs[0].(map[string]any)["kind"] = "artifact"
			}
			paths := make([]any, len(refs))
			for index, raw := range refs {
				paths[index] = raw.(map[string]any)["path"]
			}
			if name == "producer only" {
				paths[1] = "artifacts/package/other.tgz"
			}
			proof["receipts"].([]any)[0].(map[string]any)["artifactRefs"] = refs
			writeJSON(t, filepath.Join(root, proofReceiptsPath), proof)
			policy := readJSONMap(t, filepath.Join(root, producerPolicyPath))
			policy["receipts"].([]any)[0].(map[string]any)["artifactRefs"] = paths
			writeJSON(t, filepath.Join(root, producerPolicyPath), policy)
			bundle := readJSONMap(t, filepath.Join(root, specProofBundlePath))
			bundle["receiptAdmission"].(map[string]any)["receipts"] = proof["receipts"]
			bundle["receiptProducerAdmission"].(map[string]any)["receipts"] = policy["receipts"]
			refreshBundleChildReports(bundle)
			writeJSON(t, filepath.Join(root, specProofBundlePath), bundle)
			writeOwnerSelfEvidenceReports(t, root)
			assertSelfEvidenceRejected(t, root)
		})
	}
}

func TestSelfEvidenceBindsProducerAndRunToProvenance(t *testing.T) {
	for _, tc := range []struct {
		field, value string
		hosted       bool
	}{
		{"producerId", "github.actions.package", false},
		{"runnerIdentity", "local.other-runner", false},
		{"producerAdmissionClass", "merge_satisfying", false},
		{"runId", "456", true}, {"runAttempt", "3", true}, {"runUrl", "https://github.com/example/repo/actions/runs/456", true},
	} {
		t.Run(tc.field, func(t *testing.T) {
			root := completeFixture(t)
			if tc.hosted {
				writeGitHubActionsSelfEvidence(t, root)
			}
			if tc.field == "runnerIdentity" {
				mutateSelfEvidenceReceiptField(t, root, tc.field, tc.value)
			} else {
				path := filepath.Join(root, ciProvenancePath)
				prov := readJSONMap(t, path)
				prov[tc.field] = tc.value
				writeJSON(t, path, prov)
			}
			assertSelfEvidenceRejected(t, root)
		})
	}
}

func TestSelfEvidenceBindsCoverageToCurrentInventories(t *testing.T) {
	root := completeFixture(t)
	path := filepath.Join(root, coverageMetricsPath)
	baseline := readJSONMap(t, path)
	for _, change := range []string{"renamed section", "renamed count", "conflicting count alias"} {
		t.Run(change, func(t *testing.T) {
			writeJSON(t, path, baseline)
			record := readJSONMap(t, path)
			routes := record["commandRoutes"].(map[string]any)
			switch change {
			case "renamed section":
				record["CommandRoutes"] = routes
				delete(record, "commandRoutes")
			case "renamed count":
				routes["RouteCount"] = routes["routeCount"]
				delete(routes, "routeCount")
			case "conflicting count alias":
				routes["RouteCount"] = -1
			}
			writeJSON(t, path, record)
			assertSelfEvidenceRejected(t, root)
		})
	}
	t.Run("correlated smoke counts", func(t *testing.T) {
		writeJSON(t, path, baseline)
		record := readJSONMap(t, path)
		routes := record["commandRoutes"].(map[string]any)
		routes["admittedInventoryEntryCount"] = 1_000_000_000
		routes["routeCount"] = 1_000_000_000
		routes["routeSmokeCount"] = 999_999_999
		writeJSON(t, path, record)
		assertSelfEvidenceRejected(t, root)
	})
	for _, section := range []string{"requirements", "proofBindings", "witnessPlan"} {
		for field := range baseline[section].(map[string]any) {
			t.Run(section+"/"+field, func(t *testing.T) {
				writeJSON(t, path, baseline)
				record := readJSONMap(t, path)
				record[section].(map[string]any)[field] = 2
				writeJSON(t, path, record)
				assertSelfEvidenceRejected(t, root)
			})
		}
	}
	writeJSON(t, path, baseline)
	input, err := buildInput(root)
	if err != nil {
		t.Fatal(err)
	}
	assertCriterionStatus(t, input, "proofkit.release_closeout.self_evidence", "satisfied")
}
