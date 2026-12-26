package externalconsumer

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/research-engineering/agentic-proofkit/internal/command/releaseauthority"
	"github.com/research-engineering/agentic-proofkit/internal/kernel/stablejson"
	"github.com/research-engineering/agentic-proofkit/internal/testsupport/commandcoverage"
)

func TestBuildAdmitsExternalConsumerProofAndRejectsWorkspaceLock(t *testing.T) {
	commandcoverage.SemanticRoute(t, "proofkit.command_coverage.source_oracle.v1.007511982496023718289618789322046194511126847157745362202397214109385639625930")
	input := validExternalConsumerInput(t)
	record, exitCode, err := Build(input)
	if err != nil {
		t.Fatalf("Build() error=%v", err)
	}
	if exitCode != 0 || record.State != "passed" {
		encoded, _ := json.Marshal(record)
		t.Fatalf("Build() exit=%d record=%s, want passed", exitCode, string(encoded))
	}

	input = validExternalConsumerInput(t)
	input["evidence"].(map[string]any)["consumerProof"].(map[string]any)["installLockUsesWorkspace"] = true
	record, exitCode, err = Build(input)
	if err != nil {
		t.Fatalf("Build() workspace lock error=%v", err)
	}
	encoded, _ := json.Marshal(record)
	if exitCode == 0 || record.State != "failed" || !strings.Contains(string(encoded), "install lock must not resolve through workspace") {
		t.Fatalf("Build() accepted workspace lock: exit=%d record=%s", exitCode, string(encoded))
	}
}

func TestExternalConsumerIntegrityShapeAndEqualityAreIndependent(t *testing.T) {
	zero := "sha512-" + strings.Repeat("A", 86) + "=="
	one := "sha512-" + strings.Repeat("A", 85) + "Q=="
	short := "sha512-" + strings.Repeat("A", 43) + "="
	inputFailure := "npmIntegrity must be canonical base64 sha512 integrity text"
	recordFailure := "npm pack metadata integrity must be canonical base64 sha512 integrity text"
	equalityFailure := "npm pack metadata integrity must match npmIntegrity"
	for _, tt := range []struct {
		name            string
		input, metadata any
		failures        []string
		admissionError  bool
	}{
		{"valid", one, one, nil, false},
		{"normalized", " " + one + "\n", "\t" + one + " ", nil, false},
		{"matched 32 bytes", short, short, []string{inputFailure, recordFailure}, false},
		{"matched 63 bytes", "sha512-" + strings.Repeat("A", 84), "sha512-" + strings.Repeat("A", 84), []string{inputFailure, recordFailure}, false},
		{"matched 65 bytes", "sha512-" + strings.Repeat("A", 87) + "=", "sha512-" + strings.Repeat("A", 87) + "=", []string{inputFailure, recordFailure}, false},
		{"input only", short, zero, []string{inputFailure, equalityFailure}, false},
		{"metadata only", zero, short, []string{recordFailure, equalityFailure}, false},
		{"equality only", zero, one, []string{equalityFailure}, false},
		{"empty input", "", zero, nil, true},
		{"empty metadata", zero, "", nil, true},
		{"input type", true, zero, nil, true},
		{"metadata type", zero, true, nil, true},
		{"secret input", "api_key=synthetic-fixture-value", zero, nil, true},
		{"secret metadata", zero, "api_key=synthetic-fixture-value", nil, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			input := validExternalConsumerInput(t)
			input["input"].(map[string]any)["npmIntegrity"] = tt.input
			input["evidence"].(map[string]any)["packMetadata"].(map[string]any)["records"].([]any)[0].(map[string]any)["integrity"] = tt.metadata
			record, code, err := Build(input)
			if tt.admissionError {
				if err == nil || strings.Contains(err.Error(), "synthetic-fixture-value") {
					t.Fatalf("unsafe or missing admission error: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(tt.failures) == 0 {
				if code != 0 || record.State != "passed" {
					t.Fatalf("valid input rejected: exit=%d record=%#v", code, record)
				}
				return
			}
			if code != 1 || record.State != "failed" || len(record.RuleResults) != len(tt.failures) {
				t.Fatalf("unexpected failure: exit=%d record=%#v", code, record)
			}
			for i, want := range tt.failures {
				if record.RuleResults[i].Status != "failed" || record.RuleResults[i].Message != want {
					t.Fatalf("rule %d=%#v, want failed %q", i, record.RuleResults[i], want)
				}
			}
		})
	}
}

func TestVersionTextRejectsNonSemVer(t *testing.T) {
	for _, version := range []string{"01.2.3", "1.2.3-alpha..x"} {
		if _, err := versionText(version, "package version"); err == nil {
			t.Fatalf("versionText(%q) accepted invalid semantic version", version)
		}
	}
}

func TestBuildOrdersMultipleReleaseProofFailures(t *testing.T) {
	input := validExternalConsumerInput(t)
	proof := input["input"].(map[string]any)["releaseAuthorityInput"].(map[string]any)["artifactProof"].(map[string]any)
	keys := []string{"binarySmokeProofId", "cliSmokeProofId", "deepImportRejectionProofId", "outsideConsumerInstallProofId", "packDryRunCommandId", "packageArtifactCommandId"}
	for _, key := range keys {
		proof[key] = "proof.unexpected." + key
	}
	var first string
	for iteration := 0; iteration < 32; iteration++ {
		record, exitCode, err := Build(input)
		if err != nil || exitCode != 1 || record.State != "failed" {
			t.Fatalf("multiple proof mismatches: exit=%d error=%v", exitCode, err)
		}
		index := 0
		for _, result := range record.RuleResults {
			if !strings.HasPrefix(result.Message, "releaseAuthorityInput.artifactProof.") {
				continue
			}
			if index >= len(keys) || !strings.HasPrefix(result.Message, "releaseAuthorityInput.artifactProof."+keys[index]+" must be ") {
				t.Fatalf("proof failure #%d is not in canonical key order: %s", index, result.Message)
			}
			index++
		}
		if index != len(keys) {
			t.Fatalf("proof failures=%d, want %d", index, len(keys))
		}
		wire, err := json.Marshal(record)
		if err != nil {
			t.Fatal(err)
		}
		if iteration == 0 {
			first = string(wire)
		} else if string(wire) != first {
			t.Fatal("identical input changed the complete report")
		}
	}
}

func TestBuildAddsMandatoryBoundaryNonClaims(t *testing.T) {
	record, exitCode, err := Build(validExternalConsumerInput(t))
	if err != nil {
		t.Fatalf("Build() error=%v", err)
	}
	if exitCode != 0 || record.State != "passed" {
		t.Fatalf("Build() exit=%d state=%s, want passed", exitCode, record.State)
	}
	nonClaims := anyStrings(record.NonClaims)
	for _, want := range []string{
		"External consumer does not publish packages, fetch registries, hold credentials, approve rollout, or prove production readiness.",
		"External consumer test input is not publication proof.",
	} {
		if !containsString(nonClaims, want) {
			t.Fatalf("NonClaims missing %q: %#v", want, nonClaims)
		}
	}
}

func TestBuildRejectsSecretLikeCallerOwnedText(t *testing.T) {
	secretLike := "Authorization: Bearer abcdefghijklmnop"
	input := validExternalConsumerInput(t)
	input["input"].(map[string]any)["sourceRepository"] = secretLike

	_, exitCode, err := Build(input)
	if exitCode != 1 || err == nil || !strings.Contains(err.Error(), "secret-like values") {
		t.Fatalf("Build() accepted secret-like caller text: exit=%d error=%v", exitCode, err)
	}
	if strings.Contains(err.Error(), secretLike) {
		t.Fatalf("Build() leaked secret-like caller text: %s", err)
	}
}

func TestBuildUsesAdmittedReleaseAuthorityProjection(t *testing.T) {
	input := validExternalConsumerInput(t)
	rootInput := input["input"].(map[string]any)
	releaseInput := rootInput["releaseAuthorityInput"].(map[string]any)
	releasePackage := releaseInput["package"].(map[string]any)
	releasePackage["artifactPath"] = "  " + rootInput["tarballPath"].(string) + "  "
	releasePackage["packManifestPath"] = "  " + rootInput["packMetadataPath"].(string) + "  "
	releaseInput["rollback"].(map[string]any)["versionPin"] = "  file:" + rootInput["tarballPath"].(string) + "  "

	admitted, err := admitReportInput(input)
	if err != nil {
		t.Fatalf("admit external-consumer fixture: %v", err)
	}
	input["evidence"].(map[string]any)["consumerProof"].(map[string]any)["releaseAuthorityOutputSha256"] = expectedReleaseAuthorityOutputSHA256(admitted.Input)

	record, exitCode, err := Build(input)
	if err != nil {
		t.Fatalf("Build() error=%v", err)
	}
	if exitCode != 0 || record.State != "passed" {
		encoded, _ := json.Marshal(record)
		t.Fatalf("Build() exit=%d record=%s, want passed", exitCode, string(encoded))
	}
}

func TestBuildRejectsConsistentlyMisnamedPackManifest(t *testing.T) {
	const manifest = "artifacts/other-npm-pack.json"
	input := validExternalConsumerInput(t)
	root := input["input"].(map[string]any)
	authority := root["releaseAuthorityInput"].(map[string]any)
	evidence := input["evidence"].(map[string]any)
	root["packMetadataPath"] = manifest
	authority["package"].(map[string]any)["packManifestPath"] = manifest
	evidence["packMetadata"].(map[string]any)["path"] = manifest
	projection := releaseauthority.AdmitConsumerProjection(authority)
	if projection.Err != nil {
		t.Fatal(projection.Err)
	}
	evidence["consumerProof"].(map[string]any)["releaseAuthorityOutputSha256"] = projection.OutputSHA256
	record, code, err := Build(input)
	if err != nil || code != 1 || record.State != "failed" || len(record.RuleResults) != 1 ||
		record.RuleResults[0].Message != "releaseAuthorityInput: tarball_pilot packManifestPath must point to npm-pack.json" {
		t.Fatalf("expected only the release authority manifest failure, got exit=%d err=%v rules=%v", code, err, record.RuleResults)
	}
}

func TestAdmittedReleaseAuthorityIgnoresMutableJSON(t *testing.T) {
	for _, carrier := range []string{"caller", "projection"} {
		for _, change := range []struct {
			object, field string
			value         any
			failure       string
		}{
			{"", "rolloutClaim", true, "releaseAuthorityInput.rolloutClaim must be false"},
			{"package", "version", "9.9.9", "releaseAuthorityInput.package.version must match packageVersion"},
			{"artifactProof", "binarySmokeProofId", "proof.unexpected.binary-smoke", "releaseAuthorityInput.artifactProof.binarySmokeProofId must be proofkit.external-consumer.binary-smoke"},
			{"rollback", "versionPin", "file:artifacts/other.tgz", "releaseAuthorityInput.rollback.versionPin must reference the exact file tarball path"},
		} {
			t.Run(carrier+"/"+change.field, func(t *testing.T) {
				raw := validExternalConsumerInput(t)
				admitted, err := admitReportInput(raw)
				if err != nil {
					t.Fatal(err)
				}
				wantProjection := admitted.Input.ReleaseAuthority.Projection
				wantDigest := expectedReleaseAuthorityOutputSHA256(admitted.Input)
				if wantDigest == "" || len(releaseAuthorityFailures(admitted.Input)) != 0 || len(consumerProofFailures(admitted.Input, admitted.Evidence.ConsumerProof)) != 0 {
					t.Fatal("baseline must admit the release and matching consumer evidence")
				}

				input := raw["input"].(map[string]any)
				changed := input["releaseAuthorityInput"].(map[string]any)
				if carrier == "projection" {
					changed = admitted.Input.ReleaseAuthority.InputJSON
				}
				object := changed
				if change.object != "" {
					object = changed[change.object].(map[string]any)
				}
				object[change.field] = change.value
				if got := releaseAuthorityFailures(admitted.Input); len(got) != 0 {
					t.Fatalf("mutable JSON changed the admitted decision: %v", got)
				}
				if admitted.Input.ReleaseAuthority.Projection != wantProjection || expectedReleaseAuthorityOutputSHA256(admitted.Input) != wantDigest {
					t.Fatal("mutable JSON changed the admitted projection or output identity")
				}
				if got := consumerProofFailures(admitted.Input, admitted.Evidence.ConsumerProof); len(got) != 0 {
					t.Fatalf("mutable JSON changed the admitted consumer evidence decision: %v", got)
				}

				// The same mutation must matter to a new admission, not the old one.
				input["releaseAuthorityInput"] = changed
				record, code, err := Build(raw)
				if err != nil || code != 1 || record.State != "failed" {
					t.Fatalf("fresh admission missed mutation: exit=%d state=%s error=%v", code, record.State, err)
				}
				found := false
				for _, result := range record.RuleResults {
					found = found || result.Status == "failed" && result.Message == change.failure
				}
				if !found {
					t.Fatalf("fresh admission did not report %q: %#v", change.failure, record.RuleResults)
				}
			})
		}
	}
}

func TestAdmittedWitnessPlanDoesNotRetainCallerOrProjectionAliases(t *testing.T) {
	for _, operand := range []string{"argv", "vocabulary", "command", "projection"} {
		t.Run(operand, func(t *testing.T) {
			raw := validExternalConsumerInput(t)
			admitted, err := admitReportInput(raw)
			if err != nil {
				t.Fatal(err)
			}
			cliHash := expectedCLIWitnessPlanOutputSHA256(admitted.Input)
			binaryHash := expectedBinarySmokeOutputSHA256(admitted.Input)
			if cliHash == "" || binaryHash == "" {
				t.Fatal("valid admitted fixture lost plan identity")
			}
			plan := raw["input"].(map[string]any)["witnessPlan"].(map[string]any)
			switch operand {
			case "argv":
				plan["commands"].([]any)[0].(map[string]any)["argv"].([]any)[1] = "--help"
			case "vocabulary":
				plan["vocabulary"].(map[string]any)["maxTimeoutMs"] = json.Number("0")
			case "command":
				plan["commands"].([]any)[0] = nil
			case "projection":
				projection, err := expectedWitnessPlan(admitted.Input)
				if err != nil {
					t.Fatal(err)
				}
				projection["commands"].([]any)[0].(map[string]any)["argv"].([]any)[1] = "--help"
			}
			if expectedCLIWitnessPlanOutputSHA256(admitted.Input) != cliHash || expectedBinarySmokeOutputSHA256(admitted.Input) != binaryHash {
				t.Fatal("mutable caller or projection changed an admitted witness identity")
			}
		})
	}
}

func TestBuildPreservesWitnessPlanAdmissionAndReportFailureBoundaries(t *testing.T) {
	for _, mode := range []string{"outer_shape", "empty_commands", "inner_vocabulary", "inner_command", "duplicate_command"} {
		t.Run(mode, func(t *testing.T) {
			raw := validExternalConsumerInput(t)
			input := raw["input"].(map[string]any)
			plan := input["witnessPlan"].(map[string]any)
			switch mode {
			case "outer_shape":
				input["witnessPlan"] = nil
			case "empty_commands":
				plan["commands"] = []any{}
			case "inner_vocabulary":
				plan["vocabulary"].(map[string]any)["maxTimeoutMs"] = json.Number("0")
			case "inner_command":
				plan["commands"].([]any)[0] = nil
			case "duplicate_command":
				plan["commands"] = append(plan["commands"].([]any), plan["commands"].([]any)[0])
			}
			record, exitCode, err := Build(raw)
			if exitCode != 1 {
				t.Fatalf("invalid witness plan returned exit=%d", exitCode)
			}
			if mode == "outer_shape" || mode == "empty_commands" {
				if err == nil || !strings.Contains(err.Error(), "witnessPlan") {
					t.Fatalf("outer admission error lost: %v", err)
				}
				return
			}
			if err != nil || record.State != "failed" {
				t.Fatalf("inner failure lost failed-report boundary: %v %#v", err, record)
			}
			found := false
			for _, result := range record.RuleResults {
				found = found || strings.HasPrefix(result.Message, "witnessPlan: ")
			}
			if !found {
				t.Fatal("inner witness failure missing from report")
			}
		})
	}
}

func TestExternalConsumerAdmitsProjectManifestPilot(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "package.json"))
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		Name, Version string
		Private       bool
		PublishConfig struct{ Registry string }
	}
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatal(err)
	}
	input := validExternalConsumerInput(t)
	facts := input["input"].(map[string]any)
	evidence := input["evidence"].(map[string]any)
	pack := evidence["packMetadata"].(map[string]any)["records"].([]any)[0].(map[string]any)
	filename := strings.ReplaceAll(strings.TrimPrefix(manifest.Name, "@"), "/", "-") + "-" + manifest.Version + ".tgz"
	archive := "artifacts/package/" + filename
	pack["name"], pack["version"], pack["filename"] = manifest.Name, manifest.Version, filename
	facts["packageName"], facts["packageVersion"], facts["tarballPath"] = manifest.Name, manifest.Version, archive
	evidence["tarball"].(map[string]any)["path"] = archive
	release := validExternalReleaseAuthorityInput(manifest.Version, archive, facts["packMetadataPath"].(string))
	pkg := release["package"].(map[string]any)
	pkg["manifestPrivate"], pkg["publishConfigRegistry"] = manifest.Private, manifest.PublishConfig.Registry
	facts["releaseAuthorityInput"] = release
	authority := releaseauthority.AdmitConsumerProjection(release)
	if authority.Err != nil || authority.Record.State != "passed" || authority.Projection.HasRegistryAuthority {
		t.Fatalf("local release authority: %v, rules=%v", authority.Err, authority.Record.RuleResults)
	}
	proof := evidence["consumerProof"].(map[string]any)
	proof["dependencySpec"], proof["releaseAuthorityOutputSha256"] = "file:"+archive, authority.OutputSHA256
	if record, code, err := Build(input); err != nil || code != 0 || record.State != "passed" {
		t.Fatalf("project pilot: code=%d error=%v rules=%v", code, err, record.RuleResults)
	}
	proof["dependencySpec"] = manifest.Name + "@" + manifest.Version
	if record, code, err := Build(input); err != nil || code != 1 || record.State != "failed" {
		t.Fatalf("registry pin accepted for a local pilot: code=%d error=%v", code, err)
	}
}

func TestBuildRejectsRegistryReleaseAuthorityProjection(t *testing.T) {
	input := validExternalConsumerInput(t)
	rootInput := input["input"].(map[string]any)
	releaseInput := validExternalRegistryReleaseAuthorityInput(
		rootInput["packageVersion"].(string),
		rootInput["tarballPath"].(string),
		rootInput["packMetadataPath"].(string),
	)
	rootInput["releaseAuthorityInput"] = releaseInput
	input["evidence"].(map[string]any)["consumerProof"].(map[string]any)["releaseAuthorityOutputSha256"] = strings.Repeat("0", 64)

	record, exitCode, err := Build(input)
	if err != nil {
		t.Fatalf("Build() error=%v", err)
	}
	encoded, _ := json.Marshal(record)
	if exitCode == 0 || record.State != "failed" || !strings.Contains(string(encoded), "releaseAuthorityInput.channel must be tarball_pilot") {
		t.Fatalf("Build() accepted registry release authority: exit=%d record=%s", exitCode, string(encoded))
	}
}

func TestExternalConsumerReleaseAuthorityBoundaryUsesOwnerProjectionOnly(t *testing.T) {
	sourceBytes, err := os.ReadFile("externalconsumer.go")
	if err != nil {
		t.Fatalf("read externalconsumer.go: %v", err)
	}
	source := string(sourceBytes)
	if strings.Count(source, `record["releaseAuthorityInput"]`) != 1 {
		t.Fatalf("external consumer must read releaseAuthorityInput only at the admission edge")
	}
	if !strings.Contains(source, `releaseauthority.AdmitConsumerProjection(record["releaseAuthorityInput"])`) {
		t.Fatalf("external consumer must delegate release authority admission to releaseauthority.AdmitConsumerProjection")
	}
	for _, forbidden := range []string{
		"ReleaseAuthorityInput",
		"ReleaseAuthority.Record.JSONValue",
		"stableSHA256(input.ReleaseAuthority",
		"BuildProjection(",
		"releaseauthority.Build(",
		"objectField(",
		"stringField(",
		"boolField(",
		"func admitReleaseAuthority",
	} {
		if strings.Contains(source, forbidden) {
			t.Fatalf("external consumer must not own release-authority raw parsing helper %q", forbidden)
		}
	}
}

func TestExpectedReleaseAuthorityOutputUsesOwnerDigest(t *testing.T) {
	sentinel := strings.Repeat("e", 64)
	got := expectedReleaseAuthorityOutputSHA256(input{
		ReleaseAuthority: releaseauthority.ConsumerProjectionAdmission{
			OutputSHA256: sentinel,
		},
	})
	if got != sentinel {
		t.Fatalf("expectedReleaseAuthorityOutputSHA256()=%q, want owner digest %q", got, sentinel)
	}
}

func anyStrings(values []any) []string {
	result := make([]string, 0, len(values))
	for _, value := range values {
		if text, ok := value.(string); ok {
			result = append(result, text)
		}
	}
	return result
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func validExternalConsumerInput(t *testing.T) map[string]any {
	t.Helper()
	sourceCommit := strings.Repeat("a", 40)
	version := "1.2.3"
	tarballPath := "artifacts/package/research-engineering-agentic-proofkit-" + version + ".tgz"
	packPath := "artifacts/package/npm-pack.json"
	tarballSHA := strings.Repeat("b", 64)
	packSHA := strings.Repeat("c", 64)
	npmSHASum := strings.Repeat("d", 40)
	npmIntegrity := "sha512-" + strings.Repeat("A", 86) + "=="
	root := map[string]any{
		"schemaVersion": json.Number("1"),
		"input": map[string]any{
			"schemaVersion":          json.Number("1"),
			"pilotId":                "proofkit.external-consumer.test",
			"pilotMode":              "non_blocking",
			"packageName":            "@research-engineering/agentic-proofkit",
			"packageVersion":         version,
			"tarballPath":            tarballPath,
			"tarballSha256":          tarballSHA,
			"packMetadataPath":       packPath,
			"packMetadataSha256":     packSHA,
			"npmIntegrity":           npmIntegrity,
			"npmShasum":              npmSHASum,
			"sourceRepository":       expectedSourceRepository,
			"sourceCommit":           sourceCommit,
			"sourceWorkflowRun":      "12345",
			"sourceArtifactName":     "agentic-proofkit-npm-package-" + sourceCommit,
			"binarySmokeProbeRuleId": "proofkit.external-consumer.binary-smoke",
			"nonClaims":              []any{"External consumer test input is not publication proof."},
			"rollback":               map[string]any{"dependencyRemoval": "temp_consumer_package_and_lockfile", "localWorkspaceFallbackPreserved": true},
			"witnessPlan":            validExternalWitnessPlan(),
			"releaseAuthorityInput":  validExternalReleaseAuthorityInput(version, tarballPath, packPath),
		},
		"evidence": map[string]any{
			"schemaVersion": json.Number("1"),
			"tarball":       map[string]any{"path": tarballPath, "sha1": npmSHASum, "sha256": tarballSHA},
			"packMetadata": map[string]any{
				"path":   packPath,
				"sha256": packSHA,
				"records": []any{
					map[string]any{
						"name":      "@research-engineering/agentic-proofkit",
						"version":   version,
						"filename":  "research-engineering-agentic-proofkit-" + version + ".tgz",
						"integrity": npmIntegrity,
						"shasum":    npmSHASum,
						"files":     packedFileRecords(),
					},
				},
			},
			"consumerProof": map[string]any{
				"dependencySpec":               "file:" + tarballPath,
				"installLockContainsPackage":   true,
				"installLockContainsTarball":   true,
				"installLockUsesWorkspace":     false,
				"frozenLockContainsPackage":    true,
				"frozenLockContainsTarball":    true,
				"frozenLockUsesWorkspace":      false,
				"rollbackLockContainsPackage":  false,
				"releaseAuthorityReportKind":   "proofkit.release-authority",
				"releaseAuthorityState":        "passed",
				"binarySmokeOutputSha256":      strings.Repeat("0", 64),
				"cliWitnessPlanOutputSha256":   strings.Repeat("0", 64),
				"releaseAuthorityOutputSha256": strings.Repeat("0", 64),
				"tempConsumerLocation":         "os-temp",
			},
		},
	}
	admitted, err := admitReportInput(root)
	if err != nil {
		t.Fatalf("admit external-consumer fixture: %v", err)
	}
	proof := root["evidence"].(map[string]any)["consumerProof"].(map[string]any)
	proof["binarySmokeOutputSha256"] = expectedBinarySmokeOutputSHA256(admitted.Input)
	proof["cliWitnessPlanOutputSha256"] = expectedCLIWitnessPlanOutputSHA256(admitted.Input)
	proof["releaseAuthorityOutputSha256"] = expectedReleaseAuthorityOutputSHA256(admitted.Input)
	return root
}

func validExternalWitnessPlan() map[string]any {
	return map[string]any{
		"vocabulary": map[string]any{
			"artifactKinds":                 []any{"report"},
			"credentialClasses":             []any{"none"},
			"environmentClasses":            []any{"local"},
			"nonCacheableCredentialClasses": []any{},
			"parallelGroups":                []any{"local"},
			"maxTimeoutMs":                  json.Number("10000"),
			"environmentClassPolicies": []any{
				map[string]any{
					"environmentClass":  "local",
					"networkPolicies":   []any{"none"},
					"credentialClasses": []any{"none"},
					"cachePolicies":     []any{"disabled"},
				},
			},
		},
		"commands": []any{
			map[string]any{
				"schemaVersion":   json.Number("1"),
				"id":              "proofkit.external-consumer.binary-smoke",
				"cwd":             ".",
				"argv":            []any{"agentic-proofkit", "--version"},
				"timeoutMs":       json.Number("1000"),
				"networkPolicy":   "none",
				"credentialClass": "none",
				"cachePolicy":     "disabled",
				"parallelGroup":   "local",
				"environment":     map[string]any{"inherit": "none", "allowlist": []any{}, "classes": []any{"local"}},
				"expectedArtifacts": []any{
					map[string]any{"kind": "report", "path": "artifacts/proofkit/binary-smoke.json", "required": true},
				},
				"exitCodePolicy": map[string]any{"kind": "zero", "successCodes": []any{json.Number("0")}},
			},
		},
	}
}

func validExternalReleaseAuthorityInput(version string, tarballPath string, packPath string) map[string]any {
	return map[string]any{
		"schemaVersion": json.Number("3"),
		"releaseId":     "proofkit.external-consumer.release",
		"channel":       "tarball_pilot",
		"rolloutClaim":  false,
		"package": map[string]any{
			"artifactPath":           tarballPath,
			"manifestPrivate":        true,
			"name":                   "@research-engineering/agentic-proofkit",
			"packageManagerLockfile": "go.mod",
			"packManifestPath":       packPath,
			"publishConfigRegistry":  nil,
			"version":                version,
		},
		"artifactProof": map[string]any{
			"packDryRunCommandId":           "proofkit.external-consumer.pack-dry-run",
			"packageArtifactCommandId":      "proofkit.external-consumer.package-artifact",
			"outsideConsumerInstallProofId": "proofkit.external-consumer.install",
			"binarySmokeProofId":            "proofkit.external-consumer.binary-smoke",
			"cliSmokeProofId":               "proofkit.external-consumer.cli-smoke",
			"deepImportRejectionProofId":    "proofkit.external-consumer.deep-import-rejection",
		},
		"consumerContract": map[string]any{
			"binarySmokeOnly":              true,
			"dependencyPinType":            "file_tarball",
			"lockfileRequired":             true,
			"siblingSourceCheckoutAllowed": false,
		},
		"registryAuthority": nil,
		"rollback": map[string]any{
			"owner":      "proofkit.release",
			"procedure":  "Delete the temporary consumer and pin no published version.",
			"versionPin": "file:" + tarballPath,
		},
		"nonClaims": []any{"External consumer tarball pilot is not a registry release."},
	}
}

func validExternalRegistryReleaseAuthorityInput(version string, tarballPath string, packPath string) map[string]any {
	return map[string]any{
		"schemaVersion": json.Number("3"),
		"releaseId":     "proofkit.external-consumer.registry-release",
		"channel":       "registry_release",
		"rolloutClaim":  false,
		"package": map[string]any{
			"artifactPath":           tarballPath,
			"manifestPrivate":        false,
			"name":                   "@research-engineering/agentic-proofkit",
			"packageManagerLockfile": "go.mod",
			"packManifestPath":       packPath,
			"publishConfigRegistry":  "https://registry.npmjs.org",
			"version":                version,
		},
		"artifactProof": map[string]any{
			"packDryRunCommandId":           "proofkit.external-consumer.pack-dry-run",
			"packageArtifactCommandId":      "proofkit.external-consumer.package-artifact",
			"outsideConsumerInstallProofId": "proofkit.external-consumer.install",
			"binarySmokeProofId":            "proofkit.external-consumer.binary-smoke",
			"cliSmokeProofId":               "proofkit.external-consumer.cli-smoke",
			"deepImportRejectionProofId":    "proofkit.external-consumer.deep-import-rejection",
			"registryPublishDryRunProofId":  "proofkit.external-consumer.registry-publish-dry-run",
		},
		"consumerContract": map[string]any{
			"binarySmokeOnly":              true,
			"dependencyPinType":            "registry_version",
			"lockfileRequired":             true,
			"siblingSourceCheckoutAllowed": false,
		},
		"registryAuthority": map[string]any{
			"consumerMigrationPath": "External consumer tests do not own registry migration.",
			"packageScope":          "@research-engineering",
			"publishAuthorityMode":  "npm_trusted_publishing",
			"publishWorkflowPath":   ".github/workflows/release.yml",
			"registryKind":          "npm_registry",
			"registryUrl":           "https://registry.npmjs.org",
			"releaseTagPattern":     "v" + version,
			"rollbackPolicy":        "Pin consumers to the previous admitted registry version.",
			"sourceRepository": map[string]any{
				"name":       "agentic-proofkit",
				"owner":      "research-engineering",
				"url":        "https://github.com/research-engineering/agentic-proofkit",
				"visibility": "public",
			},
			"visibility": "public",
		},
		"rollback": map[string]any{
			"owner":      "proofkit.release",
			"procedure":  "Pin consumers back to the previous admitted registry version.",
			"versionPin": "@research-engineering/agentic-proofkit@1.2.2",
		},
		"nonClaims": []any{"External consumer registry release fixture is a channel rejection witness."},
	}
}

// currentPackagePaths mirrors the root entries the npm package ships under
// package.json "files"; it is written independently of requiredPackedFiles so
// admission is checked against the package owner rather than against itself.
var currentPackagePaths = []string{
	"ADOPTION.md",
	"LICENSE",
	"NON_CLAIMS.md",
	"README.md",
	"SECURITY.md",
	"dist/agentic-proofkit",
	"docs/images/workspace.png",
	"docs/proofkit-contract-map.md",
	"docs/release-process.md",
	"package.json",
	"proofkit/cli-contract.v2.json",
	"proofkit/command-families.v1.json",
	"proofkit/receipt-producer-policy.json",
	"proofkit/requirement-bindings.json",
	"proofkit/witness-plan.json",
}

func packedFileRecords() []any {
	return packedFileRecordsExcept("")
}

func packedFileRecordsExcept(omitted string) []any {
	records := make([]any, 0, len(currentPackagePaths))
	for _, path := range currentPackagePaths {
		if path != omitted {
			records = append(records, map[string]any{"path": path})
		}
	}
	return records
}

func TestBuildAdmitsCurrentPackageFilesAndRequiresRuntimeAssets(t *testing.T) {
	record, exitCode, err := Build(validExternalConsumerInput(t))
	if err != nil {
		t.Fatalf("Build() error=%v", err)
	}
	encoded, _ := json.Marshal(record)
	if exitCode != 0 || record.State != "passed" {
		t.Fatalf("Build() rejected current package contents without contributor governance files: exit=%d record=%s", exitCode, string(encoded))
	}
	for _, required := range []string{"dist/agentic-proofkit", "proofkit/cli-contract.v2.json", "LICENSE"} {
		input := validExternalConsumerInput(t)
		packRecord := input["evidence"].(map[string]any)["packMetadata"].(map[string]any)["records"].([]any)[0].(map[string]any)
		packRecord["files"] = packedFileRecordsExcept(required)
		record, exitCode, err := Build(input)
		if err != nil {
			t.Fatalf("Build() without %s error=%v", required, err)
		}
		encoded, _ := json.Marshal(record)
		if exitCode == 0 || !strings.Contains(string(encoded), "npm pack metadata missing required packed file: "+required) {
			t.Fatalf("Build() admitted pack metadata without %s: exit=%d record=%s", required, exitCode, string(encoded))
		}
	}
}

func TestConsumerRequiresPrettyAuthorityDigest(t *testing.T) {
	input := validExternalConsumerInput(t)
	record, code, err := releaseauthority.Build(input["input"].(map[string]any)["releaseAuthorityInput"])
	if err != nil || code != 0 {
		t.Fatalf("authority: %d %v", code, err)
	}
	pretty, err := stablejson.MarshalLayout(record.JSONValue(), stablejson.LayoutPretty)
	if err != nil || len(pretty) == 0 || pretty[len(pretty)-1] != '\n' {
		t.Fatalf("pretty framing: %v", err)
	}
	compact, err := stablejson.MarshalLayout(record.JSONValue(), stablejson.LayoutCompact)
	if err != nil {
		t.Fatal(err)
	}
	proof := input["evidence"].(map[string]any)["consumerProof"].(map[string]any)
	for _, tc := range []struct {
		name string
		wire []byte
		want int
	}{
		{"pretty", pretty, 0}, {"compact", compact, 1}, {"without newline", pretty[:len(pretty)-1], 1},
	} {
		proof["releaseAuthorityOutputSha256"] = fmt.Sprintf("%x", sha256.Sum256(tc.wire))
		result, code, err := Build(input)
		if err != nil || code != tc.want {
			t.Fatalf("%s exit %d: %v", tc.name, code, err)
		}
		if code != 0 && (len(result.RuleResults) != 1 || !strings.Contains(result.RuleResults[0].Message, "releaseAuthorityOutputSha256")) {
			t.Fatalf("unrelated refusal %v", result.RuleResults)
		}
	}
}
