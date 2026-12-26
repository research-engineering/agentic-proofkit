package deploymentevidenceadmission

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/research-engineering/agentic-proofkit/internal/testsupport/commandcoverage"
)

func TestBuildAdmitsCandidateEvidenceAndRejectsUnpinnedImages(t *testing.T) {
	commandcoverage.SemanticRoute(t, "proofkit.command_coverage.source_oracle.v1.094704258305539434923641925385994047558037254453527095265999848506667453675409")
	record, exitCode, err := Build(validDeploymentEvidenceInput())
	if err != nil {
		t.Fatalf("Build() error=%v", err)
	}
	if exitCode != 0 || record.State != "passed" {
		t.Fatalf("Build() exit=%d state=%s, want passed", exitCode, record.State)
	}

	input := validDeploymentEvidenceInput()
	fact := input["evidence"].(map[string]any)["facts"].([]any)[0].(map[string]any)
	fact["imageRefs"] = []any{"registry.example.test/proofkit:latest"}
	record, exitCode, err = Build(input)
	if err != nil {
		t.Fatalf("Build() unpinned image error=%v", err)
	}
	encoded, _ := json.Marshal(record)
	if exitCode == 0 || record.State != "failed" || !strings.Contains(string(encoded), "must be pinned by digest with @sha256") {
		t.Fatalf("Build() accepted unpinned image ref: exit=%d record=%s", exitCode, string(encoded))
	}
}

func TestBuildKeepsOriginalPositionsInNestedEvidenceDiagnostics(t *testing.T) {
	input := validDeploymentEvidenceInput()
	evidence := input["evidence"].(map[string]any)
	firstFact := evidence["facts"].([]any)[0]
	secondFact := map[string]any{
		"factId": "deployment.next",
		"urls": []any{
			nil, map[string]any{"endpointId": "ok", "endpointKind": "stable", "url": "https://example.test"},
			nil, map[string]any{"endpointKind": "stable", "url": "https://example.test"},
		},
	}
	evidence["facts"] = []any{nil, firstFact, nil, secondFact}
	record, code, err := Build(input)
	if err != nil || code != 1 || record.State != "blocked" || record.Summary["factCount"] != 2 || record.Summary["endpointCount"] != 2 {
		t.Fatalf("wrong shape or counts: exit=%d err=%v record=%v", code, err, record)
	}
	want := []any{
		"evidence.facts[0] must be an object",
		"evidence.facts[2] must be an object",
		"evidence.facts[3].kind must be non-empty text",
		"evidence.facts[3].urls[0] must be an object",
		"evidence.facts[3].urls[2] must be an object",
		"evidence.facts[3].urls[3].endpointId must be non-empty text",
	}
	if got := record.Diagnostics[0].Value.([]any); !slices.Equal(got, want) {
		t.Fatalf("original positions lost: got %v, want %v", got, want)
	}
}

func TestBuildKeepsOriginalPositionsInUnsortedEvidenceLists(t *testing.T) {
	input := validDeploymentEvidenceInput()
	fact := input["evidence"].(map[string]any)["facts"].([]any)[0].(map[string]any)
	commit := strings.Repeat("f", 40)
	fact["sourceCommits"] = []any{commit, commit, "bad"}
	record, code, err := Build(input)
	if err != nil || code != 1 || record.State != "failed" {
		t.Fatalf("expected a commit failure: exit=%d err=%v record=%v", code, err, record)
	}
	want := []any{"evidence.facts[0].sourceCommits[2] must be a 40-character lowercase git commit SHA"}
	if got := record.Diagnostics[1].Value.([]any); !slices.Equal(got, want) {
		t.Fatalf("wrong source commit position: got %v, want %v", got, want)
	}
}

func TestDeploymentKeepsIndependentFindingsInMixedLists(t *testing.T) {
	const prefix = "evidence.facts[0]."
	for _, tc := range []struct {
		field  string
		values []any
		block  string
		fail   string
	}{
		{"sourceCommits", []any{"bad", nil}, "[1]", "[0] must be a 40-character lowercase git commit SHA"},
		{"sourceCommits", []any{nil, "bad"}, "[0]", "[1] must be a 40-character lowercase git commit SHA"},
		{"imageRefs", []any{false, "example.test/app:latest"}, "[0]", "[1] must be pinned by digest with @sha256:<64 hex>"},
		{"refs", []any{"localhost/build", " "}, "[1]", "[0] must not use local, loopback, or temporary development evidence"},
		{"sourceCommits", []any{nil, strings.Repeat("a", 40)}, "[0]", ""},
	} {
		t.Run(tc.field+tc.block, func(t *testing.T) {
			input := validDeploymentEvidenceInput()
			fact := input["evidence"].(map[string]any)["facts"].([]any)[0].(map[string]any)
			delete(fact, "imageRefs")
			delete(fact, "sourceCommits")
			fact[tc.field] = tc.values
			record, code, err := Build(input)
			if err != nil || code != 1 {
				t.Fatalf("exit=%d err=%v", code, err)
			}
			blockers := []any{prefix + tc.field + tc.block + " must be non-empty text"}
			failures := []any{}
			state, safety := "blocked", "passed"
			if tc.fail != "" {
				failures = append(failures, prefix+tc.field+tc.fail)
				state, safety = "failed", "failed"
			}
			if record.State != state || record.RuleResults[1].Status != safety || record.RuleResults[2].Status != "failed" ||
				!slices.Equal(record.Diagnostics[0].Value.([]any), blockers) || !slices.Equal(record.Diagnostics[1].Value.([]any), failures) {
				t.Fatalf("mixed evidence: state=%s diagnostics=%v", record.State, record.Diagnostics)
			}
		})
	}
	input := validDeploymentEvidenceInput()
	evidence := input["evidence"].(map[string]any)
	evidence["nonClaims"] = append(evidence["nonClaims"].([]any), nil)
	record, code, err := Build(input)
	if err != nil || code != 1 || record.State != "blocked" ||
		!slices.Equal(record.Diagnostics[0].Value.([]any), []any{"evidence.nonClaims[1] must be non-empty text"}) {
		t.Fatalf("valid claim alongside malformed text: exit=%d err=%v diagnostics=%v", code, err, record.Diagnostics)
	}
}

func TestDeploymentChecksEndpointPolicyIndependentlyOfURL(t *testing.T) {
	const prefix = "evidence.facts[0].urls[0]."
	for _, tc := range []struct{ kind, url, expires, want string }{
		{"temporary", "", "1979-12-31T23:59:59Z", "expiresAt must be after policy.endpointEvaluationTime"},
		{"temporary", "invalid", "1979-12-31T23:59:59Z", "expiresAt must be after policy.endpointEvaluationTime"},
		{"temporary", "", "1980-01-01T00:00:01Z", ""},
		{"stable", "", "1980-01-01T00:00:01Z", "expiresAt must be omitted for stable endpoints"},
	} {
		input := validDeploymentEvidenceInput()
		fact := input["evidence"].(map[string]any)["facts"].([]any)[0].(map[string]any)
		endpoint := map[string]any{"endpointId": "test", "endpointKind": tc.kind, "expiresAt": tc.expires}
		if tc.kind == "temporary" {
			endpoint["temporaryEndpointApprovalRef"], endpoint["replacementPlanRef"] = "approval", "plan"
		}
		if tc.url != "" {
			endpoint["url"] = tc.url
		}
		fact["urls"] = []any{endpoint}
		record, code, err := Build(input)
		if err != nil || code != 1 {
			t.Fatalf("exit=%d err=%v", code, err)
		}
		if tc.url == "" && !slices.Contains(record.Diagnostics[0].Value.([]any), prefix+"url must be non-empty text") {
			t.Fatalf("missing URL blocker: %v", record.Diagnostics)
		}
		if tc.want == "" {
			if record.State != "blocked" || record.RuleResults[1].Status != "passed" {
				t.Fatalf("unexpired without URL: state=%s diagnostics=%v", record.State, record.Diagnostics)
			}
		} else if record.State != "failed" || record.RuleResults[1].Status != "failed" || !slices.Contains(record.Diagnostics[1].Value.([]any), any(prefix+tc.want)) {
			t.Fatalf("%s URL %q: state=%s diagnostics=%v", tc.kind, tc.url, record.State, record.Diagnostics)
		}
	}
}

func TestBuildRedactsSecretLikeUnknownEvidenceFields(t *testing.T) {
	input := validDeploymentEvidenceInput()
	input["evidence"].(map[string]any)["api_key=ghp_secretvalue"] = "ignored"

	record, exitCode, err := Build(input)
	if err != nil {
		t.Fatalf("Build() error=%v", err)
	}
	if exitCode == 0 || record.State != "failed" {
		t.Fatalf("Build() exit=%d state=%s, want failed", exitCode, record.State)
	}
	encoded, err := json.Marshal(record)
	if err != nil {
		t.Fatalf("marshal record: %v", err)
	}
	text := string(encoded)
	if strings.Contains(text, "api_key") || strings.Contains(text, "ghp_secretvalue") {
		t.Fatalf("record leaked secret-like unsupported field name: %s", text)
	}
	if !strings.Contains(text, `"evidence has unsupported field(s): 1"`) {
		t.Fatalf("record missing fixed evidence stage and unsupported field count: %s", text)
	}
}

func TestBuildRejectsSecretLikeNestedEvidenceThroughSharedScanner(t *testing.T) {
	input := validDeploymentEvidenceInput()
	input["rawOperatorEvidence"] = []any{
		map[string]any{
			"evidenceRef": "operator.note",
			"payload": map[string]any{
				"nested": []any{
					map[string]any{"token": "Authorization: Bearer abcdefghijklmnop"},
				},
			},
		},
	}

	record, exitCode, err := Build(input)
	if err != nil {
		t.Fatalf("Build() error=%v", err)
	}
	if exitCode == 0 || record.State != "failed" {
		t.Fatalf("Build() exit=%d state=%s, want failed", exitCode, record.State)
	}
	encoded, err := json.Marshal(record)
	if err != nil {
		t.Fatalf("marshal record: %v", err)
	}
	text := string(encoded)
	if strings.Contains(text, "abcdefghijklmnop") || strings.Contains(text, "Authorization") {
		t.Fatalf("record leaked secret-shaped nested value: %s", text)
	}
	if !strings.Contains(text, "rawOperatorEvidence[0].payload.nested[0].token must not contain secret-shaped material") {
		t.Fatalf("record missing shared scanner path finding: %s", text)
	}
}

func TestBuildClassifiesTemporaryEndpointHosts(t *testing.T) {
	for _, test := range []struct {
		host      string
		temporary bool
	}{
		{"trycloudflare.com", true},
		{"demo.trycloudflare.com", true},
		{"demo.TRYCLOUDFLARE.COM", true},
		{"demo.trycloudflare.com.", true},
		{"demo.trycloudflare\u3002com", true},
		{"demo.trycloudflare\u3002com\u3002", true},
		{"demo.trycloudflare\uff0ecom", true},
		{"demo.\uff54\uff52\uff59cloudflare.com", true},
		{"nottrycloudflare.com", false},
		{"trycloudflare.com.example.test", false},
	} {
		input := validDeploymentEvidenceInput()
		fact := input["evidence"].(map[string]any)["facts"].([]any)[0].(map[string]any)
		fact["urls"] = []any{map[string]any{
			"endpointId":   "proofkit.test.endpoint",
			"endpointKind": "stable",
			"url":          "https://" + test.host + "/proof",
		}}
		record, exitCode, err := Build(input)
		if err != nil {
			t.Fatalf("Build(%q) error=%v", test.host, err)
		}
		if (exitCode != 0) != test.temporary {
			t.Fatalf("Build(%q) exit=%d state=%s, temporary=%t", test.host, exitCode, record.State, test.temporary)
		}
		if test.temporary {
			encoded, err := json.Marshal(record)
			if err != nil || !strings.Contains(string(encoded), "stable endpoint must not use a temporary endpoint host") {
				t.Fatalf("Build(%q) did not identify the temporary host: %s, error=%v", test.host, encoded, err)
			}
		}
	}
}

func TestCanonicalEndpointHostRejectsInvalidDNSLabels(t *testing.T) {
	for _, host := range []string{".", "bad..example.test"} {
		if value, err := canonicalEndpointHost(host); err == nil {
			t.Fatalf("canonicalEndpointHost(%q)=%q, want invalid host", host, value)
		}
	}
}

func TestPolicyRejectsDuplicateCanonicalTemporarySuffixes(t *testing.T) {
	for _, suffixes := range [][]any{
		{"TRYCLOUDFLARE.COM", "trycloudflare.com"},
		{"trycloudflare.com", "trycloudflare\u3002com"},
	} {
		input := validDeploymentEvidenceInput()
		input["policy"].(map[string]any)["temporaryEndpointHostSuffixes"] = suffixes
		if _, err := admitPolicy(input["policy"]); err == nil || !strings.Contains(err.Error(), "unique after DNS normalization") {
			t.Fatalf("admitPolicy(%v) error=%v, want canonical duplicate rejection", suffixes, err)
		}
	}
}

func TestBuildRejectsIDNAEquivalentLocalHost(t *testing.T) {
	input := validDeploymentEvidenceInput()
	fact := input["evidence"].(map[string]any)["facts"].([]any)[0].(map[string]any)
	fact["urls"] = []any{map[string]any{
		"endpointId":   "proofkit.test.endpoint",
		"endpointKind": "stable",
		"url":          "https://\uff4c\uff4f\uff43\uff41\uff4c\uff48\uff4f\uff53\uff54/proof",
	}}
	record, exitCode, err := Build(input)
	if err != nil || exitCode == 0 {
		t.Fatalf("Build() exit=%d error=%v, want local-host denial", exitCode, err)
	}
	encoded, err := json.Marshal(record)
	if err != nil || !strings.Contains(string(encoded), ".url must not be local or loopback") {
		t.Fatalf("Build() did not classify IDNA-equivalent localhost: %s, error=%v", encoded, err)
	}
}

func TestBuildRejectsCallerLocalIndicatorsAcrossDNSRepresentations(t *testing.T) {
	for _, test := range []struct {
		indicator string
		host      string
	}{
		{"b\u00fcro.example", "b\u00fcro.example"},
		{"b\u00fcro.example", "xn--bro-hoa.example"},
		{"b\u00fcro", "xn--meinbro-r2a.example"},
		{"xn--bro-hoa", "xn--meinbro-r2a.example"},
		{"bu\u0308ro", "xn--meinbro-r2a.example"},
		{"b\u00fcro.example.", "xn--meinbro-r2a.example."},
		{"b\u00fcro.example\u3002", "xn--meinbro-r2a.example."},
		{"xn--bro-hoa.example", "b\u00fcro.example"},
		{"internal.example.", "internal.example"},
	} {
		input := validDeploymentEvidenceInput()
		input["policy"].(map[string]any)["localRefIndicators"] = []any{test.indicator}
		fact := input["evidence"].(map[string]any)["facts"].([]any)[0].(map[string]any)
		fact["urls"] = []any{map[string]any{
			"endpointId": "proofkit.test.endpoint", "endpointKind": "stable",
			"url": "https://" + test.host + "/proof",
		}}
		record, exitCode, err := Build(input)
		if err != nil || exitCode == 0 {
			t.Fatalf("Build(%q, %q) exit=%d error=%v, want local-host denial", test.indicator, test.host, exitCode, err)
		}
		encoded, err := json.Marshal(record)
		if err != nil || !strings.Contains(string(encoded), ".url must not be local or loopback") {
			t.Fatalf("Build(%q, %q) failed for wrong reason: %s, error=%v", test.indicator, test.host, encoded, err)
		}
	}
}

func TestBuildDoesNotExpandRootDotIndicatorAcrossLabelBoundary(t *testing.T) {
	for _, test := range []struct {
		indicator string
		host      string
	}{
		{"internal.example.", "internal.examplez"},
		{"internal.example\u3002", "internal.examplez"},
		{"internal.example\uff0e", "internal.examplez"},
		{"internal.example\uff61", "internal.examplez"},
		{"b\u00fcro.example.", "xn--bro-hoa.examplez"},
	} {
		input := validDeploymentEvidenceInput()
		input["policy"].(map[string]any)["localRefIndicators"] = []any{test.indicator}
		fact := input["evidence"].(map[string]any)["facts"].([]any)[0].(map[string]any)
		fact["urls"] = []any{map[string]any{
			"endpointId": "proofkit.test.endpoint", "endpointKind": "stable",
			"url": "https://" + test.host + "/proof",
		}}
		record, exitCode, err := Build(input)
		if err != nil || exitCode != 0 || record.State != "passed" {
			t.Fatalf("Build(%q, %q) exit=%d state=%s error=%v, want passed", test.indicator, test.host, exitCode, record.State, err)
		}
	}
}

func TestBuildLocalIndicatorIsInvariantAcrossEquivalentHostRepresentations(t *testing.T) {
	for _, host := range []string{"bu\u0308ro.example", "b\u00fcro.example", "xn--bro-hoa.example"} {
		input := validDeploymentEvidenceInput()
		input["policy"].(map[string]any)["localRefIndicators"] = []any{"bu"}
		fact := input["evidence"].(map[string]any)["facts"].([]any)[0].(map[string]any)
		fact["urls"] = []any{map[string]any{
			"endpointId": "proofkit.test.endpoint", "endpointKind": "stable",
			"url": "https://" + host + "/proof",
		}}
		record, exitCode, err := Build(input)
		if err != nil || exitCode != 0 || record.State != "passed" {
			t.Fatalf("Build(%q) exit=%d state=%s error=%v, want passed", host, exitCode, record.State, err)
		}
	}
}

func TestBuildLocalIndicatorIsInvariantAcrossIPv6Spellings(t *testing.T) {
	for _, test := range []struct{ indicator, host string }{
		{"::1", "[0:0:0:0:0:0:0:1]"},
		{"0:0:0:0:0:0:0:1", "[::1]"},
	} {
		input := validDeploymentEvidenceInput()
		input["policy"].(map[string]any)["localRefIndicators"] = []any{test.indicator}
		fact := input["evidence"].(map[string]any)["facts"].([]any)[0].(map[string]any)
		fact["urls"] = []any{map[string]any{
			"endpointId": "proofkit.test.endpoint", "endpointKind": "stable",
			"url": "https://" + test.host + "/proof",
		}}
		record, exitCode, err := Build(input)
		if err != nil || exitCode == 0 || record.State != "failed" {
			t.Fatalf("Build(%q, %q) exit=%d state=%s error=%v, want local-host denial", test.indicator, test.host, exitCode, record.State, err)
		}
	}
}

func TestPolicyRejectsLocalIndicatorThatNormalizesToEmpty(t *testing.T) {
	for _, indicator := range []string{"\u00ad", "\u200b"} {
		input := validDeploymentEvidenceInput()
		input["policy"].(map[string]any)["localRefIndicators"] = []any{indicator}
		_, err := admitPolicy(input["policy"])
		if err == nil || !strings.Contains(err.Error(), "must not normalize to empty") || strings.Contains(err.Error(), indicator) {
			t.Fatalf("admitPolicy() error=%v, want non-disclosing empty-normalization rejection", err)
		}
	}
	input := validDeploymentEvidenceInput()
	input["policy"].(map[string]any)["localRefIndicators"] = []any{"\u00adnot-local"}
	fact := input["evidence"].(map[string]any)["facts"].([]any)[0].(map[string]any)
	fact["urls"] = []any{map[string]any{
		"endpointId": "proofkit.test.endpoint", "endpointKind": "stable",
		"url": "https://public.example/proof",
	}}
	record, exitCode, err := Build(input)
	if err != nil || exitCode != 0 || record.State != "passed" {
		t.Fatalf("Build(nonempty normalized indicator) exit=%d state=%s error=%v, want passed", exitCode, record.State, err)
	}
}

func TestBuildAdmitsOnlyCalendarValidUTCExpiry(t *testing.T) {
	for _, test := range []struct {
		expiresAt string
		valid     bool
	}{
		{"2024-02-29T23:59:59Z", true},
		{"1990-12-31T23:59:60Z", true},
		{"2016-12-31T23:59:60.5Z", true},
		{"2025-02-29T23:59:59Z", false},
		{"1990-12-30T23:59:60Z", false},
		{"1990-12-31T22:59:60Z", false},
		{"2026-12-31T23:59:60Z", false},
		{"2026-02-31T25:61:61Z", false},
		{"2026-01-01T00:00:00+00:00", false},
	} {
		input := validDeploymentEvidenceInput()
		fact := input["evidence"].(map[string]any)["facts"].([]any)[0].(map[string]any)
		fact["urls"] = []any{map[string]any{
			"endpointId":                   "proofkit.test.endpoint",
			"endpointKind":                 "temporary",
			"url":                          "https://demo.trycloudflare.com/proof",
			"expiresAt":                    test.expiresAt,
			"temporaryEndpointApprovalRef": "proofkit.test.approval",
			"replacementPlanRef":           "proofkit.test.replacement",
		}}
		record, exitCode, err := Build(input)
		if err != nil {
			t.Fatalf("Build(%q) error=%v", test.expiresAt, err)
		}
		if (exitCode == 0) != test.valid {
			t.Fatalf("Build(%q) exit=%d state=%s, valid=%t", test.expiresAt, exitCode, record.State, test.valid)
		}
		if !test.valid {
			encoded, err := json.Marshal(record)
			if err != nil || !strings.Contains(string(encoded), ".expiresAt must be an RFC3339 UTC timestamp") {
				t.Fatalf("Build(%q) did not identify the invalid timestamp: %s, error=%v", test.expiresAt, encoded, err)
			}
		}
	}
}

func validDeploymentEvidenceInput() map[string]any {
	nonClaim := "Deployment evidence test fixture does not prove live deployment."
	return map[string]any{
		"schemaVersion": json.Number("1"),
		"admissionId":   "proofkit.test.deployment",
		"evidence": map[string]any{
			"schema":          "deployment.evidence.v1",
			"proofScope":      "local",
			"deploymentClaim": "candidate",
			"evidenceId":      "proofkit.test.evidence",
			"facts": []any{
				map[string]any{
					"factId":        "proofkit.test.fact",
					"kind":          "release_artifact",
					"sourceCommits": []any{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
					"imageRefs":     []any{"registry.example.test/proofkit@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
				},
			},
			"nonClaims": []any{nonClaim},
		},
		"policy": map[string]any{
			"endpointEvaluationTime":        "1980-01-01T00:00:00Z",
			"expectedDeploymentClaim":       "candidate",
			"expectedEvidenceSchema":        "deployment.evidence.v1",
			"expectedProofScope":            "local",
			"forbiddenValueIndicators":      []any{},
			"localRefIndicators":            []any{"localhost", "127.0.0.1"},
			"requiredFactIds":               []any{"proofkit.test.fact"},
			"requiredFactKinds":             []any{"release_artifact"},
			"requiredNonClaims":             []any{nonClaim},
			"requireDigestPinnedImageRefs":  true,
			"requireLowercaseSourceCommits": true,
			"temporaryEndpointHostSuffixes": []any{"trycloudflare.com"},
		},
		"rawOperatorEvidence": []any{},
		"nonClaims":           []any{"Deployment evidence admission test fixture is not release proof."},
	}
}

func TestBuildChecksTemporaryEndpointExpiryAgainstAdmittedTime(t *testing.T) {
	for _, item := range []struct{ clock, expires, want string }{
		{"2020-01-01T00:00:00Z", "2001-01-01T00:00:00Z", "failed"},
		{"2020-01-01T00:00:00Z", "2020-01-01T00:00:00.000Z", "failed"},
		{"2016-12-31T23:59:59.999999999Z", "2016-12-31T23:59:60Z", "passed"},
		{"2020-01-01T00:00:00Z", "2020-01-01T00:00:00.000000001Z", "passed"},
		{"", "2020-01-01T00:00:00Z", "blocked"},
	} {
		input := validDeploymentEvidenceInput()
		policy := input["policy"].(map[string]any)
		if item.clock == "" {
			delete(policy, "endpointEvaluationTime")
		} else {
			policy["endpointEvaluationTime"] = item.clock
		}
		fact := input["evidence"].(map[string]any)["facts"].([]any)[0].(map[string]any)
		fact["urls"] = []any{map[string]any{
			"endpointId": "proofkit.test.endpoint", "endpointKind": "temporary",
			"url": "https://demo.trycloudflare.com/proof", "expiresAt": item.expires,
			"temporaryEndpointApprovalRef": "proofkit.test.approval", "replacementPlanRef": "proofkit.test.replacement",
		}}
		record, _, err := Build(input)
		if err != nil || record.State != item.want {
			t.Fatalf("clock=%q expiry=%q state=%q err=%v, want %q", item.clock, item.expires, record.State, err, item.want)
		}
	}
}

func TestBuildRejectsNonPublicIPLiterals(t *testing.T) {
	for _, host := range []string{"127.0.0.2", "[::1]", "0.0.0.0", "169.254.169.254", "10.0.0.5", "[::ffff:10.0.0.5]"} {
		input := validDeploymentEvidenceInput()
		fact := input["evidence"].(map[string]any)["facts"].([]any)[0].(map[string]any)
		fact["urls"] = []any{map[string]any{
			"endpointId": "proofkit.test.endpoint", "endpointKind": "stable", "url": "https://" + host + "/proof",
		}}
		record, exit, err := Build(input)
		if err != nil || exit != 1 || record.State != "failed" {
			t.Fatalf("host=%s exit=%d state=%q err=%v, want failed", host, exit, record.State, err)
		}
	}
}
