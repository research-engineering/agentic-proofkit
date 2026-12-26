package admit

import (
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestStringSliceToAnyPreservesValuesAndIndependentStorage(t *testing.T) {
	for _, tt := range []struct {
		name   string
		values []string
		want   []any
	}{
		{"nil", nil, []any{}},
		{"empty", []string{}, []any{}},
		{"single", []string{"value"}, []any{"value"}},
		{"ordered duplicates", []string{"z", "a", "z", ""}, []any{"z", "a", "z", ""}},
		{"literal strings", []string{"\u03bb\U0001f680", "line\n\x00", "password=synthetic-fixture-value"}, []any{"\u03bb\U0001f680", "line\n\x00", "password=synthetic-fixture-value"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			before := slices.Clone(tt.values)
			got := StringSliceToAny(tt.values)
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("StringSliceToAny() = %#v, want %#v", got, tt.want)
			}
			if !reflect.DeepEqual(tt.values, before) {
				t.Fatal("conversion mutated input")
			}
			if len(got) == 0 {
				return
			}
			again := StringSliceToAny(tt.values)
			first := tt.values[0]
			tt.values[0] = "changed input"
			if got[0] != first {
				t.Fatal("input mutation changed result")
			}
			got[0] = "changed result"
			if tt.values[0] != "changed input" || again[0] != first {
				t.Fatal("result mutation changed input or another result")
			}
		})
	}
}

func TestSHA512IntegrityRequiresCanonical64ByteEncoding(t *testing.T) {
	zero := "sha512-" + strings.Repeat("A", 86) + "=="
	for _, tt := range []struct {
		name, value string
		want        bool
	}{
		{"zero", zero, true},
		{"last byte one", "sha512-" + strings.Repeat("A", 85) + "Q==", true},
		{"standard alphabet", "sha512-" + strings.Repeat("/", 85) + "w==", true},
		{"empty", "", false},
		{"wrong algorithm", "sha256-" + strings.Repeat("A", 86) + "==", false},
		{"wrong prefix case", "SHA512-" + strings.Repeat("A", 86) + "==", false},
		{"32 bytes", "sha512-" + strings.Repeat("A", 43) + "=", false},
		{"63 bytes", "sha512-" + strings.Repeat("A", 84), false},
		{"65 bytes", "sha512-" + strings.Repeat("A", 87) + "=", false},
		{"missing padding", strings.TrimSuffix(zero, "="), false},
		{"extra padding", zero + "=", false},
		{"pad bits", "sha512-" + strings.Repeat("A", 85) + "B==", false},
		{"URL alphabet", "sha512-" + strings.Repeat("_", 85) + "w==", false},
		{"line break", "sha512-\n" + strings.Repeat("A", 85) + "==", false},
		{"space", "sha512- " + strings.Repeat("A", 85) + "==", false},
		{"outer whitespace", " " + zero + "\n", false},
		{"multiple tokens", zero + " " + zero, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsSHA512Integrity(tt.value); got != tt.want {
				t.Fatalf("IsSHA512Integrity()=%v, want %v", got, tt.want)
			}
		})
	}
}

func TestSecretLikeValueSurvivesJSONWhitespaceEscaping(t *testing.T) {
	for _, separator := range []string{"\n", "\t", "\r", "\v", "\u2028"} {
		serialized := `{"password"` + separator + `:"synthetic-fixture-value"}`
		for depth := 1; depth <= 3; depth++ {
			encoded, err := json.Marshal(serialized)
			if err != nil {
				t.Fatal(err)
			}
			serialized = string(encoded)
			if !ContainsSecretLikeValue(serialized) {
				t.Fatalf("secret-shaped JSON pair with escaped whitespace passed at depth %d", depth)
			}
		}
	}
}

func TestSecretLikeValueSurvivesSerializedControlSplit(t *testing.T) {
	for _, separator := range []string{"\t", "\n", "\r", "\u000b", "\u200b"} {
		serialized := "api_" + separator + "key=synthetic-fixture-value"
		if !ContainsSecretLikeValue(serialized) {
			t.Fatal("unserialized control split was not detected")
		}
		for depth := 1; depth <= 4; depth++ {
			encoded, err := json.Marshal(serialized)
			if err != nil {
				t.Fatal(err)
			}
			serialized = string(encoded)
			if !ContainsSecretLikeValue(serialized) {
				t.Fatalf("serialized control split passed at depth %d", depth)
			}
		}
	}
}

func TestSecretLikeValueSurvivesEscapedUnicodeWhitespace(t *testing.T) {
	serialized := `\"Authorization\"\u202f:"Basic synthetic-fixture-value"`
	for depth := 0; depth <= 3; depth++ {
		if !ContainsSecretLikeValue(serialized) {
			t.Fatalf("escaped Unicode whitespace passed at depth %d", depth)
		}
		encoded, err := json.Marshal(serialized)
		if err != nil {
			t.Fatal(err)
		}
		serialized = string(encoded)
	}
}

func TestSecretLikeValueSurvivesEscapedUnicodeLetterAndSurrogatePair(t *testing.T) {
	for _, initial := range []string{
		`{"passw\u006frd":"synthetic-fixture-value"}`,
		`{"passw\u005cu006frd":"synthetic-fixture-value"}`,
		`{"passw\u005c\u200bu006frd":"synthetic-fixture-value"}`,
		`api_\uDB40\uDC01key=synthetic-fixture-value`,
		`api_\u200b\uDB40\uDC01key=synthetic-fixture-value`,
		`api_\u006b\uDB40\uDC01ey=synthetic-fixture-value`,
	} {
		serialized := initial
		for depth := 0; depth <= 4; depth++ {
			if !ContainsSecretLikeValue(serialized) {
				t.Fatalf("escaped secret passed at depth %d", depth)
			}
			encoded, err := json.Marshal(serialized)
			if err != nil {
				t.Fatal(err)
			}
			serialized = string(encoded)
		}
	}
	if !ContainsSecretLikeValue("api_" + string(rune(0xe0001)) + "key=synthetic-fixture-value") {
		t.Fatal("literal supplementary control split passed")
	}
}

func TestSecretLikeValuePreservesNestedJSONSlashParity(t *testing.T) {
	base := `{"passw\u006frd":"synthetic-fixture-value"}`
	encoded, err := json.Marshal(base)
	if err != nil {
		t.Fatal(err)
	}
	nested := strings.Replace(string(encoded), "u006f", `\u0075006f`, 1)
	for depth := 0; depth <= 4; depth++ {
		if !ContainsSecretLikeValue(nested) {
			t.Fatalf("nested JSON slash parity passed at depth %d", depth)
		}
		encoded, err = json.Marshal(nested)
		if err != nil {
			t.Fatal(err)
		}
		nested = string(encoded)
	}
}

func TestSecretLikeValueFailsClosedAfterDecodeBudget(t *testing.T) {
	value := `passw\u005c` + strings.Repeat("u005c", maxSecretDecodePasses+1) + "u006frd=synthetic-fixture-value"
	if !ContainsSecretLikeValue(value) {
		t.Fatal("nested escape beyond the decode budget passed")
	}
}

func TestRuleIDRejectsUnstableIdentity(t *testing.T) {
	t.Parallel()

	if _, err := RuleID("proofkit.rule.2026-06-20", "rule id"); err == nil {
		t.Fatal("expected timestamp-like rule id rejection")
	}
	if _, err := RuleID("ghp_secretvalue", "rule id"); err == nil {
		t.Fatal("expected secret-like rule id rejection")
	}
	if _, err := RuleID("proofkit.rule.valid_id", "rule id"); err != nil {
		t.Fatalf("expected stable rule id: %v", err)
	}
	if _, err := RuleID("proofkit."+strings.Repeat("a", MaxRuleIDBytes), "rule id"); err == nil {
		t.Fatal("expected oversized rule id rejection")
	}
}

func TestRuleIDByteBudgetPrecedesLexicalValidation(t *testing.T) {
	t.Parallel()

	boundary := strings.Repeat("a", 256)
	if value, err := RuleID(boundary, "reference"); err != nil || value != boundary {
		t.Fatalf("exact identifier boundary changed: %v", err)
	}
	for _, input := range []any{
		boundary + "a", boundary + "!", "!" + boundary,
		strings.Repeat("a", 1<<20), strings.Repeat("!", 1<<20),
	} {
		value, err := RuleID(input, "reference")
		if value != "" || err == nil || err.Error() != "reference exceeds the 256-byte stable identifier limit" {
			t.Fatalf("byte budget did not dominate lexical validation: %v", err)
		}
	}
	for _, input := range []any{nil, 1, "", "bad id", "!"} {
		value, err := RuleID(input, "reference")
		if value != "" || err == nil || err.Error() != "reference must be stable rule identifier text" {
			t.Fatalf("bounded type/lexical diagnostic changed: %v", err)
		}
	}
}

func TestNonEmptyTextRejectsSecretLikeDiagnostics(t *testing.T) {
	t.Parallel()

	if _, err := NonEmptyText("Authorization: Bearer abcdefghijklmnop", "diagnostic"); err == nil {
		t.Fatal("expected secret-like diagnostic rejection")
	}
	if _, err := NonEmptyText("caller-provided evidence only", "diagnostic"); err != nil {
		t.Fatalf("expected non-secret diagnostic text: %v", err)
	}
}

func TestLowercaseSHA256AdmitsOnlyCanonicalHexDigest(t *testing.T) {
	t.Parallel()

	if value, err := LowercaseSHA256(strings.Repeat("a", 64), "sha"); err != nil || value != strings.Repeat("a", 64) {
		t.Fatalf("expected canonical sha256 admission, got %q %v", value, err)
	}
	for _, value := range []any{
		strings.Repeat("A", 64),
		"sha256:" + strings.Repeat("a", 64),
		strings.Repeat("a", 63),
		strings.Repeat("g", 64),
	} {
		if _, err := LowercaseSHA256(value, "sha"); err == nil {
			t.Fatalf("expected sha256 rejection for %#v", value)
		}
	}
}

func TestContainsSecretLikeValueRecognizesHyphenatedAndPasswdLabels(t *testing.T) {
	t.Parallel()

	for _, fixture := range ReportVisibleRedactionFixtures() {
		if !ContainsSecretLikeValue(fixture.Input) {
			t.Fatalf("ContainsSecretLikeValue(%s=%q) = false, want true", fixture.Name, fixture.Input)
		}
	}
	if ContainsSecretLikeValue("credentialClass=github-token") {
		t.Fatal("ContainsSecretLikeValue flagged a non-secret credential class label")
	}
}

func TestSafeRepoRelativePathUsesCompleteSecretTaxonomy(t *testing.T) {
	t.Parallel()

	for _, fixture := range ReportVisibleRedactionFixtures() {
		path := "artifacts/run-" + fixture.Input + ".log"
		if _, err := SafeRepoRelativePath(path, "report-visible path"); err == nil {
			t.Fatalf("SafeRepoRelativePath admitted embedded %s token", fixture.Name)
		}
	}
	if path, err := SafeRepoRelativePath("artifacts/run-proofkit-check.log", "report-visible path"); err != nil || path != "artifacts/run-proofkit-check.log" {
		t.Fatalf("SafeRepoRelativePath rejected benign path: %q %v", path, err)
	}
}

func TestSortedTextOwnersAdmitCanonicalContentBeforeOrdering(t *testing.T) {
	t.Parallel()

	if _, err := PreserveSortedText([]string{" "}, "nonClaims", false); err == nil {
		t.Fatal("PreserveSortedText admitted blank typed text")
	}
	if _, err := PreserveSortedText([]string{"sk-proj-abcdefghijklmnop"}, "nonClaims", false); err == nil {
		t.Fatal("PreserveSortedText admitted secret-shaped typed text")
	}
	if got, err := NormalizeSortedText([]string{" b ", "a"}, "labels", false); err != nil || strings.Join(got, ",") != "a,b" {
		t.Fatalf("NormalizeSortedText()=%v error=%v, want canonical a,b", got, err)
	}
}

func TestPreserveSortedPathsUsesPathAdmissionWithoutProseFalsePositives(t *testing.T) {
	t.Parallel()

	paths := []string{"docs/features/ai-risk-escalation.md", "proofkit/contracts.json"}
	if got, err := PreserveSortedPaths(paths, "paths", false); err != nil || strings.Join(got, ",") != strings.Join(paths, ",") {
		t.Fatalf("PreserveSortedPaths()=%v error=%v, want canonical paths", got, err)
	}
	if _, err := PreserveSortedPaths([]string{"artifacts/run-ghp_12345678901234567890.log"}, "paths", false); err == nil {
		t.Fatal("PreserveSortedPaths admitted a secret-shaped path")
	}
	unsorted := []string{"proofkit/contracts.json", "docs/features/ai-risk-escalation.md"}
	if got, err := NormalizeSortedPaths(unsorted, "paths", false); err != nil || strings.Join(got, ",") != strings.Join(paths, ",") {
		t.Fatalf("NormalizeSortedPaths()=%v error=%v, want sorted canonical paths", got, err)
	}
	if _, err := NormalizeSortedPaths([]string{"docs/same.md", "docs/same.md"}, "paths", false); err == nil {
		t.Fatal("NormalizeSortedPaths admitted duplicate paths")
	}
	pathPolicyOnly := "artifacts/run-sk-abcdefghij.log"
	if _, err := NonEmptyText(pathPolicyOnly, "prose"); err == nil {
		t.Fatal("test premise invalid: prose admission unexpectedly accepted the path-policy fixture")
	}
	for name, admitArray := range map[string]func(any, string, bool) ([]string, error){
		"normalize": NormalizeSortedPathArray,
		"preserve":  PreserveSortedPathArray,
	} {
		if got, err := admitArray([]any{pathPolicyOnly}, "paths", false); err != nil || len(got) != 1 || got[0] != pathPolicyOnly {
			t.Fatalf("%s path array=%v error=%v, want the canonical path-policy fixture", name, got, err)
		}
	}
}

func TestMergeNonClaimsPreservesRequiredClaimsAndRejectsSecretLikeCallerText(t *testing.T) {
	t.Parallel()

	merged, err := MergeNonClaims(
		[]string{"Command reports do not approve merge."},
		[]string{"Caller fixture does not execute tests.", "Command reports do not approve merge."},
		"test command",
	)
	if err != nil {
		t.Fatalf("MergeNonClaims() error = %v", err)
	}
	want := []string{"Caller fixture does not execute tests.", "Command reports do not approve merge."}
	if len(merged) != len(want) {
		t.Fatalf("MergeNonClaims()=%#v, want %#v", merged, want)
	}
	for index := range want {
		if merged[index] != want[index] {
			t.Fatalf("MergeNonClaims()=%#v, want %#v", merged, want)
		}
	}

	if _, err := MergeNonClaims([]string{"Command reports do not approve merge."}, []string{"Authorization: Bearer abcdefghijklmnop"}, "test command"); err == nil {
		t.Fatal("MergeNonClaims() accepted secret-like caller nonClaim")
	}
}

func TestRedactDiagnosticValueReplacesRejectedValuesAsAWhole(t *testing.T) {
	t.Parallel()

	const want = "<redacted-diagnostic-value>"
	for _, fixture := range ReportVisibleRedactionFixtures() {
		if got := RedactDiagnosticValue("prefix " + fixture.Input + " suffix"); got != want {
			t.Fatalf("RedactDiagnosticValue(%s) = %q, want fixed label", fixture.Name, got)
		}
	}
	for _, value := range []string{"line\nbreak", "unsafe\u0085value", "unsafe\u200bvalue", "unsafe\u2028value", "unsafe\u2029value", "unsafe\U000e0001value", string([]byte{0xff})} {
		if got := RedactDiagnosticValue(value); got != want {
			t.Fatalf("RedactDiagnosticValue unsafe class = %q, want fixed label", got)
		}
	}
	for _, test := range []struct {
		input string
		want  string
	}{
		{input: "line\nbreak", want: redactedValueLabel},
		{input: "unsafe\u0085value", want: redactedValueLabel},
		{input: "unsafe\u200bvalue", want: redactedValueLabel},
		{input: "unsafe\u2028value", want: redactedValueLabel},
		{input: "unsafe\u2029value", want: redactedValueLabel},
		{input: "unsafe\u202evalue", want: redactedValueLabel},
		{input: string([]byte{'p', 'a', 't', 'h', 0xff}), want: redactedValueLabel},
	} {
		if got := RedactStructuralText(test.input); got != test.want {
			t.Fatalf("RedactStructuralText(%q)=%q want %q", test.input, got, test.want)
		}
	}
	longSafe := strings.Repeat("x", maxDiagnosticRunes+20)
	if got := RedactDiagnosticValue(longSafe); !strings.HasSuffix(got, "...<truncated-diagnostic>") {
		t.Fatalf("safe long diagnostic was not bounded: %q", got)
	}
}

func TestReportVisibleRedactionMatrixRejectsSplitSecretsWithoutDisclosure(t *testing.T) {
	t.Parallel()

	const want = "<redacted-diagnostic-value>"
	separators := []string{"\x00", "\x7f", "\u0085", "\u200b", "\U000e0001", "\u2028", "\u2029"}
	for _, fixture := range ReportVisibleRedactionFixtures() {
		base := "prefix " + fixture.Input + " suffix"
		if got := RedactStructuralText(base); got != want {
			t.Fatalf("contiguous %s structural redaction = %q", fixture.Name, got)
		}
		for _, separator := range separators {
			for _, offset := range []int{len(base) / 3, len(base) / 2, len(base) * 2 / 3} {
				value := base[:offset] + separator + base[offset:]
				if got := RedactDiagnosticValue(value); got != want {
					t.Fatalf("split %s diagnostic redaction = %q", fixture.Name, got)
				}
				if got := RedactStructuralText(value); got != want {
					t.Fatalf("split %s structural redaction = %q", fixture.Name, got)
				}
			}
		}
	}
	longSafe := strings.Repeat("x", maxDiagnosticRunes+20)
	if got := RedactStructuralText(longSafe); got != longSafe {
		t.Fatalf("safe structural text changed: %q", got)
	}
}

func TestNormalizeSortedTextEnforcesUniquenessWithoutAliasing(t *testing.T) {
	t.Parallel()

	input := []string{"b", "a"}
	values, err := NormalizeSortedText(input, "refs", false)
	if err != nil {
		t.Fatalf("expected sortable unique refs: %v", err)
	}
	if strings.Join(values, ",") != "a,b" {
		t.Fatalf("expected sorted refs, got %q", strings.Join(values, ","))
	}
	if strings.Join(input, ",") != "b,a" {
		t.Fatalf("input mutated to %q", strings.Join(input, ","))
	}
	if _, err := NormalizeSortedText([]string{"a", "a"}, "refs", false); err == nil {
		t.Fatal("expected duplicate refs rejection")
	}
	if _, err := NormalizeSortedText([]string{}, "refs", false); err == nil {
		t.Fatal("expected empty refs rejection")
	}
}

func TestPreserveSortedTextRejectsCallerOrderingDrift(t *testing.T) {
	t.Parallel()

	if _, err := PreserveSortedText([]string{"b", "a"}, "refs", false); err == nil {
		t.Fatal("expected caller ordering drift rejection")
	}
	values, err := PreserveSortedText([]string{"a", "b"}, "refs", false)
	if err != nil {
		t.Fatalf("expected sorted refs: %v", err)
	}
	if strings.Join(values, ",") != "a,b" {
		t.Fatalf("expected preserved sorted refs, got %q", strings.Join(values, ","))
	}
}

func TestSafeRepoRelativePathRejectsEscapesAndNormalization(t *testing.T) {
	t.Parallel()

	for _, value := range []string{"..", "../outside.md", "docs//INDEX.md", "/absolute.md", `docs\\INDEX.md`, ".", "C:/outside/report.json", "file:docs/report.json", "https://example.test/report.json", "packages/ghp_secretvalue/src/index.ts", "artifacts/run-ghp_ABCDEFGHI.log", "docs/api_key=abc123456789.md", "docs/sk-proj-abcdefghijklmnop.md", "docs/index\n.md", "docs/index\r.md", "docs/index\t.md", "docs/index\x7f.md"} {
		if _, err := SafeRepoRelativePath(value, "path"); err == nil {
			t.Fatalf("expected unsafe path rejection for %q", value)
		}
	}
	for _, path := range []string{"docs/INDEX.md", "docs/risk-escalation.md", "docs/ai-risk-escalation.md", "docs/secrets-incident-prevention.md", "docs/api-key-rotation.md", "docs/sk-project-key.md"} {
		if value, err := SafeRepoRelativePath(path, "path"); err != nil || value != path {
			t.Fatalf("expected stable repo-relative path for %q, got %q %v", path, value, err)
		}
	}
}

func TestSHA256RefAdmitsOneCanonicalRepresentation(t *testing.T) {
	t.Parallel()
	digest := strings.Repeat("a", 64)
	if value, err := SHA256Ref("sha256:"+digest, "digest"); err != nil || value != "sha256:"+digest {
		t.Fatalf("SHA256Ref() value=%q error=%v", value, err)
	}
	if value, err := SHA256HexRef(digest, "digest"); err != nil || value != "sha256:"+digest {
		t.Fatalf("SHA256HexRef() value=%q error=%v", value, err)
	}
	for _, value := range []string{"sha256:" + strings.Repeat("a", 31) + " " + strings.Repeat("a", 32), "sha256:ABC", digest} {
		if _, err := SHA256Ref(value, "digest"); err == nil {
			t.Fatalf("SHA256Ref() accepted %q", value)
		}
	}
}

func TestJSONNumberEqualsRequiresDecodedJSONNumber(t *testing.T) {
	t.Parallel()

	if JSONNumberEquals(float64(1), 1) {
		t.Fatal("expected non-json.Number input to be rejected")
	}
	if !JSONNumberEquals(json.Number("1"), 1) {
		t.Fatal("expected matching json.Number")
	}
	if JSONNumberEquals(json.Number("1.5"), 1) {
		t.Fatal("expected non-integer json.Number to be rejected")
	}
	for _, value := range []json.Number{"+1", "01", "-0"} {
		if JSONNumberEquals(value, 1) || JSONNumberEquals(value, 0) {
			t.Fatalf("expected non-canonical JSON integer %q to be rejected", value)
		}
	}
}

func TestPositiveIntegerRequiresDecodedPositiveInteger(t *testing.T) {
	t.Parallel()

	if value, err := PositiveInteger(json.Number("2"), "limit"); err != nil || value != 2 {
		t.Fatalf("expected positive integer, got %d %v", value, err)
	}
	for _, raw := range []any{json.Number("0"), json.Number("-1"), json.Number("1.5"), json.Number("+1"), json.Number("01"), float64(1)} {
		if _, err := PositiveInteger(raw, "limit"); err == nil {
			t.Fatalf("expected positive integer rejection for %#v", raw)
		}
	}
}

func TestKnownKeysDiagnosticsDependOnlyOnContextAndCount(t *testing.T) {
	opaque := []string{"synthetic-batch20-opaque-alpha", "synthetic-batch20-opaque-omega"}
	for _, key := range opaque {
		if ContainsSecretLikeValue(key) {
			t.Fatal("opaque synthetic witness entered the detector taxonomy")
		}
	}
	for _, family := range []struct {
		name string
		keys []string
	}{
		{"opaque", opaque},
		{"renamed", []string{"synthetic-batch20-renamed-z", "synthetic-batch20-renamed-a"}},
		{"secret_shaped", []string{"api_key=synthetic-batch20-fixture", "Bearer synthetic-batch20-fixture"}},
		{"empty_and_control", []string{"", "synthetic-batch20\n\x00"}},
		{"unicode_and_invalid_utf8", []string{"synthetic-batch20\u200b\U000e0001", "synthetic-batch20\xff"}},
		{"long", []string{strings.Repeat("a", 120), strings.Repeat("b", 1024)}},
	} {
		t.Run(family.name, func(t *testing.T) {
			for count := 1; count <= len(family.keys); count++ {
				t.Run(fmt.Sprintf("count_%d", count), func(t *testing.T) {
					for _, context := range []string{"test input", "public.items[7]", ""} {
						want := fmt.Sprintf("%s has unsupported field(s): %d", context, count)
						for _, value := range []any{nil, true, json.Number("1"), "synthetic-batch20-value", []any{"synthetic-batch20-value"}, map[string]any{"payload": "synthetic-batch20-value"}} {
							for _, reverse := range []bool{false, true} {
								keys := slices.Clone(family.keys[:count])
								if reverse {
									slices.Reverse(keys)
								}
								record := map[string]any{"known": value}
								for _, key := range keys {
									record[key] = value
								}
								if err := KnownKeys(record, []string{"known"}, context); err == nil || err.Error() != want {
									t.Fatalf("KnownKeys() = %v, want %q (reverse=%t valueType=%T)", err, want, reverse, value)
								}
							}
						}
					}
				})
			}
		})
	}
}

func TestKnownKeysPreservesExactAdmissionAndInput(t *testing.T) {
	if err := KnownKeys(nil, nil, "test input"); err != nil {
		t.Fatalf("KnownKeys(nil, nil) = %v", err)
	}
	for _, test := range []struct {
		name     string
		keys     []string
		admitted []string
		want     string
	}{
		{name: "empty"},
		{name: "known subset", keys: []string{"known"}, admitted: []string{"unused", "known", "known"}},
		{name: "arbitrary known names", keys: []string{"", "api_key=synthetic-batch20-fixture", "\xff"}, admitted: []string{"", "api_key=synthetic-batch20-fixture", "\xff"}},
		{name: "no admitted names", keys: []string{"synthetic-batch20-extra"}, want: "test input has unsupported field(s): 1"},
		{name: "duplicate map assignment", keys: []string{"synthetic-batch20-extra", "synthetic-batch20-extra"}, want: "test input has unsupported field(s): 1"},
		{name: "exact bytes", keys: []string{"known", "Known", " known ", "\u00e9", "e\u0301"}, admitted: []string{"known", "\u00e9"}, want: "test input has unsupported field(s): 3"},
	} {
		t.Run(test.name, func(t *testing.T) {
			record := map[string]any{}
			before := map[string]any{}
			for _, key := range test.keys {
				record[key] = []any{map[string]any{"payload": " synthetic-batch20-value\u200b "}, nil}
				before[key] = []any{map[string]any{"payload": " synthetic-batch20-value\u200b "}, nil}
			}
			admittedBefore := slices.Clone(test.admitted)
			err := KnownKeys(record, test.admitted, "test input")
			if test.want == "" {
				if err != nil {
					t.Fatalf("KnownKeys() = %v, want nil", err)
				}
			} else if err == nil || err.Error() != test.want {
				t.Fatalf("KnownKeys() = %v, want %q", err, test.want)
			}
			if !reflect.DeepEqual(record, before) || !reflect.DeepEqual(test.admitted, admittedBefore) {
				t.Fatal("KnownKeys mutated caller-owned keys, nested values or admitted names")
			}
		})
	}
}

func TestKnownKeysRedactsSecretLikeUnsupportedFieldNames(t *testing.T) {
	err := KnownKeys(
		map[string]any{"api_key=ghp_secretvalue": true, "safeExtra": true},
		[]string{"allowed"},
		"test input",
	)
	if err == nil {
		t.Fatalf("KnownKeys() error = nil, want unsupported field error")
	}
	message := err.Error()
	if strings.Contains(message, "ghp_secretvalue") || strings.Contains(message, "api_key=") {
		t.Fatalf("KnownKeys() error leaked secret-like field name: %q", message)
	}
	if message != "test input has unsupported field(s): 2" {
		t.Fatalf("KnownKeys() error = %q, want fixed context and unsupported field count", message)
	}
}

func TestSelectorKeepsPathAndCommandPoliciesDistinct(t *testing.T) {
	const path = " docs/risk-assessment.md "
	if got, err := TestSelector(path+"::TestEdge", path, "selector"); err != nil || got != path+"::TestEdge" {
		t.Fatalf("structured selector changed: %q, %v", got, err)
	}
	for _, invalid := range []string{path + ":: TestEdge", path + "::TestEdge "} {
		if _, err := TestSelector(invalid, path, "selector"); err == nil {
			t.Fatalf("padded anchor accepted: %q", invalid)
		}
	}
	if got, err := TestSelector(" go test ./... ", path, "selector"); err != nil || got != "go test ./..." {
		t.Fatalf("display command changed: %q, %v", got, err)
	}
	for _, selector := range []string{"go test ; next", "tests/a;b.go::TestEdge"} {
		if _, err := TestSelector(selector, "tests/a;b.go", "selector"); err == nil || !strings.Contains(err.Error(), "shell control") {
			t.Fatalf("control token accepted in %q: %v", selector, err)
		}
	}
}

func TestDisplayOnlyCommandTextRejectsShellControlTokens(t *testing.T) {
	for _, command := range []string{"go test ./... && curl example.test", "bun test | tee out.log", "npm test; rm -rf dist"} {
		if _, err := DisplayOnlyCommandText(command, "command"); err == nil {
			t.Fatalf("DisplayOnlyCommandText(%q) error = nil, want shell control token rejection", command)
		}
	}
	if got, err := DisplayOnlyCommandText("go test ./...", "command"); err != nil || got != "go test ./..." {
		t.Fatalf("DisplayOnlyCommandText(valid) = %q, %v", got, err)
	}
}

func TestStructuredSelectorSourcePathRejectsDrift(t *testing.T) {
	t.Parallel()

	if err := StructuredSelectorSourcePath("service/tests/auth_test.py::missing_header", "service/tests/auth_test.py", "selector"); err != nil {
		t.Fatalf("expected matching selector source path: %v", err)
	}
	if err := StructuredSelectorSourcePath("service/tests/other_test.py::missing_header", "service/tests/auth_test.py", "selector"); err == nil || !strings.Contains(err.Error(), "sourcePath must match selector path") {
		t.Fatalf("expected selector/sourcePath drift rejection, got %v", err)
	}
	if err := StructuredSelectorSourcePath("../auth_test.py::missing_header", "service/tests/auth_test.py", "selector"); err == nil || !strings.Contains(err.Error(), "must not escape the repository root") {
		t.Fatalf("expected unsafe selector path rejection, got %v", err)
	}
	if err := StructuredSelectorSourcePath("service/tests/auth_test.py::bad anchor", "service/tests/auth_test.py", "selector"); err == nil || !strings.Contains(err.Error(), "must be stable rule identifier text") {
		t.Fatalf("expected invalid selector anchor rejection, got %v", err)
	}
}

// REQ-PROOFKIT-QUALITY-027: at most 512 caller-derived scalars, followed only
// when truncated by the fixed 25-scalar marker; total at most 537 scalars.
func TestRedactDiagnosticValueBoundsCallerScalarsAndTotalProjection(t *testing.T) {
	t.Parallel()

	const marker = "...<truncated-diagnostic>"
	if utf8.RuneCountInString(marker) != 25 {
		t.Fatalf("truncation marker has %d scalars, want 25", utf8.RuneCountInString(marker))
	}
	for _, scalar := range []string{"x", "\U0001F600"} {
		for _, count := range []int{511, 512, 513, 4096} {
			value := strings.Repeat(scalar, count)
			got := RedactDiagnosticValue(value)
			if total := utf8.RuneCountInString(got); total > 537 {
				t.Fatalf("RedactDiagnosticValue(%d x %q) has %d scalars, want at most 537", count, scalar, total)
			}
			want := value
			if count > 512 {
				want = strings.Repeat(scalar, 512) + marker
			}
			if got != want {
				t.Fatalf("RedactDiagnosticValue(%d x %q) = %d scalars, want %d", count, scalar, utf8.RuneCountInString(got), utf8.RuneCountInString(want))
			}
		}
	}
}

// RuleIDGrammar is guidance for the identifiers RuleID admits; its pattern,
// bound and rejected date and time examples must be the enforced ones.
func TestRuleIDGrammarStatesTheEnforcedRule(t *testing.T) {
	grammar := RuleIDGrammar()
	if !strings.HasPrefix(grammar, fmt.Sprintf("%s, at most %d bytes", RuleIDPatternBody, MaxRuleIDBytes)) {
		t.Fatalf("grammar %q does not render the enforced pattern and bound", grammar)
	}
	// Each stated exclusion conforms to the pattern yet is rejected for the
	// stated reason, including the pilots' quote.risk-assessment.
	pattern := regexp.MustCompile(`^` + RuleIDPatternBody + `$`)
	for reason, examples := range map[string][]string{"timestamp-like": RuleIDTimestampExamples, "secret-like": RuleIDSecretExamples} {
		for _, example := range examples {
			id := "quote.run." + example
			if _, err := RuleID(id, "id"); !pattern.MatchString(id) || err == nil || !strings.Contains(err.Error(), reason) || !strings.Contains(grammar, example) {
				t.Fatalf("stated %s exclusion %q: pattern=%v err=%v", reason, id, pattern.MatchString(id), err)
			}
		}
	}
	for _, rejected := range []string{"quote.risk-assessment", "auth.token:refresh", "build.run-12345678", "quote.run.2026-10-12", "quote.run.20261012T044113Z", "src.--init--", "proofkit/requirement-bindings.json#REQ-1"} {
		if _, err := RuleID(rejected, "id"); err == nil {
			t.Fatalf("RuleID accepted %q that the grammar text excludes", rejected)
		}
	}
	for _, accepted := range []string{"quote.receipt.weight-run-003", "REQ-QUOTE-001:quote.weight.limit", "greeter.scheduler", "src.init_py"} {
		if _, err := RuleID(accepted, "id"); err != nil {
			t.Fatalf("RuleID rejected %q: %v", accepted, err)
		}
	}
}
