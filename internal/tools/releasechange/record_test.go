package releasechange

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestAdmitAndRenderVersionBoundChangeRecord(t *testing.T) {
	input := validRecord()
	input["migration"].(map[string]any)["steps"] = []any{"Delete the obsolete input field.", "Revalidate the consumer contract."}
	record, err := Admit(input)
	if err != nil {
		t.Fatal(err)
	}
	if err := RequireVersion(record, "2.0.0"); err != nil {
		t.Fatal(err)
	}
	notes := RenderMarkdown(record, "@research-engineering/agentic-proofkit", "agentic-proofkit", true)
	for _, expected := range []string{
		"## Breaking Contract Changes", "## Additions", "## Migration", "Migration is required:",
		"## Platform Requirements", "## Known Limitations", "## Install", "## Rollback",
		"## Migration\n\nMigration is required:\n\n- Delete the obsolete input field.\n- Revalidate the consumer contract.\n\n## Platform Requirements",
		"npm install --save-dev --save-exact @research-engineering/agentic-proofkit@2.0.0",
		"uv tool install agentic-proofkit==2.0.0",
		"previous admitted version 1.2.2",
		"`npm install --save-dev --save-exact @research-engineering/agentic-proofkit@1.2.2`",
		"`proofkit.contract.breaking`: Remove the inert field.",
	} {
		if !strings.Contains(notes, expected) {
			t.Fatalf("rendered notes missing %q:\n%s", expected, notes)
		}
	}
}

func TestAdmitEnforcesVersionedChangeClass(t *testing.T) {
	tests := []struct {
		name          string
		previous      string
		version       string
		changeClass   string
		breaking      bool
		wantErrorText string
	}{
		{name: "breaking patch is rejected", previous: "0.1.159", version: "0.1.160", changeClass: "breaking", breaking: true, wantErrorText: "breaking change requires"},
		{name: "breaking zero-major minor is admitted", previous: "0.1.160", version: "0.2.0", changeClass: "breaking", breaking: true},
		{name: "breaking zero-major minor with patch is admitted", previous: "0.1.3", version: "0.2.1", changeClass: "breaking", breaking: true},
		{name: "breaking stable major with minor is admitted", previous: "1.2.3", version: "2.1.0", changeClass: "breaking", breaking: true},
		{name: "breaking stable patch is rejected", previous: "1.2.3", version: "1.2.4", changeClass: "breaking", breaking: true, wantErrorText: "breaking change requires"},
		{name: "compatible minor is admitted", previous: "1.2.3", version: "1.3.0", changeClass: "compatible"},
		{name: "nonmonotonic equal is rejected", previous: "1.2.3", version: "1.2.3", changeClass: "compatible", wantErrorText: "greater than previousVersion"},
		{name: "nonmonotonic lower is rejected", previous: "1.2.4", version: "1.2.3", changeClass: "compatible", wantErrorText: "greater than previousVersion"},
		{name: "breaking declaration without breaking facts is rejected", previous: "1.2.3", version: "2.0.0", changeClass: "breaking", wantErrorText: "changeClass does not match"},
		{name: "compatible declaration with migration is rejected", previous: "1.2.3", version: "1.3.0", changeClass: "compatible", breaking: true, wantErrorText: "changeClass does not match"},
		{name: "leading zero is rejected", previous: "1.2.3", version: "1.03.0", changeClass: "compatible", wantErrorText: "canonical SemVer"},
	}
	for _, item := range tests {
		t.Run(item.name, func(t *testing.T) {
			record := validRecord()
			record["previousVersion"] = item.previous
			record["version"] = item.version
			record["changeClass"] = item.changeClass
			if !item.breaking {
				record["breakingChanges"] = []any{}
				record["migration"] = map[string]any{"required": false, "steps": []any{}}
			}
			_, err := Admit(record)
			if item.wantErrorText == "" {
				if err != nil {
					t.Fatalf("Admit() error = %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), item.wantErrorText) {
				t.Fatalf("Admit() error = %v, want %q", err, item.wantErrorText)
			}
		})
	}
}

func TestRenderStatesPreOneExactPinPolicy(t *testing.T) {
	value := validRecord()
	value["previousVersion"] = "0.1.160"
	value["version"] = "0.2.0"
	record, err := Admit(value)
	if err != nil {
		t.Fatal(err)
	}
	notes := RenderMarkdown(record, "@research-engineering/agentic-proofkit", "agentic-proofkit", false)
	for _, expected := range []string{
		"npm install --save-dev --save-exact @research-engineering/agentic-proofkit@0.2.0",
		"Pre-1.0 npm consumers must keep this dependency exact-pinned.",
		"`npm install --save-dev --save-exact @research-engineering/agentic-proofkit@0.1.160`",
	} {
		if !strings.Contains(notes, expected) {
			t.Fatalf("rendered notes missing %q:\n%s", expected, notes)
		}
	}
}

func TestCurrentChangeRecordNamesReviewedSemanticChanges(t *testing.T) {
	record, err := Read(filepath.Join("..", "..", "..", RecordPath))
	if err != nil {
		t.Fatal(err)
	}
	notes := RenderMarkdown(record, "@research-engineering/agentic-proofkit", "agentic-proofkit", false)
	if err := validateCurrentChangeRecord(record, notes); err != nil {
		t.Fatal(err)
	}

	for index := range record.BreakingChanges {
		mutant := cloneReleaseChangeRecord(record)
		mutant.BreakingChanges = deleteReleaseChangeAt(mutant.BreakingChanges, index)
		assertCurrentChangeRecordRejected(t, "missing breaking "+record.BreakingChanges[index].ChangeID, mutant)
		mutant = cloneReleaseChangeRecord(record)
		mutant.BreakingChanges[index].ChangeID += ".drift"
		assertCurrentChangeRecordRejected(t, "substituted breaking id "+record.BreakingChanges[index].ChangeID, mutant)
		mutant = cloneReleaseChangeRecord(record)
		mutant.BreakingChanges[index].Summary += " Drift."
		assertCurrentChangeRecordRejected(t, "substituted breaking summary "+record.BreakingChanges[index].ChangeID, mutant)
	}
	for index := range record.Additions {
		mutant := cloneReleaseChangeRecord(record)
		mutant.Additions = deleteReleaseChangeAt(mutant.Additions, index)
		assertCurrentChangeRecordRejected(t, "missing addition "+record.Additions[index].ChangeID, mutant)
		mutant = cloneReleaseChangeRecord(record)
		mutant.Additions[index].ChangeID += ".drift"
		assertCurrentChangeRecordRejected(t, "substituted addition id "+record.Additions[index].ChangeID, mutant)
		mutant = cloneReleaseChangeRecord(record)
		mutant.Additions[index].Summary += " Drift."
		assertCurrentChangeRecordRejected(t, "substituted addition summary "+record.Additions[index].ChangeID, mutant)
	}
	for index := range record.Migration.Steps {
		mutant := cloneReleaseChangeRecord(record)
		mutant.Migration.Steps = deleteReleaseChangeAt(mutant.Migration.Steps, index)
		assertCurrentChangeRecordRejected(t, fmt.Sprintf("missing migration %d", index), mutant)
		mutant = cloneReleaseChangeRecord(record)
		mutant.Migration.Steps[index] += " Drift."
		assertCurrentChangeRecordRejected(t, fmt.Sprintf("substituted migration %d", index), mutant)
	}
	for index := 0; index+1 < len(record.BreakingChanges); index++ {
		mutant := cloneReleaseChangeRecord(record)
		mutant.BreakingChanges[index], mutant.BreakingChanges[index+1] = mutant.BreakingChanges[index+1], mutant.BreakingChanges[index]
		assertCurrentChangeRecordRejected(t, fmt.Sprintf("reordered breaking %d", index), mutant)
	}
	for index := 0; index+1 < len(record.Additions); index++ {
		mutant := cloneReleaseChangeRecord(record)
		mutant.Additions[index], mutant.Additions[index+1] = mutant.Additions[index+1], mutant.Additions[index]
		assertCurrentChangeRecordRejected(t, fmt.Sprintf("reordered addition %d", index), mutant)
	}
	for index := 0; index+1 < len(record.Migration.Steps); index++ {
		mutant := cloneReleaseChangeRecord(record)
		mutant.Migration.Steps[index], mutant.Migration.Steps[index+1] = mutant.Migration.Steps[index+1], mutant.Migration.Steps[index]
		assertCurrentChangeRecordRejected(t, fmt.Sprintf("reordered migration %d", index), mutant)
	}
	breakingSurplus := cloneReleaseChangeRecord(record)
	breakingSurplus.BreakingChanges = append(breakingSurplus.BreakingChanges, Change{ChangeID: "proofkit.surplus.breaking", Summary: "Surplus breaking change."})
	assertCurrentChangeRecordRejected(t, "surplus breaking", breakingSurplus)
	additionSurplus := cloneReleaseChangeRecord(record)
	additionSurplus.Additions = append(additionSurplus.Additions, Change{ChangeID: "proofkit.surplus.addition", Summary: "Surplus addition."})
	assertCurrentChangeRecordRejected(t, "surplus addition", additionSurplus)
	migrationSurplus := cloneReleaseChangeRecord(record)
	migrationSurplus.Migration.Steps = append(migrationSurplus.Migration.Steps, "Surplus migration step.")
	assertCurrentChangeRecordRejected(t, "surplus migration", migrationSurplus)

	for _, projected := range currentChangeRecordProjectionStrings() {
		mutantNotes := strings.Replace(notes, projected, "projection drift", 1)
		if err := validateCurrentChangeRecord(record, mutantNotes); err == nil {
			t.Fatalf("current release projection admitted missing %q", projected)
		}
	}
	if len(currentBreakingChanges) > 1 {
		reordered := swapAdjacentNoteItems(notes, currentChangeBullet(currentBreakingChanges[0]), currentChangeBullet(currentBreakingChanges[1]))
		assertCurrentChangeRecordNotesRejected(t, "reordered breaking note", record, reordered)
	}
	if len(currentAdditions) > 1 {
		reordered := swapAdjacentNoteItems(notes, currentChangeBullet(currentAdditions[0]), currentChangeBullet(currentAdditions[1]))
		assertCurrentChangeRecordNotesRejected(t, "reordered addition note", record, reordered)
	}
	if len(currentMigrationSteps) > 1 {
		reordered := swapAdjacentNoteItems(notes, "- "+currentMigrationSteps[0], "- "+currentMigrationSteps[1])
		assertCurrentChangeRecordNotesRejected(t, "reordered migration note", record, reordered)
	}
	if len(currentAdditions) > 0 {
		relocatedNotes := strings.Replace(notes, currentChangeBullet(currentAdditions[0])+"\n", "", 1)
		relocatedNotes = strings.Replace(relocatedNotes, "## Breaking Contract Changes\n\n", "## Breaking Contract Changes\n\n"+currentChangeBullet(currentAdditions[0])+"\n", 1)
		assertCurrentChangeRecordNotesRejected(t, "addition note relocated to breaking", record, relocatedNotes)
		assertCurrentChangeRecordNotesRejected(t, "appended duplicate change note", record, notes+currentChangeBullet(currentAdditions[0])+"\n")
	}
	surplusNotes := strings.Replace(notes, "\n\n## Additions", "\n- `proofkit.surplus.note`: Surplus note.\n\n## Additions", 1)
	assertCurrentChangeRecordNotesRejected(t, "surplus breaking note", record, surplusNotes)
	assertCurrentChangeRecordNotesRejected(t, "appended surplus change note", record, notes+"- `proofkit.surplus.appended`: Appended surplus note.\n")
	assertCurrentChangeRecordNotesRejected(t, "appended duplicate change section", record, notes+"## Breaking Contract Changes\n\n- `proofkit.surplus.section`: Surplus section.\n")
}

func TestCurrentReleaseBindsReviewedCLIContract(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	record, err := Read(filepath.Join(root, RecordPath))
	if err != nil {
		t.Fatal(err)
	}
	if record.PreviousVersion != "0.20.0" || record.Version != "0.21.0" || record.ChangeClass != "breaking" || !record.Migration.Required {
		t.Fatal("stricter admission and CLI changes require a pre-1.0 minor release with migration")
	}
	content, err := os.ReadFile(filepath.Join(root, "proofkit", "cli-contract.v2.json"))
	if err != nil {
		t.Fatal(err)
	}
	// The package-level witness binds exact reviewed bytes in addition to the application ABI projection.
	const reviewedSHA256 = "8c5d4d333e7b3f43fbb1361f45bbd3366bcf6fea8d92f7b858240e8a2526705b"
	if got := fmt.Sprintf("%x", sha256.Sum256(content)); got != reviewedSHA256 {
		t.Fatalf("release CLI contract differs from reviewed bytes: %s", got)
	}
}

var currentBreakingChanges = []Change{
	{ChangeID: "proofkit.planning.exact-paths", Summary: "Structural paths retain significant whitespace. Scheduler selectors must be canonical, generated outputs cannot count as their own source, and changed witness coverage must include every matching binding. Successful evidence plans must retain their proof routes and source-change reasons."},
	{ChangeID: "proofkit.admission.bound-relations", Summary: "Admission rejects incompatible per-command environments, repeated receipt check IDs, conflicting merge provenance, cyclic test replacements, disconnected inventory paths, contradictory profile facts, ambiguous readiness policies and inconsistent enforcement results. Repair actions identify their active findings. Built-in scaffold defaults have their own provenance."},
	{ChangeID: "proofkit.cli.invocation-contract", Summary: "View commands reject unsupported mirror flags. Color requires explicit text output. Invalid inventory modes fail before reading input. Source conversion describes mirrored JSON. Integration identity may change when a consumed command contract changes."},
	{ChangeID: "proofkit.materialization.replay-budget", Summary: "Generation 3 transactions count identical unchanged file bytes once. Older binaries may be unable to admit a large journal from this version. Finish or recover a pending operation with the version that created it before switching versions."},
	{ChangeID: "proofkit.identity.literal-operands", Summary: "Capability map input and output v2 and repository profile input v2 preserve literal paths. Scaffold command matchers reject padded argv. Inventory diagnostics distinguish composite IDs, coverage checks test ownership per path, and generated artifact commands follow only their triggering rules."},
	{ChangeID: "proofkit.adoption.scoped-guidance", Summary: "Gradual adoption emits named failure rules. Guidance input v3 and aggregate input v5 reject positional failure IDs in touched enforcement. Doctor steps have distinct IDs and scaffold blockers refer to their own file contexts. A closed selective plan requires replanning before retry."},
	{ChangeID: "proofkit.proof.evaluation", Summary: "Registry consumer composition output v2 emits acceptance only after successful child evaluation. Readiness sections follow the heading tree. Workspace script policy recognizes option=value. Profiles check each selected witness and its effective facts, including the policy for preconditioned surfaces. Independent deployment errors survive incomplete evidence."},
	{ChangeID: "proofkit.transactions.confirmation", Summary: "Acknowledging a changed transaction requires its retained applied receipt. Current manifests reject inconsistent directory spelling. Rollback before the ready marker preserves unowned directories. Interrupted cleanup retains the observed operation count."},
}

var currentAdditions = []Change{
	{ChangeID: "proofkit.workspace.dependency-and-view-order", Summary: "Shard order retains transitive dependencies. Tree diagnostics, context omissions, traceability edges, recovery instructions, keyboard focus and deep workspace navigation now preserve their source identities."},
	{ChangeID: "proofkit.release.evidence-replay", Summary: "Local release checks compare execution outcomes, receipt artifacts, coverage counts, distribution targets and release channels. Repeated publication separates the original archive from the new attempt. Wheel ZIP dates use the first valid DOS date."},
	{ChangeID: "proofkit.python-wheel.deflate-reader-version", Summary: "Both ZIP headers of each Deflate wheel entry declare extraction version 2.0. Wheel builds check every selected executable against a fresh versioned build and native installation checks compare reported versions."},
	{ChangeID: "proofkit.coverage.structured-identities", Summary: "Structured coverage retains every distinct scenario and witness pair. Compact IDs, context source references, authoring IDs and exact paths survive projection. Scenario interpolation preserves literal boundaries. Markdown preserves tree parentage. Coverage views show global diagnostics, missing classes and test limitations. Suggested questions follow their selected targets."},
	{ChangeID: "proofkit.release.local-consistency", Summary: "Local tarball pilots admit the public npm manifest without granting registry authority. Installation checks reuse the admitted README. Closeout compares manifest entries and notes with the observed artifacts and channel evidence. Replays require existing byte matches and PyPI capture requires a wheel URL."},
	{ChangeID: "proofkit.profiles.projection", Summary: "Root-only workspaces are supported. Profiles accept empty declarations when selected routes have the required facts. The TypeScript inventory recognizes definite assignment assertions and additional compiler-valid trivia and class declarations."},
}

var currentMigrationSteps = []string{
	"Finish pending repository transactions before upgrading or rolling back. Keep the matching binary and an independent backup until recovery is complete. Review any previously trimmed paths against the files on disk.",
	"Pin the package to 0.21.0, refresh CLI schemas and generated integrations, and review the new plans and identifiers before applying changes. Use --color only with --format text and --mirror-output only with a supported --output.",
	"Regenerate impact inputs and selective plans from the full binding catalog. Remove ambiguous selectors, independent-source gaps, cyclic replacements and duplicate check IDs. Re-run affected witnesses and admit new receipts without rewriting previous evidence.",
	"Update consumers of scaffold provenance, repair actions and transaction diagnostics. Verify exact release artifacts and retain the evidence of each publication attempt separately.",
	"Regenerate guidance with named rules before enforcing a touched scope, or review the full scope. Regenerate ambiguous legacy diagnostics and re-evaluate test routes for each owner. Align path prefixes and obtain a fresh plan for standalone manifests with conflicting directory spellings.",
	"Rebuild package binaries before creating wheels. Use a matching package and contract, retain the original registry records and verify current release notes before replay.",
}

func validateCurrentChangeRecord(record Record, notes string) error {
	if !slices.Equal(record.BreakingChanges, currentBreakingChanges) {
		return fmt.Errorf("current release breaking inventory is not exact")
	}
	if !slices.Equal(record.Additions, currentAdditions) {
		return fmt.Errorf("current release addition inventory is not exact")
	}
	if !slices.Equal(record.Migration.Steps, currentMigrationSteps) {
		return fmt.Errorf("current release migration inventory is not exact")
	}
	if notes != currentExpectedReleaseNotes() {
		return fmt.Errorf("rendered current release notes are not the exact reviewed projection")
	}
	return nil
}

func currentExpectedReleaseNotes() string {
	lines := []string{
		"# @research-engineering/agentic-proofkit 0.21.0",
		"",
		"## Breaking Contract Changes",
		"",
	}
	for _, change := range currentBreakingChanges {
		lines = append(lines, currentChangeBullet(change))
	}
	if len(currentBreakingChanges) == 0 {
		lines = append(lines, "- None.")
	}
	lines = append(lines, "", "## Additions", "")
	for _, change := range currentAdditions {
		lines = append(lines, currentChangeBullet(change))
	}
	if len(currentAdditions) == 0 {
		lines = append(lines, "- None.")
	}
	lines = append(lines, "", "## Migration", "", "Migration is required:", "")
	for _, step := range currentMigrationSteps {
		lines = append(lines, "- "+step)
	}
	lines = append(lines, "")
	lines = append(lines,
		"## Platform Requirements",
		"",
		"- Required CI tests Darwin arm64 on the macos-15 runner. Release publication additionally requires the original candidate npm and Python carriers to pass native Intel macOS 15 qualification. Both targets declare a macOS 13.0 minimum in Mach-O build metadata; macOS 13 and 14 are not executed or verified.",
		"- Published Linux package binaries and wheels target manylinux 2.17 or later on arm64 and x86_64; Linux wheel installation requires pip 20.3 or later.",
		"- Python wheels require Python 3.11 or later.",
		"- Windows is unsupported.",
		"",
		"## Known Limitations",
		"",
		"- Mach-O metadata declares compatibility with macOS 13 and 14. CI does not execute binaries on these versions or verify later macOS versions beyond the named runner.",
		"- Branch authority admits caller-owned branch facts but does not query Git refs or repository protection settings.",
		"- Deployment evidence admission checks declared endpoint facts but does not connect to endpoints, authenticate evidence, or prove rollout readiness.",
		"- The UTC leap-second validator admits IERS-announced positive leap dates through 2016 and fails closed on unannounced future insertions until its source is updated.",
		"- The TypeScript public API scanner supports only the declared non-JSX export subset in .ts, .mts, and .cts files; it is a bounded lexical inventory for compiler-valid sources, not a compiler or type checker, and it does not prove built-module runtime exports.",
		"- Structural schemas describe every public direction, but native admission remains authoritative and may refuse values a schema admits, and no test excludes a published schema constraint that is stricter than native admission. The source-checkout completeness manifest records native-owned constraints as a verified lower bound, and an input constraint class recorded as absent means only that no indicator of that class is reachable from the command route.",
		"- Output schemas may admit values their producers never emit: for example, some publish integer ranges, enumerations, booleans or plain strings where a producer emits a fixed literal, a narrower vocabulary or a narrower grammar, and some admit an optional member, or an absent, null or alternative form of a member, that the producer never emits, notably where an output embeds an input structure; adoption-contract-envelope output variants that admit the same documents are selected by their CLI flags, not by oneOf.",
		"- requirement-source-conversion does not make a flat document a source of record, synchronize representations, migrate proof bindings or references, preserve input formatting or bytes, import flat v1 sources or authenticate a baseline beyond its admitted model digest. --output needs hard-link support and fails closed without it, does not protect publication from adversarial concurrent namespace mutation by the same operating-system user, does not guarantee crash or fsync durability, and may leave parent directories it created after a later failure.",
		"- Protected --output paths cover Git metadata and Proofkit control state only; non-Git version-control metadata, hook files outside .git beyond execute-bit removal, and a working directory inside Git metadata are not covered.",
		"- Proof node digests bind command execution decisions, not native test truth; Proofkit does not execute native tests or compute witness digests for the consumer.",
		"- Remote publication, hosting, authentication, access control, TLS, revocation and freshness of hosted specification views are consumer responsibilities and are not claimed.",
		"",
		"## Install",
		"",
		"Primary npm channel:",
		"",
		"```bash",
		"npm install --save-dev --save-exact @research-engineering/agentic-proofkit@0.21.0",
		"```",
		"",
		"Pre-1.0 npm consumers must keep this dependency exact-pinned.",
		"",
		"Python wheels are candidate artifacts until a PyPI release workflow publishes them.",
		"",
		"GitHub Release assets and checksums are archive and provenance evidence, not package-manager dependency authority.",
		"",
		"## Rollback",
		"",
		"- First follow the migration and persistent-state compatibility restrictions above; changing a package pin does not roll back repository state.",
		"- Pin npm consumers to the previous admitted version 0.20.0 with `npm install --save-dev --save-exact @research-engineering/agentic-proofkit@0.20.0`.",
		"- Treat local package artifacts as candidates until registry identity is proven.",
	)
	return strings.Join(lines, "\n") + "\n"
}

func currentChangeBullet(change Change) string {
	return fmt.Sprintf("- `%s`: %s", change.ChangeID, change.Summary)
}

func currentChangeRecordProjectionStrings() []string {
	result := make([]string, 0, 2*(len(currentBreakingChanges)+len(currentAdditions))+len(currentMigrationSteps))
	for _, change := range currentBreakingChanges {
		result = append(result, change.ChangeID, change.Summary)
	}
	for _, change := range currentAdditions {
		result = append(result, change.ChangeID, change.Summary)
	}
	return append(result, currentMigrationSteps...)
}

func assertCurrentChangeRecordRejected(t *testing.T, name string, record Record) {
	t.Helper()
	t.Run(name, func(t *testing.T) {
		notes := RenderMarkdown(record, "@research-engineering/agentic-proofkit", "agentic-proofkit", false)
		if err := validateCurrentChangeRecord(record, notes); err == nil {
			t.Fatal("current release inventory mutant was admitted")
		}
	})
}

func assertCurrentChangeRecordNotesRejected(t *testing.T, name string, record Record, notes string) {
	t.Helper()
	t.Run(name, func(t *testing.T) {
		if err := validateCurrentChangeRecord(record, notes); err == nil {
			t.Fatal("current release note projection mutant was admitted")
		}
	})
}

func swapAdjacentNoteItems(notes string, first string, second string) string {
	ordered := first + "\n" + second
	reordered := second + "\n" + first
	return strings.Replace(notes, ordered, reordered, 1)
}

func cloneReleaseChangeRecord(record Record) Record {
	record.BreakingChanges = append([]Change(nil), record.BreakingChanges...)
	record.Additions = append([]Change(nil), record.Additions...)
	record.Migration.Steps = append([]string(nil), record.Migration.Steps...)
	return record
}

func deleteReleaseChangeAt[T any](values []T, index int) []T {
	result := append([]T(nil), values[:index]...)
	return append(result, values[index+1:]...)
}

func TestAdmitRejectsAmbiguousOrIncompleteChangeRecords(t *testing.T) {
	t.Run("duplicate identity across sections", func(t *testing.T) {
		record := validRecord()
		record["additions"] = []any{map[string]any{"changeId": "proofkit.contract.breaking", "summary": "Duplicate identity."}}
		if _, err := Admit(record); err == nil || !strings.Contains(err.Error(), "must be unique") {
			t.Fatalf("Admit() error = %v, want duplicate identity rejection", err)
		}
	})
	t.Run("required migration without steps", func(t *testing.T) {
		record := validRecord()
		record["migration"] = map[string]any{"required": true, "steps": []any{}}
		if _, err := Admit(record); err == nil || !strings.Contains(err.Error(), "must be non-empty") {
			t.Fatalf("Admit() error = %v, want migration closure rejection", err)
		}
	})
	t.Run("no migration with steps", func(t *testing.T) {
		record := validRecord()
		record["migration"] = map[string]any{"required": false, "steps": []any{"Do something."}}
		if _, err := Admit(record); err == nil || !strings.Contains(err.Error(), "must be empty") {
			t.Fatalf("Admit() error = %v, want no-migration contradiction rejection", err)
		}
	})
	t.Run("version mismatch", func(t *testing.T) {
		record, err := Admit(validRecord())
		if err != nil {
			t.Fatal(err)
		}
		if err := RequireVersion(record, "2.0.1"); err == nil || !strings.Contains(err.Error(), "does not match") {
			t.Fatalf("RequireVersion() error = %v, want mismatch", err)
		}
	})
	t.Run("multiline release-note field", func(t *testing.T) {
		record := validRecord()
		record["additions"] = []any{map[string]any{
			"changeId": "proofkit.release.license",
			"summary":  "Embed license evidence.\n## Forged Section",
		}}
		if _, err := Admit(record); err == nil || !strings.Contains(err.Error(), "single-line") {
			t.Fatalf("Admit() error = %v, want multiline rejection", err)
		}
	})
}

func TestReadRejectsDuplicateJSONKeys(t *testing.T) {
	content := `{"schemaVersion":1,"version":"1.2.3","version":"1.2.4"}`
	path := t.TempDir() + "/record.json"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(path); err == nil || !strings.Contains(err.Error(), "duplicate object key") {
		t.Fatalf("Read() error = %v, want duplicate-key rejection", err)
	}
}

func TestRenderRepresentsEmptyOptionalSectionsExplicitly(t *testing.T) {
	record := validRecord()
	record["knownLimitations"] = []any{}
	record["platformRequirements"] = []any{}
	admitted, err := Admit(record)
	if err != nil {
		t.Fatal(err)
	}
	notes := RenderMarkdown(admitted, "@research-engineering/agentic-proofkit", "agentic-proofkit", false)
	if strings.Count(notes, "- None.") < 2 {
		t.Fatalf("rendered notes must represent empty sections explicitly:\n%s", notes)
	}
}

func validRecord() map[string]any {
	return map[string]any{
		"schemaVersion":   json.Number("2"),
		"previousVersion": "1.2.2",
		"version":         "2.0.0",
		"changeClass":     "breaking",
		"breakingChanges": []any{
			map[string]any{"changeId": "proofkit.contract.breaking", "summary": "Remove the inert field."},
		},
		"additions":            []any{map[string]any{"changeId": "proofkit.release.license", "summary": "Embed license evidence."}},
		"migration":            map[string]any{"required": true, "steps": []any{"Delete the obsolete input field."}},
		"platformRequirements": []any{"macOS 12.0 or later is required by Darwin wheels."},
		"knownLimitations":     []any{"TSX parsing remains unsupported."},
		"rollback":             map[string]any{"strategy": "previous_admitted_version"},
	}
}
