package app

import (
	"bytes"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
)

func TestPublishedOutputMirrorUsesSameBytes(t *testing.T) {
	grouped := conversionFixture(t, "source.grouped.json")
	t.Chdir(t.TempDir())
	for _, tc := range []struct {
		name  string
		args  []string
		input []byte
	}{
		{"json", []string{"requirement-spec-tree-view", "--format", "json"}, []byte(cliRequirementSpecTreeInput())},
		{"compact", []string{"--json-layout", "compact", "requirement-spec-tree-view", "--format", "json"}, []byte(cliRequirementSpecTreeInput())},
		{"markdown", []string{"requirement-spec-tree-view", "--format", "markdown"}, []byte(cliRequirementSpecTreeInput())},
		{"html", []string{"requirement-spec-tree-view", "--format", "html"}, []byte(cliRequirementSpecTreeInput())},
		{"conversion", []string{"requirement-source-conversion", "--to", "flat"}, grouped},
	} {
		t.Run(tc.name, func(t *testing.T) {
			arguments := append(append([]string{}, tc.args...), "--input", "-")
			plain := runConversion(t, tc.input, arguments...)
			if plain.exit != 0 || len(plain.stdout) == 0 || plain.stderr != "" {
				t.Fatalf("plain output failed: %d %s", plain.exit, plain.stderr)
			}
			output := "reports/" + tc.name
			mirrored := runConversion(t, tc.input, append(arguments, "--mirror-output", "--output", output)...)
			file, err := os.ReadFile(output)
			if err != nil || mirrored.exit != 0 || mirrored.stderr != "" ||
				!bytes.Equal(plain.stdout, file) || !bytes.Equal(file, mirrored.stdout) {
				t.Fatalf("mirror differs from the admitted published bytes: exit %d, stderr %q, read %v", mirrored.exit, mirrored.stderr, err)
			}
			if tc.name == "conversion" {
				runConversion(t, tc.input, append(arguments, "--mirror-output", "--output", output)...).refused(t, "output path already exists")
			}
		})
	}
}

func TestPublishedOutputMirrorRequiresAdmittedOutput(t *testing.T) {
	t.Chdir(t.TempDir())
	runConversion(t, []byte("not JSON"), "requirement-spec-tree-view", "--input", "-", "--mirror-output").refused(t, "--mirror-output requires --output")
	runConversion(t, []byte("not JSON"), "requirement-spec-tree-view", "--input", "-", "--output", ".git/config", "--mirror-output").refused(t, "must not enter repository metadata")
	if _, err := os.Stat(".git"); !os.IsNotExist(err) {
		t.Fatalf("refused path caused a filesystem effect: %v", err)
	}
	arguments := []string{"requirement-spec-tree-view", "--input", "-", "--output", "report.json", "--mirror-output"}
	reader, writer := io.Pipe()
	defer writer.Close()
	if err := reader.CloseWithError(errors.New("test stdout closed")); err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	status := Run(t.Context(), arguments, strings.NewReader(cliRequirementSpecTreeInput()), writer, &stderr)
	content, readErr := os.ReadFile("report.json")
	if status != 1 || !strings.Contains(stderr.String(), "test stdout closed") || readErr != nil || len(content) == 0 {
		t.Fatalf("publish-then-mirror outcome status=%d stderr=%q fileBytes=%d read=%v", status, stderr.String(), len(content), readErr)
	}
}

func TestRequirementViewMirrorAdmissionIsRouteSpecific(t *testing.T) {
	for _, route := range []string{"requirement-source-view", "requirement-proof-view", "requirement-coverage-view"} {
		args := []string{route, "--input", "-"}
		for range 2 {
			args = append(args, "--mirror-output")
			var stdout, stderr bytes.Buffer
			code := Run(t.Context(), args, panicReader{}, &stdout, &stderr)
			if code != 1 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "--mirror-output") {
				t.Fatalf("args=%v exit=%d bytes=%d stderr=%q", args, code, stdout.Len(), stderr.String())
			}
		}
	}
	// A value consumed by --input can have the same spelling as a flag.
	grouped := conversionFixture(t, "source.grouped.json")
	t.Chdir(t.TempDir())
	if err := os.WriteFile("--mirror-output", grouped, 0600); err != nil {
		t.Fatal(err)
	}
	want := runCLI(t, []string{"requirement-source-view", "--input", "-"}, string(grouped))
	got := runCLI(t, []string{"requirement-source-view", "--input", "--mirror-output"}, "")
	if !bytes.Equal(got, want) {
		t.Fatal("the input operand was treated as a switch")
	}
}

func TestPublishedOutputMirrorRefusesLateTemporaryContentChange(t *testing.T) {
	grouped := conversionFixture(t, "source.grouped.json")
	const output = "report.json"
	for _, tc := range []struct {
		name     string
		args     []string
		input    []byte
		existing bool
	}{
		{"view", []string{"requirement-spec-tree-view", "--format", "json"}, []byte(cliRequirementSpecTreeInput()), true},
		{"conversion", []string{"requirement-source-conversion", "--to", "flat"}, grouped, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Chdir(t.TempDir())
			if tc.existing {
				if err := os.WriteFile(output, []byte("previous"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			mutated := false
			previous := outputWriterBarrier
			t.Cleanup(func() { outputWriterBarrier = previous })
			outputWriterBarrier = func(stage, _ string) {
				if stage != "before_rename" {
					return
				}
				entries, err := os.ReadDir(".")
				if err != nil {
					t.Fatal(err)
				}
				for _, entry := range entries {
					if strings.HasPrefix(entry.Name(), ".proofkit-output-") {
						file, err := os.OpenFile(entry.Name(), os.O_WRONLY, 0)
						if err != nil {
							t.Fatal(err)
						}
						_, writeErr := file.WriteAt([]byte("%"), 0)
						if err := errors.Join(writeErr, file.Close()); err != nil {
							t.Fatal(err)
						}
						mutated = true
					}
				}
			}
			args := append(tc.args, "--input", "-", "--output", output, "--mirror-output")
			result := runConversion(t, tc.input, args...)
			if !mutated {
				t.Fatal("temporary output was not changed")
			}
			result.refused(t, "temporary output content changed before publication")
			content, err := os.ReadFile(output)
			if tc.existing && (err != nil || string(content) != "previous") || !tc.existing && !os.IsNotExist(err) {
				t.Fatalf("refused publication changed the destination: content=%q error=%v", content, err)
			}
		})
	}
}
