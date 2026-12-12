package workflowsmoke_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/research-engineering/agentic-proofkit/internal/app"
	"github.com/research-engineering/agentic-proofkit/internal/command/adoptionmaterialization"
	"github.com/research-engineering/agentic-proofkit/internal/kernel/admission"
	"github.com/research-engineering/agentic-proofkit/internal/tools/workflowsmoke"
)

const processHelperMode = "PROOFKIT_WORKFLOW_SMOKE_HELPER_MODE"

func TestVerifyCarrierExactFiniteCases(t *testing.T) {
	var got []string
	err := workflowsmoke.VerifyCarrier(t.Context(), func(ctx context.Context, invocation workflowsmoke.Invocation) (workflowsmoke.Result, error) {
		if invocation.StdinClass != workflowsmoke.StdinBytes || len(invocation.Input) == 0 {
			t.Fatal("minimum carrier must receive explicit stdin bytes")
		}
		got = append(got, strings.Join(invocation.Args, " "))
		return applicationRunner(ctx, invocation)
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"change plan --input -", "--json-layout compact change plan --input -", "change plan --input -"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("carrier cases=%v, want exactly %v", got, want)
	}
}

func TestVerifyCarrierRejectsEachObservableMutation(t *testing.T) {
	for _, test := range []struct {
		name   string
		index  int
		mutate func(*workflowsmoke.Result)
	}{
		{"success exit", 0, func(r *workflowsmoke.Result) { r.ExitCode = 1 }},
		{"success stderr", 0, func(r *workflowsmoke.Result) { r.Stderr = []byte("unexpected") }},
		{"success body", 0, func(r *workflowsmoke.Result) { r.Stdout = []byte("{}\n") }},
		{"compact body", 1, func(r *workflowsmoke.Result) { r.Stdout = []byte("{}\n") }},
		{"compact layout", 1, func(r *workflowsmoke.Result) { r.Stdout = append([]byte("\n"), r.Stdout...) }},
		{"error exit", 2, func(r *workflowsmoke.Result) { r.ExitCode = 0 }},
		{"error stdout", 2, func(r *workflowsmoke.Result) { r.Stdout = []byte("{}\n") }},
		{"error stderr", 2, func(r *workflowsmoke.Result) { r.Stderr = nil }},
		{"error diagnostic", 2, func(r *workflowsmoke.Result) { r.Stderr = []byte("unrelated failure\n") }},
	} {
		t.Run(test.name, func(t *testing.T) {
			index, applied := 0, false
			err := workflowsmoke.VerifyCarrier(t.Context(), func(ctx context.Context, invocation workflowsmoke.Invocation) (workflowsmoke.Result, error) {
				result, err := applicationRunner(ctx, invocation)
				if index == test.index && err == nil {
					test.mutate(&result)
					applied = true
				}
				index++
				return result, err
			})
			if err == nil || !applied {
				t.Fatalf("mutation applied=%t error=%v", applied, err)
			}
		})
	}
	//lint:ignore SA1012 Exercise intentional nil-context rejection at the carrier boundary.
	if workflowsmoke.VerifyCarrier(nil, applicationRunner) == nil || workflowsmoke.VerifyCarrier(t.Context(), nil) == nil {
		t.Fatal("missing carrier prerequisites were accepted")
	}
}

func TestVerifyAcceptsApplicationCLI(t *testing.T) {
	trustModes := map[string]int{}
	runner := func(ctx context.Context, invocation workflowsmoke.Invocation) (workflowsmoke.Result, error) {
		if mode := capabilityInputTrustMode(t, invocation); mode != "" {
			trustModes[mode]++
		}
		return applicationRunner(ctx, invocation)
	}
	if err := workflowsmoke.Verify(t.Context(), runner); err != nil {
		t.Fatal(err)
	}
	if len(trustModes) != 2 || trustModes["audit_from_code"] != 1 || trustModes["code_baseline"] != 1 {
		t.Fatalf("actual guide input invocations=%v, want one audit and one baseline", trustModes)
	}
}

func TestVerifyRejectsCarrierContractMutations(t *testing.T) {
	mutations := []struct {
		name             string
		match            string
		matchPrefix      bool
		materializedOnly bool
		stdinTrustMode   string
		stdinFragment    string
		apply            func(workflowsmoke.Result) workflowsmoke.Result
	}{
		{name: "materialization guide omitted", match: "adopt materialize plan --help", apply: replaceStdout("Usage:\n")},
		{name: "materialization guide initial command", match: "adopt materialize plan --help", apply: replaceStdoutFragment("adopt plan --repo-root <root>", "adopt plann --repo-root <root>")},
		{name: "materialization guide source plan dropped", match: "adopt plan --repo-root ", matchPrefix: true, apply: replaceStdout(`{}`)},
		{name: "materialization guide child report dropped", match: "requirement-source-admission --input - --input-pointer /requirementSources/0", apply: replaceStdout(`{}`)},
		{name: "authoring guide invalid mode", match: "requirement-authoring-plan --help", apply: replaceStdoutFragment(`"mode": "retrospective_baseline"`, `"mode": "invalid_mode"`)},
		{name: "authoring guide lost carrier", match: "requirement-authoring-plan --help", apply: replaceStdoutFragment("  agentic-proofkit requirement-authoring-plan --input <packet>", "  wrong-proofkit requirement-authoring-plan --input <packet>")},
		{name: "authoring guide report dropped", match: "requirement-authoring-plan --input -", apply: replaceStdout(`{"state":"passed"}`)},
		{name: "capability help example changed", match: "capability-map-admission --help", apply: replaceStdoutFragment(`"dirtyState": "unknown"`, `"dirtyState": "clean"`)},
		{name: "capability input runner drops report", match: "capability-map-admission --input -", apply: replaceStdout(`{"state":"passed"}`)},
		{name: "capability baseline runner drops report", match: "capability-map-admission --input -", stdinTrustMode: "code_baseline", apply: replaceStdout(`{"state":"passed"}`)},
		{name: "source conversion export stem coordinate", match: "requirement-source-conversion --input - --to flat", apply: replaceStdoutFragment(`"statementStemBytes": 16`, `"statementStemBytes": 15`)},
		{name: "source conversion import drops the stem", match: "requirement-source-conversion --input - --to grouped --baseline ", matchPrefix: true, apply: replaceStdoutFragment(`"statementStem": "The carrier must"`, `"statementStem": ""`)},
		{name: "source conversion missing baseline accepted", match: "requirement-source-conversion --input - --to grouped", apply: func(result workflowsmoke.Result) workflowsmoke.Result {
			return workflowsmoke.Result{ExitCode: 0, Stdout: []byte("{}\n")}
		}},
		{name: "source conversion legacy source accepted", match: "requirement-source-conversion --input - --to flat", stdinFragment: `"schemaVersion":1,`, apply: func(result workflowsmoke.Result) workflowsmoke.Result {
			return workflowsmoke.Result{ExitCode: 0, Stdout: []byte("{}\n")}
		}},
		{name: "source conversion divergent value refusal class", match: "requirement-source-conversion --input - --to grouped --baseline ", matchPrefix: true, stdinFragment: `"claimLevel": "blocking"`, apply: func(result workflowsmoke.Result) workflowsmoke.Result {
			result.Stderr = []byte("requirement source conversion refused input: stale_baseline at /basisDigest\n")
			return result
		}},
		{name: "integration source identity", match: "integration source --tool codex --format json", apply: replaceStdout(`{"kind":"wrong"}`)},
		{name: "managed plan missing transaction", match: "integration plan --tool codex --operation install --repo-root ", matchPrefix: true, apply: replaceStdout(`{"kind":"proofkit.integration-plan.v1","state":"ready","transaction":null}`)},
		{name: "managed apply identity", match: "integration apply --tool codex --operation install --repo-root ", matchPrefix: true, apply: replaceStdoutFragment(`"kind": "proofkit.integration-receipt.v1"`, `"kind": "wrong"`)},
		{name: "managed recovery tool authority", match: "integration recover --repo-root ", matchPrefix: true, apply: replaceStdoutFragment(`"tool": null`, `"tool": "codex"`)},
		{name: "integration source text suffix", match: "integration source --tool claude --format text", apply: appendStdout("surplus\n")},
		{name: "integration missing promoted", match: "integration check --tool codex --repo-root ", matchPrefix: true, apply: func(result workflowsmoke.Result) workflowsmoke.Result {
			result.ExitCode = 0
			return result
		}},
		{name: "retired planner route", match: "change-workflow-plan --input -", apply: func(result workflowsmoke.Result) workflowsmoke.Result {
			return workflowsmoke.Result{ExitCode: 0, Stdout: []byte("{}\n")}
		}},
		{name: "planner identity", match: "change plan --input -", apply: replaceStdout(`{"reportKind":"wrong"}\n`)},
		{name: "workflow profile identity", match: "change plan --input -", apply: replaceStdoutFragment(`"workflowProfileId": "proofkit.reviewed-change.v1"`, `"workflowProfileId": "wrong"`)},
		{name: "compact layout", match: "--json-layout compact change plan --input -", apply: replaceStdout("{\n  \"reportKind\": \"proofkit.change-workflow-plan\"\n}\n")},
		{name: "envelope identity", match: "change plan --input - --agent-envelope", apply: replaceStdout(`{"envelopeId":"wrong"}\n`)},
		{name: "planner text styling", match: "change plan --input - --format text --color never", apply: replaceStdout("\x1b[31mChange workflow plan\x1b[0m\n")},
		{name: "planner text suffix", match: "change plan --input - --format text --color never", apply: appendStdout("surplus\n")},
		{name: "planner color denial for wrong route", match: "change plan --input - --color never", apply: func(result workflowsmoke.Result) workflowsmoke.Result {
			result.Stderr = []byte("native-evidence-guidance --color requires --format text\n")
			return result
		}},
		{name: "failure stdout", match: "change plan", apply: func(result workflowsmoke.Result) workflowsmoke.Result {
			result.Stdout = []byte("unexpected")
			return result
		}},
		{name: "guidance slots", match: "native-evidence-guidance", apply: replaceStdout(`{"guidanceId":"proofkit.native-evidence-guidance.v1","slots":[]}\n`)},
		{name: "guidance applicability", match: "native-evidence-guidance", apply: replaceStdoutFragment(`"applicabilityClass": "always"`, `"applicabilityClass": "external_process"`)},
		{name: "guidance middle slot", match: "native-evidence-guidance", apply: replaceStdoutFragment(`"slotId": "output_bounds"`, `"slotId": "wrong"`)},
		{name: "guidance text suffix", match: "native-evidence-guidance --format text --color never", apply: appendStdout("surplus\n")},
		{name: "project view identity", match: "view --repo-root ", matchPrefix: true, materializedOnly: true, apply: replaceStdoutFragment(`"planKind": "proofkit.requirement-browser-server-plan"`, `"planKind": "wrong"`)},
		{name: "project view wrong mode", match: "view --repo-root ", matchPrefix: true, materializedOnly: true, apply: replaceStdoutFragment(`"view": "workspace"`, `"view": "proof"`)},
		{name: "project view unbounded shape", match: "view --repo-root ", matchPrefix: true, materializedOnly: true, apply: replaceStdout(`{"ok":true}`)},
		{name: "project status identity", match: "status --repo-root ", matchPrefix: true, apply: replaceStdoutFragment(`"reportKind": "proofkit.project-status"`, `"reportKind": "wrong"`)},
		{name: "project next identity", match: "next --repo-root ", matchPrefix: true, apply: replaceStdoutFragment(`"packetKind": "proofkit.project-next-action"`, `"packetKind": "wrong"`)},
		{name: "materialized project status failure", match: "status --repo-root ", matchPrefix: true, materializedOnly: true, apply: func(result workflowsmoke.Result) workflowsmoke.Result {
			return workflowsmoke.Result{ExitCode: 1, Stderr: []byte("injected materialized-only failure\n")}
		}},
	}
	for _, mutation := range mutations {
		t.Run(mutation.name, func(t *testing.T) {
			applied := false
			runner := func(ctx context.Context, invocation workflowsmoke.Invocation) (workflowsmoke.Result, error) {
				result, err := applicationRunner(ctx, invocation)
				joined := strings.Join(invocation.Args, " ")
				matches := joined == mutation.match || (mutation.matchPrefix && strings.HasPrefix(joined, mutation.match))
				if matches && mutation.materializedOnly && !hasMaterializedProject(invocation) {
					matches = false
				}
				if matches && mutation.stdinTrustMode != "" && capabilityInputTrustMode(t, invocation) != mutation.stdinTrustMode {
					matches = false
				}
				if matches && mutation.stdinFragment != "" && !bytes.Contains(invocation.Input, []byte(mutation.stdinFragment)) {
					matches = false
				}
				if err == nil && !applied && matches {
					result = mutation.apply(result)
					applied = true
				}
				return result, err
			}
			if err := workflowsmoke.Verify(t.Context(), runner); err == nil {
				t.Fatal("carrier mutation was accepted")
			}
			if !applied {
				t.Fatalf("mutation route %q was not exercised", mutation.match)
			}
		})
	}
}

func capabilityInputTrustMode(t *testing.T, invocation workflowsmoke.Invocation) string {
	t.Helper()
	if len(invocation.Args) != 3 || invocation.Args[0] != "capability-map-admission" || invocation.Args[1] != "--input" || invocation.Args[2] != "-" {
		return ""
	}
	if invocation.StdinClass != workflowsmoke.StdinBytes {
		t.Fatal("guide input must be sent through stdin")
	}
	value, err := admission.DecodeJSON(bytes.NewReader(invocation.Input), int64(len(invocation.Input)))
	if err != nil {
		t.Fatalf("guide input must be strict JSON: %v", err)
	}
	record, ok := value.(map[string]any)
	if !ok {
		t.Fatal("guide input must be an object")
	}
	mode, ok := record["trustMode"].(string)
	if !ok || mode == "" {
		t.Fatal("guide input must declare trustMode")
	}
	return mode
}

func hasMaterializedProject(invocation workflowsmoke.Invocation) bool {
	for index := 0; index+1 < len(invocation.Args); index++ {
		if invocation.Args[index] != "--repo-root" {
			continue
		}
		_, err := os.Stat(filepath.Join(invocation.Args[index+1], filepath.FromSlash(adoptionmaterialization.ProjectManifestPath)))
		return err == nil
	}
	return false
}

func TestRunProcessRejectsTimeout(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	_, err := workflowsmoke.RunProcess(ctx, helperCarrier("hang"), workflowsmoke.Invocation{StdinClass: workflowsmoke.StdinBytes})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("timeout error=%v, want context deadline", err)
	}
}

func TestRunProcessRejectsOutputOverflow(t *testing.T) {
	for _, test := range []struct {
		mode string
		want string
	}{
		{mode: "stdout-overflow", want: "stdout exceeds"},
		{mode: "stderr-overflow", want: "stderr exceeds"},
	} {
		t.Run(test.mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			_, err := workflowsmoke.RunProcess(ctx, helperCarrier(test.mode), workflowsmoke.Invocation{StdinClass: workflowsmoke.StdinBytes})
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("overflow error=%v, want %s", err, test.want)
			}
		})
	}
}

func TestRunProcessAcceptsExactOutputBounds(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	result, err := workflowsmoke.RunProcess(ctx, helperCarrier("output-boundary"), workflowsmoke.Invocation{StdinClass: workflowsmoke.StdinBytes})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Stdout) != 256*1024 || len(result.Stderr) != 64*1024 {
		t.Fatalf("output lengths=(%d,%d), want (%d,%d)", len(result.Stdout), len(result.Stderr), 256*1024, 64*1024)
	}
}

func TestRunProcessCustomOutputLimitsAreExact(t *testing.T) {
	const stdoutBytes = 1024
	const stderrBytes = 128
	invocation := workflowsmoke.Invocation{StdinClass: workflowsmoke.StdinBytes}
	tests := []struct {
		name   string
		limits workflowsmoke.ProcessOutputLimits
		want   string
	}{
		{name: "exact", limits: workflowsmoke.ProcessOutputLimits{MaximumStdoutBytes: stdoutBytes, MaximumStderrBytes: stderrBytes}},
		{name: "stdout one over", limits: workflowsmoke.ProcessOutputLimits{MaximumStdoutBytes: stdoutBytes - 1, MaximumStderrBytes: stderrBytes}, want: "stdout exceeds"},
		{name: "stderr one over", limits: workflowsmoke.ProcessOutputLimits{MaximumStdoutBytes: stdoutBytes, MaximumStderrBytes: stderrBytes - 1}, want: "stderr exceeds"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			result, err := workflowsmoke.RunProcessWithOutputLimits(ctx, helperCarrier("custom-output-boundary"), invocation, test.limits)
			if test.want != "" {
				if err == nil || !strings.Contains(err.Error(), test.want) {
					t.Fatalf("one-over custom output error=%v, want %s", err, test.want)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(result.Stdout) != stdoutBytes || len(result.Stderr) != stderrBytes {
				t.Fatalf("output lengths=(%d,%d), want (%d,%d)", len(result.Stdout), len(result.Stderr), stdoutBytes, stderrBytes)
			}
		})
	}
}

func TestRunProcessRejectsInvalidCustomOutputLimitsBeforeStart(t *testing.T) {
	for _, limits := range []workflowsmoke.ProcessOutputLimits{
		{},
		{MaximumStdoutBytes: 0, MaximumStderrBytes: 1},
		{MaximumStdoutBytes: 1, MaximumStderrBytes: 0},
		{MaximumStdoutBytes: (8 << 20) + 1, MaximumStderrBytes: 1},
		{MaximumStdoutBytes: 1, MaximumStderrBytes: 9 << 20},
	} {
		if _, err := workflowsmoke.RunProcessWithOutputLimits(t.Context(), helperCarrier("hang"), workflowsmoke.Invocation{StdinClass: workflowsmoke.StdinBytes}, limits); err == nil {
			t.Fatalf("invalid limits %#v were accepted", limits)
		}
	}
	if _, err := workflowsmoke.RunProcessWithOutputLimits(t.Context(), helperCarrier("no-read"), workflowsmoke.Invocation{StdinClass: workflowsmoke.StdinBytes}, workflowsmoke.ProcessOutputLimits{
		MaximumStdoutBytes: 8 << 20,
		MaximumStderrBytes: 8 << 20,
	}); err != nil {
		t.Fatalf("exact package hard limits were rejected: %v", err)
	}
}

func TestRunProcessProvesUnreadStdin(t *testing.T) {
	t.Run("non-reader exits", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		result, err := workflowsmoke.RunProcess(ctx, helperCarrier("no-read"), workflowsmoke.Invocation{StdinClass: workflowsmoke.StdinMustRemainUnread})
		if err != nil {
			t.Fatal(err)
		}
		if result.ExitCode != 0 {
			t.Fatalf("exit code=%d want 0", result.ExitCode)
		}
	})
	t.Run("reader blocks", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
		defer cancel()
		_, err := workflowsmoke.RunProcess(ctx, helperCarrier("read-stdin"), workflowsmoke.Invocation{StdinClass: workflowsmoke.StdinMustRemainUnread})
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("stdin-read error=%v, want context deadline", err)
		}
	})
}

func TestWorkflowSmokeProcessHelper(t *testing.T) {
	mode := os.Getenv(processHelperMode)
	if mode == "" {
		return
	}
	switch mode {
	case "hang":
		time.Sleep(time.Hour)
	case "stdout-overflow":
		_, _ = os.Stdout.Write(bytes.Repeat([]byte{'x'}, 512*1024))
	case "stderr-overflow":
		_, _ = os.Stderr.Write(bytes.Repeat([]byte{'x'}, 128*1024))
	case "output-boundary":
		_, _ = os.Stdout.Write(bytes.Repeat([]byte{'x'}, 256*1024))
		_, _ = os.Stderr.Write(bytes.Repeat([]byte{'x'}, 64*1024))
	case "custom-output-boundary":
		_, _ = os.Stdout.Write(bytes.Repeat([]byte{'x'}, 1024))
		_, _ = os.Stderr.Write(bytes.Repeat([]byte{'x'}, 128))
	case "read-stdin":
		_, _ = io.Copy(io.Discard, os.Stdin)
	case "no-read":
	case "spawn-descendant":
		child := exec.Command(os.Args[0], "-test.run=^TestWorkflowSmokeProcessHelper$", "--")
		child.Env = append(os.Environ(), processHelperMode+"=hang")
		if err := child.Start(); err != nil {
			_, _ = fmt.Fprintln(os.Stderr, "start descendant failed")
			os.Exit(2)
		}
		_, _ = fmt.Fprintln(os.Stdout, child.Process.Pid)
		_ = child.Process.Release()
	default:
		_, _ = fmt.Fprintf(os.Stderr, "unsupported helper mode")
		os.Exit(2)
	}
	os.Exit(0)
}

func applicationRunner(ctx context.Context, invocation workflowsmoke.Invocation) (workflowsmoke.Result, error) {
	var stdin io.Reader = bytes.NewReader(invocation.Input)
	if invocation.StdinClass == workflowsmoke.StdinMustRemainUnread {
		stdin = unreadableReader{}
	}
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	exitCode := app.Run(ctx, invocation.Args, stdin, &stdout, &stderr)
	return workflowsmoke.Result{ExitCode: exitCode, Stdout: stdout.Bytes(), Stderr: stderr.Bytes()}, nil
}

type unreadableReader struct{}

func (unreadableReader) Read([]byte) (int, error) {
	return 0, fmt.Errorf("stdin must remain unread")
}

func helperCarrier(mode string) workflowsmoke.ProcessCarrier {
	return workflowsmoke.ProcessCarrier{
		Executable:  os.Args[0],
		Prefix:      []string{"-test.run=^TestWorkflowSmokeProcessHelper$", "--"},
		Environment: append(os.Environ(), processHelperMode+"="+mode),
	}
}

func replaceStdout(value string) func(workflowsmoke.Result) workflowsmoke.Result {
	return func(result workflowsmoke.Result) workflowsmoke.Result {
		result.Stdout = []byte(value)
		return result
	}
}

func replaceStdoutFragment(oldValue string, newValue string) func(workflowsmoke.Result) workflowsmoke.Result {
	return func(result workflowsmoke.Result) workflowsmoke.Result {
		result.Stdout = bytes.Replace(result.Stdout, []byte(oldValue), []byte(newValue), 1)
		return result
	}
}

func appendStdout(value string) func(workflowsmoke.Result) workflowsmoke.Result {
	return func(result workflowsmoke.Result) workflowsmoke.Result {
		result.Stdout = append(result.Stdout, value...)
		return result
	}
}
