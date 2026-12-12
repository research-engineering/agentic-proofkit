package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/mattn/go-isatty"
	"github.com/research-engineering/agentic-proofkit/internal/app"
	"github.com/research-engineering/agentic-proofkit/internal/kernel/cliexec"
	"github.com/research-engineering/agentic-proofkit/internal/kernel/diagnostic"
)

func main() {
	// A broken stdout must reach the CLI writer as EPIPE, including on fd 1.
	// Notify catches only SIGPIPE for this process. Unlike ignoring it, this
	// does not leave an ignored signal disposition in programs we launch.
	signal.Notify(make(chan os.Signal, 1), syscall.SIGPIPE)
	renderer, err := cliexec.AdmitLauncherProfile(
		os.Getenv(cliexec.LauncherProfileEnvironment),
		os.Getenv(cliexec.PythonExecutableEnvironment),
	)
	if err != nil {
		diagnostic.WriteError(os.Stderr, err)
		os.Exit(1)
	}
	_, noColorPresent := os.LookupEnv("NO_COLOR")
	capabilities := app.PresentationCapabilities{
		StdoutIsTTY:    isatty.IsTerminal(os.Stdout.Fd()) || isatty.IsCygwinTerminal(os.Stdout.Fd()),
		NoColorPresent: noColorPresent,
	}
	os.Exit(app.RunWithRendererAndCapabilities(context.Background(), os.Args[1:], os.Stdin, os.Stdout, os.Stderr, renderer, capabilities))
}
