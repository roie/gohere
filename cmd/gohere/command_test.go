package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestRawCommandPreservesExitCode(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRawCommandHelper$", "--", "--", os.Args[0], "-test.run=^TestRawCommandHelper$", "--", "fail")
	cmd.Dir = t.TempDir()
	cmd.Env = append(os.Environ(), "GOHERE_RAW_COMMAND_TEST=1")
	output, err := cmd.CombinedOutput()
	exit, ok := errors.AsType[*exec.ExitError](err)
	if !ok || exit.ExitCode() != 37 {
		t.Fatalf("command err = %v, want exit 37; output: %s", err, output)
	}
	if !strings.Contains(string(output), "gohere error: command failed.") {
		t.Fatalf("output = %q, want the command failure diagnostic", output)
	}
}

func TestRawCommandHelper(t *testing.T) {
	if os.Getenv("GOHERE_RAW_COMMAND_TEST") != "1" {
		return
	}
	args := os.Args[slices.Index(os.Args, "--")+1:]
	if args[0] == "fail" {
		os.Exit(37)
	}
	os.Args = append(os.Args[:1], args...)
	main()
	os.Exit(0)
}
