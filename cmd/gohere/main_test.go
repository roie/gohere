package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/roie/gohere/internal/lifecycle"
	"github.com/roie/gohere/internal/router"
)

func TestRouterRejectsForeignListenerUnderLiveWrapper(t *testing.T) {
	if os.Getenv("GOHERE_IDLE_WRAPPER") == "1" {
		_, _ = io.Copy(io.Discard, os.Stdin)
		return
	}
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestRouterRejectsForeignListenerUnderLiveWrapper$")
	cmd.Env = append(os.Environ(), "GOHERE_IDLE_WRAPPER=1")
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { in.Close(); cmd.Wait() }()
	identity, ok := lifecycle.ProcessIdentity(cmd.Process.Pid)
	if !ok {
		t.Fatal("wrapper identity unavailable")
	}
	foreign := httptest.NewServer(http.NotFoundHandler())
	defer foreign.Close()
	if routerStartConfig().RouteOwnerVerified(router.Route{PID: cmd.Process.Pid, ProcessIdentity: identity, Target: foreign.URL}) {
		t.Fatal("LAN recovery authorized unrelated listener")
	}
}

func TestWaitForRouterDrainsAfterContextCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	routerDone := make(chan struct{})
	done := make(chan struct{})

	go func() {
		waitForRouter(ctx, routerDone)
		close(done)
	}()

	cancel()
	select {
	case <-done:
		t.Fatal("returned before shutdown completed")
	case <-time.After(50 * time.Millisecond):
	}
	close(routerDone)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("waitForRouter did not return after shutdown")
	}
}

func TestWaitForRouterStopsOnRouterDone(t *testing.T) {
	ctx := context.Background()
	routerDone := make(chan struct{})
	done := make(chan struct{})

	go func() {
		waitForRouter(ctx, routerDone)
		close(done)
	}()

	close(routerDone)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("waitForRouter did not return after router shutdown")
	}
}

func TestPrintVersion(t *testing.T) {
	oldVersion := version
	defer func() {
		version = oldVersion
	}()

	version = "0.1.0"
	var out bytes.Buffer
	printVersion(&out)

	if out.String() != "gohere 0.1.0\n" {
		t.Fatalf("version output = %q", out.String())
	}
}

func TestPrintUsageIndentsExamples(t *testing.T) {
	var out bytes.Buffer
	printUsage(&out, "")

	if !bytes.Contains(out.Bytes(), []byte("\n  gohere :5173 -- npm run dev\n")) {
		t.Fatalf("usage output = %q", out.String())
	}
}

func TestPrintUsageDescribesFlags(t *testing.T) {
	var out bytes.Buffer
	printUsage(&out, "")

	for _, want := range []string{
		"--open",
		"open the URL in your browser",
		"--live",
		"auto-refresh static pages when files change",
		"--as NAME",
		"use NAME.localhost for this run",
		"--share=lan",
		"share this route on the local network",
		"--verbose",
		"show target, command, and service details",
		"--port-flag FLAG",
		"override the dev server port flag",
	} {
		if !bytes.Contains(out.Bytes(), []byte(want)) {
			t.Fatalf("usage output missing %q:\n%s", want, out.String())
		}
	}
}

func TestPrintUsageDoctorTopicIsSpecific(t *testing.T) {
	var out bytes.Buffer
	printUsage(&out, "doctor")

	for _, want := range []string{
		"Usage:\n  gohere doctor\n",
		"Checks the gohere service",
	} {
		if !bytes.Contains(out.Bytes(), []byte(want)) {
			t.Fatalf("doctor usage missing %q:\n%s", want, out.String())
		}
	}
	if bytes.Contains(out.Bytes(), []byte("gohere pages/about.html")) {
		t.Fatalf("doctor usage should not include generic examples:\n%s", out.String())
	}
}

func TestPrintUsageListTopicIsSpecific(t *testing.T) {
	var out bytes.Buffer
	printUsage(&out, "list")

	for _, want := range []string{
		"Usage:\n  gohere list [--verbose|--json]\n",
		"Shows active .localhost routes",
		"--json",
		"machine-readable output",
	} {
		if !bytes.Contains(out.Bytes(), []byte(want)) {
			t.Fatalf("list usage missing %q:\n%s", want, out.String())
		}
	}
	if bytes.Contains(out.Bytes(), []byte("gohere pages/about.html")) {
		t.Fatalf("list usage should not include generic examples:\n%s", out.String())
	}
}

func TestPrintUsageStopTopicIsSpecific(t *testing.T) {
	var out bytes.Buffer
	printUsage(&out, "stop")

	for _, want := range []string{
		"Usage:\n  gohere stop [route|project|--all]\n",
		"Stops routes by current context",
	} {
		if !bytes.Contains(out.Bytes(), []byte(want)) {
			t.Fatalf("stop usage missing %q:\n%s", want, out.String())
		}
	}
	if bytes.Contains(out.Bytes(), []byte("gohere pages/about.html")) {
		t.Fatalf("stop usage should not include generic examples:\n%s", out.String())
	}
}
