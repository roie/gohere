package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSetupStopsOutdatedServiceBeforeReinstalling(t *testing.T) {
	for _, outdated := range []bool{false, true} {
		var calls []string
		stubServiceUpdate(t, outdated, &calls)
		if err := Setup(t.Context()); err != nil {
			t.Fatal(err)
		}
		want := "setup"
		if outdated {
			want = "stop,setup"
		}
		if got := strings.Join(calls, ","); got != want {
			t.Fatalf("outdated=%v: calls = %q, want %q", outdated, got, want)
		}
	}
}

func TestSetupKeepsOutdatedServiceWhenStopFails(t *testing.T) {
	var calls []string
	stubServiceUpdate(t, true, &calls)
	stopErr := errors.New("router stop unconfirmed")
	serviceStopFunc = func(context.Context) error { return stopErr }
	if err := Setup(t.Context()); !errors.Is(err, stopErr) {
		t.Fatalf("Setup error = %v, want %v", err, stopErr)
	}
	if len(calls) != 0 {
		t.Fatalf("calls = %q, want setup skipped after failed stop", calls)
	}
}

func TestEnsureRouterOnlyReportsOutdatedHealthyService(t *testing.T) {
	var calls []string
	stubServiceUpdate(t, true, &calls)
	var out strings.Builder
	if err := ensureRouter(t.Context(), &out, func(context.Context) error { return nil }, false); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 0 {
		t.Fatalf("calls = %q, want no service changes", calls)
	}
	if !strings.Contains(out.String(), "gohere setup") {
		t.Fatalf("output = %q, want setup hint", out.String())
	}
}

func TestServiceBinaryOutdated(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
			t.Fatal(err)
		}
		return path
	}
	current := write("current", "gohere 1.0")
	for _, tt := range []struct {
		name   string
		stable string
		want   bool
	}{
		{"same file", current, false},
		{"identical copy", write("copy", "gohere 1.0"), false},
		{"same size", write("same-size", "gohere 0.9"), true},
		{"different size", write("older", "gohere 0.11"), true},
		{"not installed", filepath.Join(dir, "missing"), false},
	} {
		if got := serviceBinaryOutdated(current, tt.stable); got != tt.want {
			t.Errorf("%s: outdated = %v, want %v", tt.name, got, tt.want)
		}
	}
}

func stubServiceUpdate(t *testing.T, outdated bool, calls *[]string) {
	t.Helper()
	oldOutdated, oldStop, oldSetup := installedServiceOutdatedFunc, serviceStopFunc, setupFunc
	t.Cleanup(func() {
		installedServiceOutdatedFunc, serviceStopFunc, setupFunc = oldOutdated, oldStop, oldSetup
	})
	installedServiceOutdatedFunc = func() bool { return outdated }
	serviceStopFunc = func(context.Context) error {
		*calls = append(*calls, "stop")
		return nil
	}
	setupFunc = func(context.Context) error {
		*calls = append(*calls, "setup")
		return nil
	}
}
