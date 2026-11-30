package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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
	oldHealth, oldClient := routerHealthFunc, defaultAdminClientFunc
	t.Cleanup(func() {
		installedServiceOutdatedFunc, serviceStopFunc, setupFunc = oldOutdated, oldStop, oldSetup
		routerHealthFunc, defaultAdminClientFunc = oldHealth, oldClient
	})
	installedServiceOutdatedFunc = func() bool { return outdated }
	routerHealthFunc = func(context.Context) error { return nil }
	defaultAdminClientFunc = func() (adminClient, error) { return nil, errors.New("no token in tests") }
	serviceStopFunc = func(context.Context) error {
		*calls = append(*calls, "stop")
		return nil
	}
	setupFunc = func(context.Context) error {
		*calls = append(*calls, "setup")
		return nil
	}
}

func TestSetupReportsSuccessOnlyOnceTheServiceIsHealthy(t *testing.T) {
	var calls []string
	stubServiceUpdate(t, false, &calls)
	checks := 0
	routerHealthFunc = func(context.Context) error {
		checks++
		if checks < 3 {
			return errors.New("connection refused")
		}
		return nil
	}
	if err := Setup(t.Context()); err != nil {
		t.Fatal(err)
	}
	if checks != 3 {
		t.Fatalf("health checks = %d, want setup to wait until healthy", checks)
	}
}

func TestSetupFailsWithDiagnosticWhenTheServiceNeverBecomesHealthy(t *testing.T) {
	var calls []string
	stubServiceUpdate(t, false, &calls)
	oldTimeout := routerStartTimeout
	t.Cleanup(func() { routerStartTimeout = oldTimeout })
	routerStartTimeout = 50 * time.Millisecond
	routerHealthFunc = func(context.Context) error { return errors.New("dial tcp 127.0.0.1:39399: connection refused") }
	err := Setup(t.Context())
	if err == nil || !strings.Contains(err.Error(), "still not reachable") || !strings.Contains(err.Error(), "connection refused") {
		t.Fatalf("err = %v, want unreachable service with its cause", err)
	}
}

func TestSetupErrorReturnsWithoutWaitingForTheService(t *testing.T) {
	var calls []string
	stubServiceUpdate(t, false, &calls)
	setupErr := errors.New("sudo declined")
	setupFunc = func(context.Context) error { return setupErr }
	routerHealthFunc = func(context.Context) error { t.Fatal("waited for the service after setup failed"); return nil }
	if err := Setup(t.Context()); !errors.Is(err, setupErr) {
		t.Fatalf("err = %v, want setup error", err)
	}
}
