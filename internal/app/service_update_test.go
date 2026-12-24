package app

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/roie/gohere/internal/cli"
	"github.com/roie/gohere/internal/router"
	"github.com/roie/gohere/internal/setup"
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

func TestReleaseVersionComparisonPreventsDowngrade(t *testing.T) {
	if !shouldUpgradeService("v1.10.0", "gohere 1.9.9\n") {
		t.Fatal("expected numeric release comparison")
	}
	if !shouldUpgradeService("1.4.0", "gohere 1.3.9\n") {
		t.Fatal("newer CLI should upgrade the installed service")
	}
	if shouldUpgradeService("1.4.0", "unknown") {
		t.Fatal("unknown installed version must not be replaced automatically")
	}
	for _, test := range []struct {
		current   string
		installed string
	}{
		{current: "1.3.9", installed: "gohere 1.4.0"},
		{current: "1.4.0", installed: "gohere 1.4.0"},
		{current: "dev", installed: "gohere 1.3.9"},
		{current: "1.4.0", installed: "gohere dev"},
		{current: "1.4.0", installed: "gohere 1.2.0-rc.1"},
		{current: "1.4.0-rc.2", installed: "gohere 1.3.9"},
		{current: "1.4.0", installed: "gohere1.3.9"},
		{current: "1.4.0", installed: "gohere 1.03.9"},
	} {
		if shouldUpgradeService(test.current, test.installed) {
			t.Fatalf("unexpected upgrade from installed %q using %q", test.installed, test.current)
		}
	}
}

func stubLaunchUpdate(t *testing.T, answer string, calls *[]string) *recordingAdminClient {
	t.Helper()
	useTestHome(t)
	noWSL(t)
	stubServiceUpdate(t, true, calls)
	previousVersion, previousRead := Version, serviceVersionFunc
	t.Cleanup(func() { Version, serviceVersionFunc = previousVersion, previousRead })
	Version = "0.12.0"
	serviceVersionFunc = func(context.Context, string) string { return "gohere 0.11.0" }
	oldInput, oldOS, oldLinux := promptInput, runtimeGOOS, setupLinuxFunc
	t.Cleanup(func() { promptInput, runtimeGOOS, setupLinuxFunc = oldInput, oldOS, oldLinux })
	promptInput = strings.NewReader(answer)
	runtimeGOOS = func() string { return "linux" }
	setupLinuxFunc = func(_ context.Context, cfg setup.Config) error {
		if err := cfg.BeforeReplace(); err != nil {
			return err
		}
		if cfg.HTTPS {
			*calls = append(*calls, "https")
		} else {
			*calls = append(*calls, "update")
		}
		return nil
	}
	client := &recordingAdminClient{}
	defaultAdminClientFunc = func() (adminClient, error) { return client, nil }
	return client
}

func TestRunUpdatesIdleServiceAndLaunchesProject(t *testing.T) {
	var calls []string
	client := stubLaunchUpdate(t, "", &calls)
	dir := tempProject(t, map[string]string{"index.html": "<h1>site</h1>"})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var stdout, stderr strings.Builder
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, cli.Command{Kind: cli.CommandRun, Script: "dev", HTTP: true}, dir, &stdout, &stderr)
	}()
	client.waitForUpsert(t)
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if strings.Join(calls, ",") != "stop,update" || !strings.Contains(stdout.String(), ".localhost") || strings.Contains(stderr.String(), "?") {
		t.Fatalf("calls=%v stdout=%q stderr=%q", calls, stdout.String(), stderr.String())
	}
}

func TestLaunchUpdateAfterRestartWaitsForHealth(t *testing.T) {
	var calls []string
	client := stubLaunchUpdate(t, "y\n", &calls)
	client.routes = []router.Route{{State: router.RouteStatePending, ReservationExpiresAt: time.Now().Add(-time.Minute)}, {LeaseExpiresAt: time.Now().Add(-time.Minute)}}
	previous := startInstalledRouterFunc
	t.Cleanup(func() { startInstalledRouterFunc = previous })
	startInstalledRouterFunc = func(context.Context) error { calls = append(calls, "start"); return nil }
	checks := 0
	health := func(context.Context) error {
		if len(calls) == 0 {
			return os.ErrNotExist
		}
		if calls[len(calls)-1] == "update" {
			checks++
			if checks == 1 {
				return os.ErrNotExist
			}
		}
		return nil
	}
	var out strings.Builder
	if err := ensureRouter(t.Context(), &out, health, false); err != nil {
		t.Fatal(err)
	}
	if strings.Join(calls, ",") != "start,stop,update" || checks != 2 {
		t.Fatalf("calls=%v checks=%d output=%q", calls, checks, out.String())
	}
}

func TestLaunchDefersServiceUpdate(t *testing.T) {
	for _, route := range []router.Route{{Host: "other.localhost"}, {State: router.RouteStatePending, ReservationExpiresAt: time.Now().Add(time.Minute)}} {
		var calls []string
		client := stubLaunchUpdate(t, "", &calls)
		client.routes = []router.Route{route}
		var out strings.Builder
		if err := ensureRouter(t.Context(), &out, client.Health, false); err != nil || len(calls) != 0 || out.Len() != 0 {
			t.Fatalf("calls=%v output=%q err=%v", calls, out.String(), err)
		}
	}
}

func TestLaunchKeepsUnverifiedOrNewerService(t *testing.T) {
	for _, installed := range []string{"", "gohere dev", "gohere 0.12.0", "gohere 1.0.0"} {
		t.Run(installed, func(t *testing.T) {
			var calls []string
			client := stubLaunchUpdate(t, "yes\n", &calls)
			serviceVersionFunc = func(context.Context, string) string { return installed }
			for _, https := range []bool{false, true} {
				var out strings.Builder
				err := ensureRouter(t.Context(), &out, client.Health, https)
				if (err != nil) != https || len(calls) != 0 || out.Len() != 0 {
					t.Fatalf("https=%v calls=%v out=%q err=%v", https, calls, out.String(), err)
				}
			}
		})
	}
}

func TestLaunchRecoveryKeepsNewerService(t *testing.T) {
	var calls []string
	stubLaunchUpdate(t, "yes\n", &calls)
	serviceVersionFunc = func(context.Context, string) string { return "gohere 1.0.0" }
	oldStart := startInstalledRouterFunc
	t.Cleanup(func() { startInstalledRouterFunc = oldStart })
	startInstalledRouterFunc = func(context.Context) error { return os.ErrNotExist }
	health := func(context.Context) error {
		if len(calls) > 0 {
			return nil
		}
		return os.ErrNotExist
	}
	var out strings.Builder
	err := ensureRouter(t.Context(), &out, health, false)
	if err == nil || len(calls) != 0 || out.Len() != 0 {
		t.Fatalf("calls=%v output=%q err=%v", calls, out.String(), err)
	}
}

func TestLaunchRechecksVersionBeforeStopping(t *testing.T) {
	var calls []string
	client := stubLaunchUpdate(t, "", &calls)
	reads := 0
	serviceVersionFunc = func(context.Context, string) string {
		reads++
		if reads == 1 {
			return "gohere 0.11.0"
		}
		return "gohere 0.13.0"
	}
	if err := ensureRouter(t.Context(), io.Discard, client.Health, false); err != nil || len(calls) != 0 {
		t.Fatalf("calls=%v, err=%v", calls, err)
	}
}

func TestLaunchRequiresHTTPSPermissionBeforeUpdate(t *testing.T) {
	var calls []string
	client := stubLaunchUpdate(t, "n\n", &calls)
	if err := ensureRouter(t.Context(), io.Discard, client.Health, true); err == nil || len(calls) != 0 {
		t.Fatalf("calls=%v err=%v", calls, err)
	}
}

type busyDuringUpdate struct {
	*recordingAdminClient
	reads int
}

func (c *busyDuringUpdate) Routes(context.Context) ([]router.Route, error) {
	c.reads++
	if c.reads == 1 {
		return nil, nil
	}
	return []router.Route{{Host: "new.localhost"}}, nil
}

func TestLaunchUpdateRechecksBeforeStopping(t *testing.T) {
	var calls []string
	client := &busyDuringUpdate{recordingAdminClient: stubLaunchUpdate(t, "yes\n", &calls)}
	defaultAdminClientFunc = func() (adminClient, error) { return client, nil }
	var out strings.Builder
	if err := ensureRouter(t.Context(), &out, client.Health, false); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 0 || client.reads < 2 {
		t.Fatalf("calls=%v route reads=%d", calls, client.reads)
	}
}

func TestLaunchUpdateLeavesPipedInputAlone(t *testing.T) {
	var calls []string
	client := stubLaunchUpdate(t, "", &calls)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if _, err := w.WriteString("yes\n"); err != nil {
		t.Fatal(err)
	}
	w.Close()
	promptInput = r
	var out strings.Builder
	if err := ensureRouter(t.Context(), &out, client.Health, false); err != nil {
		t.Fatal(err)
	}
	input, err := io.ReadAll(r)
	if err != nil || string(input) != "yes\n" || strings.Join(calls, ",") != "stop,update" {
		t.Fatalf("input=%q error=%v calls=%v", input, err, calls)
	}
}

func TestLaunchUpdateWithHTTPSSetup(t *testing.T) {
	for _, busy := range []bool{false, true} {
		var calls []string
		client := stubLaunchUpdate(t, "yes\n", &calls)
		if busy {
			client.routes = []router.Route{{Host: "running.localhost"}}
		}
		var out strings.Builder
		err := ensureRouter(t.Context(), &out, client.Health, true)
		if busy {
			if err == nil || len(calls) > 0 {
				t.Fatalf("busy router changed for HTTPS: %v, %v", calls, err)
			}
		} else if err != nil || strings.Join(calls, ",") != "stop,https" || !strings.Contains(out.String(), "HTTPS") {
			t.Fatalf("calls=%v output=%q err=%v", calls, out.String(), err)
		}
	}
}

func TestLaunchUpdateFailsClosed(t *testing.T) {
	for _, failure := range []string{"routes", "stop", "install"} {
		t.Run(failure, func(t *testing.T) {
			var calls []string
			client := stubLaunchUpdate(t, "y\n", &calls)
			failureErr := errors.New("operation failed")

			switch failure {
			case "routes":
				defaultAdminClientFunc = func() (adminClient, error) { return routesErrorAdminClient{err: failureErr}, nil }
			case "stop":
				serviceStopFunc = func(context.Context) error { return failureErr }
			case "install":
				setupLinuxFunc = func(context.Context, setup.Config) error { return failureErr }
			}
			var out strings.Builder
			err := ensureRouter(t.Context(), &out, client.Health, false)
			if !errors.Is(err, failureErr) || len(calls) != 0 {
				t.Fatalf("error=%v calls=%v", err, calls)
			}
		})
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
