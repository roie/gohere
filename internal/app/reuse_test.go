package app

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/roie/gohere/internal/cli"
	"github.com/roie/gohere/internal/router"
	"github.com/roie/gohere/internal/runner"
)

type sharingAdmin struct {
	recordingAdminClient
	shared router.RouteRef
}

func (c *sharingAdmin) CreateLANShare(_ context.Context, ref router.RouteRef) (router.LANShareResult, error) {
	c.shared = ref
	return router.LANShareResult{}, nil
}

func (c *sharingAdmin) DeleteLANShare(context.Context, router.RouteRef) error { return nil }

type failingReuseProbe struct {
	sharingAdmin
	deleted bool
}

func (c *failingReuseProbe) ProbeTarget(context.Context, string) (bool, error) {
	c.probeCalls++
	return c.probeCalls == 1, nil
}

func (c *failingReuseProbe) DeleteLANShare(context.Context, router.RouteRef) error {
	c.deleted = true
	return nil
}

func TestFailedReuseProbeKeepsExistingLANShare(t *testing.T) {
	dir := tempProject(t, map[string]string{"package.json": `{"scripts":{"dev":"vite"}}`})
	cmd := cli.Command{Kind: cli.CommandRun, Script: "dev", ShareMode: "lan"}
	plan, err := PrepareRun(cmd, dir)
	if err != nil {
		t.Fatal(err)
	}
	plan.URLScheme = "https"
	client := &failingReuseProbe{}
	reserved, err := client.ReserveRoutes(t.Context(), router.ReservationRequest{RunID: "original", TTL: time.Minute, Routes: []router.RouteReservation{routeReservationForPlan(cmd, plan)}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.ActivateRoutes(t.Context(), "original", reserved.PendingRefs(), nil); err != nil {
		t.Fatal(err)
	}
	client.routes[0].LANShare.State = router.LANShareSuspended
	err = runPlannedSingle(t.Context(), cmd, plan, client, io.Discard, io.Discard)
	if !errors.Is(err, errTargetUnreachable) || client.deleted {
		t.Fatalf("err=%v, deleted existing LAN share=%t", err, client.deleted)
	}
}

func TestGroupDoesNotReuseDifferentScriptWithSameLabel(t *testing.T) {
	dir := tempProject(t, map[string]string{"package.json": `{"scripts":{"dev:web":"vite","preview:web":"vite preview"}}`})
	prepare := func(script string) multiRunItem {
		cmd := cli.Command{Kind: cli.CommandRun, Script: script}
		plan, err := PrepareRun(cmd, dir)
		if err != nil {
			t.Fatal(err)
		}
		plan.Host = multiScriptHost(script, plan.Host)
		plan.URLScheme = "https"
		return multiRunItem{cmd: cmd, plan: plan}
	}
	dev := prepare("dev:web")
	client := &recordingAdminClient{}
	reserved, err := client.ReserveRoutes(t.Context(), router.ReservationRequest{RunID: "dev", TTL: time.Minute, Routes: []router.RouteReservation{routeReservationForPlan(dev.cmd, dev.plan)}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.ActivateRoutes(t.Context(), "dev", reserved.PendingRefs(), nil); err != nil {
		t.Fatal(err)
	}
	err = runPlannedGroup(t.Context(), false, []multiRunItem{prepare("preview:web")}, client, io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), dev.plan.Host) || client.reserveCalls != 1 {
		t.Fatalf("expected launch conflict before reserving: %v", err)
	}
}

func TestCannotShareUnverifiedReusedStaticServer(t *testing.T) {
	dir := t.TempDir()
	replacement := httptest.NewServer(http.NotFoundHandler())
	defer replacement.Close()
	plan := RunPlan{Static: true, LaunchID: launchID("static", "false"), Host: "site.localhost", URLScheme: "http", CWD: dir}
	client := &sharingAdmin{}
	client.routes = []router.Route{{ID: "stale", Generation: 1, LaunchID: plan.LaunchID, Mode: "static", Host: plan.Host, PreferredScheme: "http", CWD: dir, OwnerEnv: runOwnerEnv(), Target: replacement.URL, LeaseExpiresAt: time.Now().Add(time.Minute)}}
	err := runPlannedSingle(t.Context(), cli.Command{ShareMode: "lan"}, plan, client, io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "stop") || client.shared.ID != "" {
		t.Fatalf("shared PID-less static target: %v, share=%v", err, client.shared)
	}
}

func TestReuseRejectsReclaimedListener(t *testing.T) {
	dir := t.TempDir()
	other := httptest.NewServer(http.NotFoundHandler())
	defer other.Close()
	plan := RunPlan{LaunchID: "same", Host: "test.localhost", URLScheme: "http", CWD: dir}
	route := router.Route{LaunchID: "same", ID: "stale", Generation: 1, Host: plan.Host, PreferredScheme: "http", CWD: dir,
		OwnerEnv: runOwnerEnv(), PID: os.Getpid(), ProcessIdentity: "previous-process", Target: other.URL, LeaseExpiresAt: time.Now().Add(time.Minute)}
	client := &sharingAdmin{}
	client.routes = []router.Route{route}
	err := runPlannedSingle(t.Context(), cli.Command{ShareMode: "lan"}, plan, client, io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "stop") || client.shared.ID != "" {
		t.Fatalf("stale process reused: %v, share=%v", err, client.shared)
	}
}

func TestRepeatLaunchAfterHostnameCollision(t *testing.T) {
	client := &recordingAdminClient{}
	cwd := t.TempDir()
	cmd := cli.Command{}
	plan := RunPlan{CWD: cwd, Host: "site.localhost", Name: "site", URLScheme: "http", LaunchID: "dev", Port: 43100}
	client.routes = []router.Route{{Host: plan.Host, CWD: t.TempDir(), Target: "http://127.0.0.1:43200"}}
	req := router.ReservationRequest{RunID: "first", TTL: time.Minute, Routes: []router.RouteReservation{routeReservationForPlan(cmd, plan)}}
	res, err := client.ReserveRoutes(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	active, err := client.ActivateRoutes(t.Context(), req.RunID, res.PendingRefs(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if active[0].Host == plan.Host {
		t.Fatal("missing collision")
	}
	for _, fixed := range []bool{false, true} {
		plan.FixedPort = fixed
		route, ok, err := plannedReusableRoute(t.Context(), client, plan)
		if err != nil || !ok || route.Ref() != active[0].Ref() {
			t.Fatalf("missed collided route: reused=%t err=%v", ok, err)
		}
		candidate := routeReservationForPlan(cmd, plan)
		reuseRoute(&candidate, route)
		req.Routes[0] = candidate
		req.RunID = "again"
		repeat, err := client.ReserveRoutes(t.Context(), req)
		if err != nil || !repeat.Routes[0].Reused {
			t.Fatalf("repeat: %v %v", repeat, err)
		}
	}
	plan.LaunchID = "other"
	if _, _, err := plannedReusableRoute(t.Context(), client, plan); err == nil {
		t.Fatal("incompatible launch did not conflict")
	}
	plan.Port++
	req.Routes[0] = routeReservationForPlan(cmd, plan)
	if _, err := client.ReserveRoutes(t.Context(), req); err == nil {
		t.Fatal("router allowed a second reservation for the same logical host")
	}
	plan.Host = "alias.localhost"
	if _, ok, err := plannedReusableRoute(t.Context(), client, plan); err != nil || ok {
		t.Fatalf("different alias: reused=%t err=%v", ok, err)
	}
}

func TestLaunchIdentity(t *testing.T) {
	old := startRunnerFunc
	t.Cleanup(func() { startRunnerFunc = old })
	startRunnerFunc = func(context.Context, runner.Config) (*runner.Result, error) {
		return nil, errors.New("unexpected replacement")
	}
	prepare := func(t *testing.T, dir string, args ...string) (cli.Command, RunPlan) {
		t.Helper()
		cmd, err := cli.Parse(append([]string{"gohere"}, args...))
		if err != nil {
			t.Fatal(err)
		}
		plan, err := PrepareRun(cmd, dir)
		if err != nil {
			t.Fatal(err)
		}
		plan.URLScheme = "https"
		return cmd, plan
	}
	for _, tc := range []struct {
		name        string
		first, next []string
		reuse       bool
	}{
		{"same script", nil, []string{"dev"}, true},
		{"different script", nil, []string{"preview"}, false},
		{"fixed port", []string{":5173"}, []string{":5174"}, false},
		{"same fixed port", []string{":5173"}, []string{":5173"}, true},
		{"port flag", nil, []string{"--port-flag", "--custom-port"}, false},
		{"different raw arguments", []string{":5173", "--", "node", "a b"}, []string{":5173", "--", "node", "a", "b"}, false},
		{"same raw arguments", []string{":5173", "--", "node", "app.js"}, []string{":5173", "--", "node", "app.js"}, true},
		{"legacy", nil, nil, false},
		{"changed script", nil, nil, false},
		{"nearer package", []string{"--as", "shop"}, []string{"--as", "shop"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := tempProject(t, map[string]string{"package.json": `{"name":"shop","scripts":{"dev":"vite","preview":"vite preview"}}`})
			if tc.name == "nearer package" {
				dir = filepath.Join(dir, "subdir")
				if err := os.Mkdir(dir, 0700); err != nil {
					t.Fatal(err)
				}
			}
			cmd, plan := prepare(t, dir, tc.first...)
			client := &sharingAdmin{}
			reserved, err := client.ReserveRoutes(t.Context(), router.ReservationRequest{RunID: "one", TTL: time.Minute, Routes: []router.RouteReservation{routeReservationForPlan(cmd, plan)}})
			if err != nil {
				t.Fatal(err)
			}
			active, err := client.ActivateRoutes(t.Context(), "one", reserved.PendingRefs(), nil)
			if err != nil {
				t.Fatal(err)
			}
			if tc.name == "legacy" {
				client.routes[0] = router.Route{ID: active[0].ID, Generation: 1, Host: plan.Host, CWD: dir, ProjectRoot: dir, ProjectName: "shop", Mode: "package", Target: active[0].Target, PreferredScheme: "https"}
			}
			if tc.name == "changed script" {
				if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"name":"shop","scripts":{"dev":"vite --mode test"}}`), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if tc.name == "nearer package" {
				if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"name":"shop","scripts":{"dev":"vite"}}`), 0600); err != nil {
					t.Fatal(err)
				}
			}
			next, other := prepare(t, dir, tc.next...)
			next.ShareMode = "lan"
			err = runPlannedSingle(t.Context(), next, other, client, io.Discard, io.Discard)
			if tc.reuse {
				if err != nil || client.shared != active[0].Ref() {
					t.Fatalf("reuse: err=%v, shared=%v", err, client.shared)
				}
			} else if err == nil || !strings.Contains(err.Error(), plan.Host) || !strings.Contains(err.Error(), "stop") || client.shared.ID != "" || client.routes[0].LANShare != nil {
				t.Fatalf("expected conflict without sharing %s: err=%v, shared=%v", plan.Host, err, client.shared)
			}
			if len(client.routes) != 1 || client.reserveCalls > 2 {
				t.Fatalf("unexpected routes: %v", client.routes)
			}
		})
	}
}
