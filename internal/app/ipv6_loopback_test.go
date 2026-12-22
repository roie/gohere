package app

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/roie/gohere/internal/admin"
	"github.com/roie/gohere/internal/cli"
	"github.com/roie/gohere/internal/lifecycle"
	"github.com/roie/gohere/internal/router"
	"github.com/roie/gohere/internal/runner"
)

func requireIPv6Loopback(t *testing.T) {
	t.Helper()
	listener, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	listener.Close()
}

func plannedHostItem(t *testing.T, root string, index int, host string) multiRunItem {
	t.Helper()
	item := plannedProcessItem(t, root, index)
	item.plan.Env = append(item.plan.Env, "GOHERE_PLANNED_HOST="+host)
	return item
}

func plannedServerReachableAt(host string, port int) bool {
	client := &http.Client{Timeout: time.Second}
	resp, err := client.Get("http://" + net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return string(body) == "planned-owned-server"
}

func noWSL(t *testing.T) {
	t.Helper()
	old := detectWSLFunc
	detectWSLFunc = func() bool { return false }
	t.Cleanup(func() { detectWSLFunc = old })
}

func TestPlannedIPv6LoopbackPublishesTheVerifiedTarget(t *testing.T) {
	requireIPv6Loopback(t)
	useRealGroupRunners(t)
	noWSL(t)
	for _, grouped := range []bool{false, true} {
		t.Run(fmt.Sprintf("group=%t", grouped), func(t *testing.T) {
			store := router.NewMemoryStore()
			server := router.NewServer(router.Config{Token: "test-token", Store: store})
			adminServer := httptest.NewServer(server.AdminHandler())
			defer adminServer.Close()
			proxy := httptest.NewServer(server.HTTPHandler())
			defer proxy.Close()
			client := admin.NewClient(adminServer.URL, "test-token")
			root := t.TempDir()
			items := []multiRunItem{plannedHostItem(t, root, 0, "::1")}
			if grouped {
				items = append(items, plannedHostItem(t, root, 1, "127.0.0.1"))
			}
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() {
				if grouped {
					done <- runPlannedGroup(ctx, false, items, client, io.Discard, io.Discard)
				} else {
					done <- runPlannedSingle(ctx, items[0].cmd, items[0].plan, client, io.Discard, io.Discard)
				}
			}()
			defer func() {
				cancel()
				select {
				case <-done:
				case <-time.After(15 * time.Second):
					t.Error("launcher cleanup timed out")
				}
			}()
			want := map[string]string{items[0].plan.CWD: routeTarget("::1", items[0].plan.Port)}
			if grouped {
				want[items[1].plan.CWD] = routeTarget("127.0.0.1", items[1].plan.Port)
			}
			var routes []router.Route
			for deadline := time.Now().Add(20 * time.Second); ; {
				select {
				case err := <-done:
					t.Fatalf("launcher exited early: %v", err)
				default:
				}
				routes, _ = store.Load()
				ready := len(routes) == len(items)
				for _, route := range routes {
					ready = ready && route.EffectiveState() == router.RouteStateActive
				}
				if ready {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("routes never became active: %+v", routes)
				}
				time.Sleep(50 * time.Millisecond)
			}
			for _, route := range routes {
				if route.Target != want[route.CWD] || route.ListenTarget != want[route.CWD] {
					t.Fatalf("route %s target=%s listen=%s, want %s", route.Host, route.Target, route.ListenTarget, want[route.CWD])
				}
				request, _ := http.NewRequest(http.MethodGet, proxy.URL, nil)
				request.Host = route.Host
				response, err := http.DefaultClient.Do(request)
				if err != nil {
					t.Fatal(err)
				}
				body, _ := io.ReadAll(response.Body)
				response.Body.Close()
				if string(body) != "planned-owned-server" {
					t.Fatalf("proxy to %s = %d %q", route.Target, response.StatusCode, body)
				}
			}
		})
	}
}

func TestPlannedIPv6LoopbackNeverActivatesOnARouterWithoutV4(t *testing.T) {
	requireIPv6Loopback(t)
	useRealGroupRunners(t)
	noWSL(t)
	for _, grouped := range []bool{false, true} {
		t.Run(fmt.Sprintf("group=%t", grouped), func(t *testing.T) {
			root := t.TempDir()
			reused := plannedProcessItem(t, root, 0)
			result, err := runner.Start(t.Context(), runner.Config{Command: reused.plan.Command, Dir: reused.plan.CWD, Env: append(reused.plan.Env, "PORT="+strconv.Itoa(reused.plan.Port)), ChosenPort: reused.plan.Port, ListenHost: "127.0.0.1", Stdout: io.Discard, Stderr: io.Discard})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = result.Stop() })
			identity, ok := lifecycle.ProcessIdentity(result.PID())
			if !ok {
				t.Fatal("missing reused process identity")
			}
			existing := router.Route{ID: "reused", LaunchID: reused.plan.LaunchID, Generation: 3, State: router.RouteStateActive, Host: reused.plan.Host, PreferredScheme: "http", Target: routeTarget("127.0.0.1", result.Port), CWD: reused.plan.CWD, PID: result.PID(), ProcessIdentity: identity, OwnerEnv: runOwnerEnv()}
			store := router.NewMemoryStore()
			if err := store.Save([]router.Route{existing}); err != nil {
				t.Fatal(err)
			}
			handler := router.NewServer(router.Config{Token: "test-token", Store: store}).AdminHandler()
			older := http.NewServeMux()
			for _, path := range []string{router.RouterIdentityPath, "/health", "/routes", "/routes/", "/route-statuses", "/v2/", "/v3/", "/probe-target"} {
				older.Handle(path, handler)
			}
			var mu sync.Mutex
			var activations []string
			var atActivation []router.Route
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "/activate") {
					mu.Lock()
					activations = append(activations, r.URL.Path)
					atActivation, _ = store.Load()
					mu.Unlock()
				}
				older.ServeHTTP(w, r)
			}))
			defer srv.Close()
			client := admin.NewClient(srv.URL, "test-token")
			items := []multiRunItem{plannedHostItem(t, root, 1, "::1")}
			if grouped {
				items = append(items, plannedHostItem(t, root, 2, "127.0.0.1"), reused)
			}
			if grouped {
				err = runPlannedGroup(t.Context(), false, items, client, io.Discard, io.Discard)
			} else {
				err = runPlannedSingle(t.Context(), items[0].cmd, items[0].plan, client, io.Discard, io.Discard)
			}
			if err == nil || !strings.Contains(err.Error(), "gohere setup") {
				t.Fatalf("err = %v, want actionable router update error", err)
			}
			if len(activations) != 1 || !strings.HasPrefix(activations[0], "/v4/") {
				t.Fatalf("activation requests = %v, want one v4 attempt and no fallback", activations)
			}
			if len(atActivation) != len(items)+boolInt(!grouped) {
				t.Fatalf("routes at activation = %+v", atActivation)
			}
			for _, route := range atActivation {
				if route.ID != existing.ID && route.EffectiveState() != router.RouteStatePending {
					t.Fatalf("route activated on a router without v4: %+v", route)
				}
			}
			routes, _ := store.Load()
			if !reflect.DeepEqual(routes, []router.Route{existing}) {
				t.Fatalf("failed launch left routes: %+v", routes)
			}
			if !plannedServerReachable(result.Port) {
				t.Error("failed launch stopped the reused process")
			}
			for _, item := range items {
				if item.plan.CWD == reused.plan.CWD {
					continue
				}
				for _, name := range []string{"root.pid", "child.pid"} {
					data, err := os.ReadFile(filepath.Join(item.plan.CWD, name))
					if err != nil {
						t.Fatal(err)
					}
					pid, _ := strconv.Atoi(string(data))
					deadline := time.Now().Add(5 * time.Second)
					for lifecycle.PIDAlive(pid) && time.Now().Before(deadline) {
						time.Sleep(20 * time.Millisecond)
					}
					if lifecycle.PIDAlive(pid) {
						t.Errorf("failed launch left %s process %d alive", name, pid)
					}
				}
			}
		})
	}
}

func boolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}

func TestFixedPortReuseMatchesAnIPv6LoopbackRoute(t *testing.T) {
	requireIPv6Loopback(t)
	noWSL(t)
	for _, grouped := range []bool{false, true} {
		t.Run(fmt.Sprintf("group=%t", grouped), func(t *testing.T) {
			root := t.TempDir()
			item := plannedHostItem(t, root, 0, "::1")
			result, err := runner.Start(t.Context(), runner.Config{Command: item.plan.Command, Dir: item.plan.CWD, Env: append(item.plan.Env, "PORT="+strconv.Itoa(item.plan.Port)), ChosenPort: item.plan.Port, ListenHost: "127.0.0.1", Stdout: io.Discard, Stderr: io.Discard})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = result.Stop() })
			if result.Host != "::1" {
				t.Fatalf("existing server ready at %s, want ::1", result.Host)
			}
			identity, ok := lifecycle.ProcessIdentity(result.PID())
			if !ok {
				t.Fatal("missing process identity")
			}
			existing := router.Route{ID: "running", LaunchID: item.plan.LaunchID, Generation: 2, State: router.RouteStateActive, Host: item.plan.Host, PreferredScheme: "http", Target: routeTarget("::1", item.plan.Port), CWD: item.plan.CWD, ProjectRoot: item.plan.ProjectRoot, ProjectName: item.plan.ProjectName, PID: result.PID(), ProcessIdentity: identity, OwnerEnv: runOwnerEnv()}
			store := router.NewMemoryStore()
			if err := store.Save([]router.Route{existing}); err != nil {
				t.Fatal(err)
			}
			srv := httptest.NewServer(router.NewServer(router.Config{Token: "test-token", Store: store}).AdminHandler())
			defer srv.Close()
			client := admin.NewClient(srv.URL, "test-token")
			item.plan.FixedPort, item.plan.ManagedPort = true, false
			item.plan.Command = []string{"false"}
			if grouped {
				err = runPlannedGroup(t.Context(), false, []multiRunItem{item}, client, io.Discard, io.Discard)
			} else {
				err = runPlannedSingle(t.Context(), item.cmd, item.plan, client, io.Discard, io.Discard)
			}
			if err != nil {
				t.Fatalf("running IPv6 service was not reused: %v", err)
			}
			routes, _ := store.Load()
			if len(routes) != 1 || routes[0].ID != existing.ID || routes[0].Target != existing.Target || routes[0].PID != existing.PID {
				t.Fatalf("routes = %+v", routes)
			}
		})
	}
}

func TestApplyListenerHostKeepsIPv6InsideTheLocalRouter(t *testing.T) {
	for _, test := range []struct {
		name, host, ownerEnv, routeHost, want string
		fails                                 bool
	}{
		{name: "ipv4", host: "127.0.0.1", routeHost: "127.0.0.1", want: "127.0.0.1"},
		{name: "ipv6-local", host: "::1", routeHost: "127.0.0.1", want: "::1"},
		{name: "ipv6-wsl", host: "::1", ownerEnv: "wsl", routeHost: "127.0.0.1", fails: true},
		{name: "ipv6-bridge", host: "::1", routeHost: "172.20.10.2", fails: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			plan := RunPlan{Port: 3000, OwnerEnv: test.ownerEnv, RouteTargetHost: test.routeHost, ListenHost: "127.0.0.1"}
			err := applyListenerHost(&plan, test.host)
			if (err != nil) != test.fails {
				t.Fatalf("err = %v", err)
			}
			if test.fails {
				if !strings.Contains(err.Error(), "--host 127.0.0.1") {
					t.Fatalf("err = %v, want actionable host advice", err)
				}
				return
			}
			if plan.RouteTargetHost != test.want {
				t.Fatalf("route host = %s, want %s", plan.RouteTargetHost, test.want)
			}
		})
	}
}

func TestPlannedTargetMatchesOnlyTheLoopbackCandidates(t *testing.T) {
	local := RunPlan{Port: 3000, RouteTargetHost: "127.0.0.1", ListenHost: "127.0.0.1"}
	wsl := local
	wsl.OwnerEnv = "wsl"
	lan := RunPlan{Port: 3000, RouteTargetHost: "0.0.0.0", ListenHost: "0.0.0.0"}
	for _, test := range []struct {
		plan   RunPlan
		target string
		want   bool
	}{
		{local, "http://127.0.0.1:3000", true},
		{local, "http://[::1]:3000", true},
		{local, "http://[::1]:3001", false},
		{wsl, "http://[::1]:3000", false},
		{lan, "http://[::1]:3000", false},
	} {
		if got := plannedTargetMatches(test.plan, test.target); got != test.want {
			t.Errorf("plannedTargetMatches(%+v, %s) = %t", test.plan, test.target, got)
		}
	}
}

func TestRouterUpgradeHintOnlyForMissingV4(t *testing.T) {
	refs := []router.RouteRef{{ID: "route", Generation: 1}}
	retarget := []router.RouteProcess{{Ref: refs[0], PID: 1, ProcessIdentity: "p", Target: "http://[::1]:3000"}}
	for _, test := range []struct {
		name      string
		status    int
		processes []router.RouteProcess
		cancel    bool
		hint      bool
	}{
		{name: "missing-v4", status: http.StatusNotFound, processes: retarget, hint: true},
		{name: "conflict", status: http.StatusConflict, processes: retarget},
		{name: "unauthorized", status: http.StatusUnauthorized, processes: retarget},
		{name: "canceled", status: http.StatusOK, processes: retarget, cancel: true},
		{name: "v3-not-found", status: http.StatusNotFound, processes: []router.RouteProcess{{Ref: refs[0], PID: 1, ProcessIdentity: "p"}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Error(w, "rejected", test.status)
			}))
			defer srv.Close()
			ctx, cancel := context.WithCancel(t.Context())
			if test.cancel {
				cancel()
			}
			defer cancel()
			_, err := activateRoutes(ctx, admin.NewClient(srv.URL, "token"), "run", refs, test.processes)
			if err == nil || strings.Contains(err.Error(), "gohere setup") != test.hint {
				t.Fatalf("err = %v, want hint=%t", err, test.hint)
			}
		})
	}
}

func bridgePlan(t *testing.T, targetHost string) RunPlan {
	t.Helper()
	item := plannedHostItem(t, t.TempDir(), 0, "::1")
	plan := item.plan
	applyRunRouter(&plan, runRouter{RouteTargetHost: targetHost, ChildHost: bridgeChildHost(targetHost), OwnerEnv: "wsl", RouteSource: "wsl"})
	return plan
}

func TestWSLBridgeIPv6DiagnosticsNameTheBridgeBindHost(t *testing.T) {
	for _, test := range []struct{ targetHost, bind string }{
		{"127.0.0.1", "127.0.0.1"},
		{"172.20.10.2", "0.0.0.0"},
	} {
		plan := bridgePlan(t, test.targetHost)
		err := applyListenerHost(&plan, "::1")
		if err == nil || !strings.Contains(err.Error(), "--host "+test.bind) {
			t.Fatalf("bridge %s: err = %v, want --host %s", test.targetHost, err, test.bind)
		}
	}
}

func TestWSLNATReadinessFailureExplainsTheRequiredBindHost(t *testing.T) {
	requireIPv6Loopback(t)
	plan := bridgePlan(t, "172.20.10.2")
	if plan.ListenHost != "0.0.0.0" {
		t.Fatalf("NAT plan listen host = %q", plan.ListenHost)
	}
	result, err := runner.Start(t.Context(), runner.Config{
		Command: plan.Command, Dir: plan.CWD, Env: append(plan.Env, "PORT="+strconv.Itoa(plan.Port)),
		ChosenPort: plan.Port, ListenHost: plan.ListenHost, Stdout: io.Discard, Stderr: io.Discard,
		StartupTimeout: 300 * time.Millisecond, ReachabilityTimeout: 300 * time.Millisecond,
	})
	if err == nil {
		result.Stop()
		t.Fatal("::1-only server became ready for the NAT bind host")
	}
	cmd := cli.Command{Kind: cli.CommandRun, Script: "dev"}
	formatted := withBridgeBindHint(plan, err, formatRunError(cmd, err)).Error()
	if !strings.Contains(formatted, "HOST=0.0.0.0") || !strings.Contains(formatted, "172.20.10.2") {
		t.Fatalf("diagnostic = %q", formatted)
	}
	failed := withBridgeBindHint(plan, runner.ErrProcessFailed, formatRunError(cmd, runner.ErrProcessFailed)).Error()
	if strings.Contains(failed, "HOST=") {
		t.Fatalf("process failure got a bind hint: %q", failed)
	}
}

func TestGroupSiblingNeverReceivesAnUnverifiedTarget(t *testing.T) {
	requireIPv6Loopback(t)
	useRealGroupRunners(t)
	noWSL(t)
	foreign, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer foreign.Close()
	foreignPort := foreign.Addr().(*net.TCPAddr).Port
	var mu sync.Mutex
	foreignAccepts := 0
	go func() {
		for {
			conn, err := foreign.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			foreignAccepts++
			mu.Unlock()
			conn.Close()
		}
	}()

	store := router.NewMemoryStore()
	server := router.NewServer(router.Config{Token: "test-token", Store: store})
	adminServer := httptest.NewServer(server.AdminHandler())
	defer adminServer.Close()
	client := admin.NewClient(adminServer.URL, "test-token")
	root := t.TempDir()
	key := "GOHERE_" + serviceDiscoveryEnvKey(serviceDiscoveryLabel(multiRunItem{cmd: cli.Command{Kind: cli.CommandRun, Script: "dev0"}})) + "_"
	t.Setenv(key+"TARGET", routeTarget("127.0.0.1", foreignPort))
	ipv6 := plannedHostItem(t, root, 0, "::1")
	ipv6.plan.Port = foreignPort
	sibling := plannedHostItem(t, root, 1, "127.0.0.1")
	envFile := filepath.Join(root, "sibling.env")
	sibling.plan.Env = append(sibling.plan.Env, "GOHERE_PLANNED_ENV="+envFile)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- runPlannedGroup(ctx, false, []multiRunItem{ipv6, sibling}, client, io.Discard, io.Discard)
	}()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(15 * time.Second):
			t.Error("launcher cleanup timed out")
		}
	}()
	for deadline := time.Now().Add(20 * time.Second); ; {
		select {
		case err := <-done:
			t.Fatalf("launcher exited early: %v", err)
		default:
		}
		routes, _ := store.Load()
		active := 0
		for _, route := range routes {
			if route.EffectiveState() == router.RouteStateActive {
				active++
			}
			if route.CWD == ipv6.plan.CWD && route.EffectiveState() == router.RouteStateActive && route.Target != routeTarget("::1", foreignPort) {
				t.Fatalf("IPv6 member published at %s", route.Target)
			}
		}
		if active == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("routes never became active: %+v", routes)
		}
		time.Sleep(50 * time.Millisecond)
	}
	raw, err := os.ReadFile(envFile)
	if err != nil {
		t.Fatal(err)
	}
	env := strings.Split(string(raw), "\n")
	if _, ok := envValue(env, key+"URL"); !ok {
		t.Fatalf("sibling lost %sURL: %v", key, env)
	}
	if _, ok := envValue(env, key+"PORT"); !ok {
		t.Fatalf("sibling lost %sPORT: %v", key, env)
	}
	if target, ok := envValue(env, key+"TARGET"); ok {
		t.Fatalf("sibling received unverified %sTARGET=%s", key, target)
	}
	mu.Lock()
	defer mu.Unlock()
	if foreignAccepts != 0 {
		t.Fatalf("foreign IPv4 listener accepted %d connections", foreignAccepts)
	}
}
