package app

import (
	"context"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/roie/gohere/internal/admin"
	"github.com/roie/gohere/internal/cli"
	"github.com/roie/gohere/internal/lifecycle"
	"github.com/roie/gohere/internal/router"
)

func TestStoreStopSignalsOnlyRemovedStaticRoute(t *testing.T) {
	for _, method := range []string{"target", "cwd"} {
		t.Run(method, func(t *testing.T) {
			isolateHome(t)
			cwd := t.TempDir()
			route := router.Route{ID: "site", Generation: 1, Mode: "static", CWD: cwd, Host: "site.localhost"}
			replacement := route
			replacement.Generation++
			store := router.NewMemoryStore()
			if err := store.Save([]router.Route{route}); err != nil {
				t.Fatal(err)
			}
			for _, r := range []router.Route{route, replacement} {
				if err := os.MkdirAll(lifecycle.StaticRunPath(r.Ref()), 0700); err != nil {
					t.Fatal(err)
				}
			}
			var err error
			if method == "target" {
				_, err = stopStoreRoutes(store, []router.Route{route})
			} else {
				_, err = lifecycle.StopCWDs(store, []string{cwd})
			}
			if err != nil {
				t.Fatal(err)
			}
			if exists(lifecycle.StaticRunPath(route.Ref())) || !exists(lifecycle.StaticRunPath(replacement.Ref())) {
				t.Fatal("stop must notify only the removed generation")
			}
		})
	}
}

func TestPlannedStaticStopsAfterRouteRemoval(t *testing.T) {
	isolateHome(t)
	if err := os.Mkdir(router.DefaultStateDir(), 0700); err != nil {
		t.Fatal(err)
	}
	item := plannedProcessItem(t, t.TempDir(), 0)
	item.plan.Static = true
	item.plan.StaticBindHost = "127.0.0.1"
	if err := os.WriteFile(filepath.Join(item.plan.CWD, "index.html"), []byte("planned-owned-server"), 0600); err != nil {
		t.Fatal(err)
	}
	store := router.NewMemoryStore()
	server := httptest.NewServer(router.NewServer(router.Config{Token: "test-token", Store: store}).AdminHandler())
	defer server.Close()
	client := admin.NewClient(server.URL, "test-token")
	oldClient := defaultAdminClientFunc
	defaultAdminClientFunc = func() (adminClient, error) { return client, nil }
	defer func() { defaultAdminClientFunc = oldClient }()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	var runErr error
	go func() {
		defer close(done)
		runErr = runPlannedSingle(ctx, item.cmd, item.plan, client, io.Discard, io.Discard)
	}()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("static cleanup timed out")
		}
	}()
	deadline := time.Now().Add(5 * time.Second)
	for {
		routes, err := client.Routes(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if len(routes) == 1 && routes[0].EffectiveState() == router.RouteStateActive {
			if routes[0].PID != 0 || routes[0].ProcessIdentity != "" {
				t.Fatalf("static route claims a child process: %+v", routes[0])
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("static activation timed out")
		}
		time.Sleep(time.Millisecond)
	}
	if !plannedServerReachable(item.plan.Port) {
		t.Fatal("static server not serving")
	}
	if err := StopWithCommand(t.Context(), cli.Command{Kind: cli.CommandStop}, item.plan.CWD, io.Discard); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
		if runErr != nil {
			t.Fatal(runErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("static server still running two seconds after stop")
	}
	if plannedServerReachable(item.plan.Port) {
		t.Fatal("static listener remains after stop")
	}
}
