package app

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/roie/gohere/internal/admin"
	localcert "github.com/roie/gohere/internal/cert"
	"github.com/roie/gohere/internal/lifecycle"
	"github.com/roie/gohere/internal/router"
	"github.com/roie/gohere/internal/runner"
)

func TestNativeRouterGroupActivationAndReuse(t *testing.T) {
	useRealGroupRunners(t)
	noWSL(t)
	for _, hosts := range [][2]string{{"127.0.0.1", "127.0.0.1"}, {"::1", "127.0.0.1"}, {"127.0.0.1", "::1"}} {
		t.Run(fmt.Sprintf("new=%s/reused=%s", hosts[0], hosts[1]), func(t *testing.T) {
			if hosts[0] == "::1" || hosts[1] == "::1" {
				requireIPv6Loopback(t)
			}
			root := t.TempDir()
			reused := plannedHostItem(t, root, 0, hosts[1])
			result, err := runner.Start(t.Context(), runner.Config{
				Command: reused.plan.Command, Dir: reused.plan.CWD,
				Env:        append(reused.plan.Env, "PORT="+strconv.Itoa(reused.plan.Port)),
				ChosenPort: reused.plan.Port, Stdout: io.Discard, Stderr: io.Discard,
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = result.Stop() })
			identity, ok := lifecycle.ProcessIdentity(result.PID())
			if !ok {
				t.Fatal("missing reused process identity")
			}
			existing := router.Route{
				ID: "reused", LaunchID: reused.plan.LaunchID, Generation: 3, State: router.RouteStateActive, Host: reused.plan.Host,
				PreferredScheme: "http", Target: routeTarget(hosts[1], result.Port),
				CWD: reused.plan.CWD, PID: result.PID(), ProcessIdentity: identity, OwnerEnv: runOwnerEnv(),
			}
			stateDir := t.TempDir()
			store := router.NewRouteStore(filepath.Join(stateDir, router.RoutesFilename))
			if err := store.Save([]router.Route{existing}); err != nil {
				t.Fatal(err)
			}
			certificates := &localcert.Store{StateDir: stateDir}
			if _, err := certificates.EnsureCA(); err != nil {
				t.Fatal(err)
			}
			running, err := router.Start(t.Context(), router.StartConfig{
				StateDir: stateDir, HTTPAddr: "127.0.0.1:0", HTTPSAddr: "127.0.0.1:0", AdminAddr: "127.0.0.1:0",
				TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}, CertificateStore: certificates,
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = running.Close() })
			token, err := router.EnsureToken(stateDir)
			if err != nil {
				t.Fatal(err)
			}
			client := admin.NewClient("http://"+running.AdminAddr, token)
			fresh := plannedHostItem(t, root, 1, hosts[0])
			envFile := filepath.Join(root, "fresh.env")
			fresh.plan.Env = append(fresh.plan.Env, "GOHERE_PLANNED_ENV="+envFile, "GOHERE_DEV0_TARGET=http://127.0.0.1:1", "GOHERE_DEV1_TARGET=http://127.0.0.1:1")
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan error, 1)
			go func() {
				done <- runPlannedGroup(ctx, false, []multiRunItem{fresh, reused}, client, io.Discard, io.Discard)
			}()
			defer func() {
				cancel()
				select {
				case err := <-done:
					if err != nil {
						t.Errorf("launcher cleanup: %v", err)
					}
				case <-time.After(15 * time.Second):
					t.Error("launcher cleanup timed out")
				}
			}()
			var active []router.Route
			for deadline := time.Now().Add(20 * time.Second); ; {
				select {
				case err := <-done:
					done <- err
					t.Fatalf("launcher exited before activation: %v", err)
				default:
				}
				active, err = client.Routes(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				if len(active) == 2 && active[0].EffectiveState() == router.RouteStateActive && active[1].EffectiveState() == router.RouteStateActive {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("activation timed out: %+v", active)
				}
				time.Sleep(25 * time.Millisecond)
			}
			rawEnv, err := os.ReadFile(envFile)
			if err != nil {
				t.Fatal(err)
			}
			env := strings.Split(string(rawEnv), "\n")
			assertMissingEnv(t, env, "GOHERE_DEV1_TARGET")
			assertMissingEnv(t, env, "GOHERE_DEV0_TARGET")
			assertEnv(t, env, "GOHERE_DEV0_URL", "http://"+existing.Host)
			assertEnv(t, env, "GOHERE_DEV1_URL", "http://"+fresh.plan.Host)
			assertEnv(t, env, "GOHERE_DEV0_PORT", strconv.Itoa(reused.plan.Port))
			assertEnv(t, env, "GOHERE_DEV1_PORT", strconv.Itoa(fresh.plan.Port))
			caPEM, err := os.ReadFile(certificates.CACertPath())
			if err != nil {
				t.Fatal(err)
			}
			roots := x509.NewCertPool()
			if !roots.AppendCertsFromPEM(caPEM) {
				t.Fatal("invalid test CA")
			}
			transport := &http.Transport{
				TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
				DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, network, running.HTTPSAddr)
				},
			}
			defer transport.CloseIdleConnections()
			https := &http.Client{Transport: transport, Timeout: 3 * time.Second}
			for _, route := range active {
				want := routeTarget(hosts[0], fresh.plan.Port)
				if route.ID == existing.ID {
					want = existing.Target
					if route.Ref() != existing.Ref() || route.PID != existing.PID {
						t.Fatalf("reused process changed: %+v", route)
					}
				}
				if route.Target != want {
					t.Fatalf("target = %s, want %s", route.Target, want)
				}
				response, err := https.Get("https://" + route.Host + "/")
				if err != nil {
					t.Fatal(err)
				}
				body, err := io.ReadAll(response.Body)
				response.Body.Close()
				if err != nil || response.StatusCode != http.StatusOK || string(body) != "planned-owned-server" {
					t.Fatalf("HTTPS response = %d %q, %v", response.StatusCode, body, err)
				}
			}
			if err := runPlannedGroup(t.Context(), false, []multiRunItem{fresh, reused}, client, io.Discard, io.Discard); err != nil {
				t.Fatalf("already-running group: %v", err)
			}
			after, err := client.Routes(t.Context())
			if err != nil || !reflect.DeepEqual(after, active) {
				t.Fatalf("already-running group changed routes: %+v, %v", after, err)
			}
		})
	}
}
