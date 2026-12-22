package runner

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestListenerAncestry(t *testing.T) {
	for _, test := range []struct {
		name    string
		owners  []int
		parents map[int]int
		owned   bool
		unknown bool
	}{
		{"direct", []int{24}, nil, true, false},
		{"wrapper-descendant", []int{42}, map[int]int{42: 43, 43: 24}, true, false},
		{"mixed-owners", []int{24, 99}, map[int]int{99: 0}, false, false},
		{"outside-tree", []int{os.Getpid()}, nil, false, false},
		{"missing-ancestor", []int{42}, nil, false, true},
		{"cyclic-ancestry", []int{42}, map[int]int{42: 43, 43: 42}, false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			owned, err := listenerDescendsFrom(test.owners, test.parents, 24)
			if owned != test.owned || (err != nil) != test.unknown {
				t.Fatalf("owned=%v error=%v", owned, err)
			}
		})
	}
}

func TestListenerOwnershipCancellationIsUnknown(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	owned, err := listenerOwned(ctx, "127.0.0.1", 3000, os.Getpid())
	if owned || !errors.Is(err, context.Canceled) {
		t.Fatalf("owned=%v error=%v", owned, err)
	}
}

func TestReadinessRejectsUnrelatedListener(t *testing.T) {
	shortenListenerConfirmation(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	port := server.Listener.Addr().(*net.TCPAddr).Port
	for _, mode := range []string{"sleep", "advertise"} {
		t.Run(mode, func(t *testing.T) {
			result, err := Start(t.Context(), Config{
				Command: []string{os.Args[0], "-test.run=^TestHelperProcess$", "--", mode, strconv.Itoa(port)},
				Env:     []string{"GOHERE_HELPER_PROCESS=1"}, ChosenPort: port,
				StartupTimeout: 50 * time.Millisecond,
			})
			if result != nil {
				result.Stop()
			}
			if err == nil || !strings.Contains(err.Error(), "belongs to another process") {
				t.Fatalf("unrelated listener must be rejected explicitly, got %v", err)
			}
		})
	}
}

func requireIPv6Loopback(t *testing.T) {
	t.Helper()
	listener, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	listener.Close()
}

func startListenerHelper(t *testing.T, port int, hosts string) (*Result, error) {
	t.Helper()
	return Start(t.Context(), Config{
		Command:        []string{os.Args[0], "-test.run=^TestHelperProcess$", "--", "delayed-listen", strconv.Itoa(port), "0s", hosts},
		Env:            []string{"GOHERE_HELPER_PROCESS=1"},
		ChosenPort:     port,
		StartupTimeout: 3 * time.Second,
	})
}

func TestReadinessSelectsTheOwnedLoopbackFamily(t *testing.T) {
	requireIPv6Loopback(t)
	for _, test := range []struct {
		name, hosts, foreign, want string
	}{
		{"ipv6-only", "::1", "", "::1"},
		{"ipv4-only", "127.0.0.1", "", "127.0.0.1"},
		{"both-families", "127.0.0.1,::1", "", "127.0.0.1"},
		{"dual-stack-wildcard", "::", "", "127.0.0.1"},
		{"ipv6-only-wildcard", "v6only", "", "::1"},
		{"foreign-ipv4-owned-ipv6", "::1", "127.0.0.1", "::1"},
	} {
		t.Run(test.name, func(t *testing.T) {
			port, err := ChooseFreePort()
			if err != nil {
				t.Fatal(err)
			}
			if test.foreign != "" {
				foreign, err := net.Listen("tcp", net.JoinHostPort(test.foreign, strconv.Itoa(port)))
				if err != nil {
					t.Fatal(err)
				}
				defer foreign.Close()
			}
			result, err := startListenerHelper(t, port, test.hosts)
			if err != nil {
				t.Fatal(err)
			}
			defer result.Stop()
			if result.Host != test.want || result.Port != port {
				t.Fatalf("ready at %s port %d, want %s port %d", result.Host, result.Port, test.want, port)
			}
		})
	}
}

func TestReadinessNeverSelectsAForeignIPv6Listener(t *testing.T) {
	requireIPv6Loopback(t)
	shortenListenerConfirmation(t)
	port, err := ChooseFreePort()
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := net.Listen("tcp", net.JoinHostPort("::1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	defer foreign.Close()
	go http.Serve(foreign, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	result, err := Start(t.Context(), Config{
		Command:             []string{os.Args[0], "-test.run=^TestHelperProcess$", "--", "sleep"},
		Env:                 []string{"GOHERE_HELPER_PROCESS=1"},
		ChosenPort:          port,
		StartupTimeout:      200 * time.Millisecond,
		ReachabilityTimeout: 200 * time.Millisecond,
	})
	if err == nil {
		result.Stop()
		t.Fatalf("foreign [::1]:%d became ready at %s", port, result.Host)
	}
	if !errors.Is(err, errForeignListener) {
		t.Fatalf("err = %v, want foreign listener refusal", err)
	}
}

func TestPlannedReadinessIgnoresUnreservedPorts(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "::1"} {
		t.Run(host, func(t *testing.T) {
			if host == "::1" {
				requireIPv6Loopback(t)
			}
			port, err := ChooseFreePortForHost(host)
			if err != nil {
				t.Fatal(err)
			}
			result, err := Start(t.Context(), Config{
				Command:    []string{os.Args[0], "-test.run=^TestHelperProcess$", "--", "delayed-listen", strconv.Itoa(port), "300ms", host},
				Env:        []string{"GOHERE_HELPER_PROCESS=1", "GOHERE_HELPER_ANNOUNCE_EXTRA=1"},
				ChosenPort: port, StartupTimeout: 50 * time.Millisecond, ReachabilityTimeout: 3 * time.Second,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer result.Stop()
			if result.Port != port || result.Host != host {
				t.Fatalf("ready at %s:%d, want reserved %s:%d", result.Host, result.Port, host, port)
			}
		})
	}
}

func TestReadinessWaitsForTheOwnedFamilyAfterAnEarlyAnnouncement(t *testing.T) {
	requireIPv6Loopback(t)
	port, err := ChooseFreePort()
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	defer foreign.Close()
	result, err := Start(t.Context(), Config{
		Command:             []string{os.Args[0], "-test.run=^TestHelperProcess$", "--", "delayed-listen", strconv.Itoa(port), "500ms", "::1"},
		Env:                 []string{"GOHERE_HELPER_PROCESS=1", "GOHERE_HELPER_ANNOUNCE=localhost"},
		RequireDetectedPort: true,
		StartupTimeout:      3 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer result.Stop()
	if result.Host != "::1" || result.Port != port {
		t.Fatalf("ready at %s port %d, want ::1 port %d", result.Host, result.Port, port)
	}
}

func loopbackPair(t *testing.T, ipv4 bool) int {
	t.Helper()
	requireIPv6Loopback(t)
	first, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { first.Close() })
	port := first.Addr().(*net.TCPAddr).Port
	if ipv4 {
		second, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if err != nil {
			t.Skipf("127.0.0.1:%d unavailable: %v", port, err)
		}
		t.Cleanup(func() { second.Close() })
	}
	return port
}

const syntheticRoot = 1 << 30

func stubListenerOwners(t *testing.T, owners map[string]func() ([]int, error)) *Result {
	t.Helper()
	old := findListenerPIDs
	t.Cleanup(func() { findListenerPIDs = old })
	findListenerPIDs = func(_ context.Context, host string, _ int) ([]int, error) {
		return owners[host]()
	}
	return &Result{cmd: &exec.Cmd{Process: &os.Process{Pid: syntheticRoot}}}
}

func TestListenerSelectionFailsClosedOnUnknownOwnershipBeforeTheWinner(t *testing.T) {
	port := loopbackPair(t, true)
	ours := func() ([]int, error) { return []int{syntheticRoot}, nil }
	for _, test := range []struct {
		name     string
		ipv4     func() ([]int, error)
		wantHost string
		wantErr  bool
	}{
		{"unknown-ipv4", func() ([]int, error) { return nil, errors.New("owner unavailable") }, "", true},
		{"foreign-ipv4", func() ([]int, error) { return []int{os.Getpid()}, nil }, "::1", false},
		{"no-ipv4", func() ([]int, error) { return nil, nil }, "::1", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			result := stubListenerOwners(t, map[string]func() ([]int, error){"127.0.0.1": test.ipv4, "::1": ours})
			host, err := result.ownedListenerHost(t.Context(), port)
			if host != test.wantHost || (err != nil) != test.wantErr {
				t.Fatalf("host=%q err=%v", host, err)
			}
		})
	}
}

func TestListenerSelectionKeepsAVerifiedWinnerDespiteTheOtherFamily(t *testing.T) {
	port := loopbackPair(t, true)
	result := stubListenerOwners(t, map[string]func() ([]int, error){
		"127.0.0.1": func() ([]int, error) { return []int{syntheticRoot}, nil },
		"::1":       func() ([]int, error) { return nil, errors.New("owner unavailable") },
	})
	if host, err := result.ownedListenerHost(t.Context(), port); host != "127.0.0.1" || err != nil {
		t.Fatalf("host=%q err=%v", host, err)
	}
}

func TestListenerSelectionRequiresTheOwnedLiteralToAcceptConnections(t *testing.T) {
	port := loopbackPair(t, false)
	ours := func() ([]int, error) { return []int{syntheticRoot}, nil }
	result := stubListenerOwners(t, map[string]func() ([]int, error){"127.0.0.1": ours, "::1": ours})
	if host, err := result.ownedListenerHost(t.Context(), port); host != "::1" || err != nil {
		t.Fatalf("host=%q err=%v, want ::1 because 127.0.0.1 refuses connections", host, err)
	}
}

func TestExplicitListenHostIsTheOnlyCandidate(t *testing.T) {
	for _, host := range []string{"0.0.0.0", "192.168.1.5", "::1"} {
		result := &Result{config: Config{ListenHost: host}}
		if got := result.listenerHosts(); len(got) != 1 || got[0] != host {
			t.Fatalf("%s candidates = %v", host, got)
		}
	}
}

func shortenListenerConfirmation(t *testing.T) {
	t.Helper()
	old := listenerConfirmTimeout
	t.Cleanup(func() { listenerConfirmTimeout = old })
	listenerConfirmTimeout = 300 * time.Millisecond
}

func TestDetectedIPv6LiteralURLIsOnlyAPortHint(t *testing.T) {
	requireIPv6Loopback(t)
	for _, foreignIPv6 := range []bool{false, true} {
		t.Run(fmt.Sprint("foreign=", foreignIPv6), func(t *testing.T) {
			shortenListenerConfirmation(t)
			port, err := ChooseFreePort()
			if err != nil {
				t.Fatal(err)
			}
			mode := []string{"delayed-listen", strconv.Itoa(port), "0s", "::1"}
			if foreignIPv6 {
				foreign, err := net.Listen("tcp", net.JoinHostPort("::1", strconv.Itoa(port)))
				if err != nil {
					t.Fatal(err)
				}
				defer foreign.Close()
				mode = []string{"advertise-ipv6", strconv.Itoa(port)}
			}
			result, err := Start(t.Context(), Config{
				Command:             append([]string{os.Args[0], "-test.run=^TestHelperProcess$", "--"}, mode...),
				Env:                 []string{"GOHERE_HELPER_PROCESS=1", "GOHERE_HELPER_ANNOUNCE=[::1]"},
				RequireDetectedPort: true,
				StartupTimeout:      2 * time.Second,
			})
			if foreignIPv6 {
				if err == nil {
					result.Stop()
					t.Fatal("announced foreign [::1] listener became ready")
				}
				if !errors.Is(err, errForeignListener) {
					t.Fatalf("err = %v, want foreign refusal", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer result.Stop()
			if result.Host != "::1" || result.Port != port {
				t.Fatalf("ready at %s port %d, want ::1 port %d", result.Host, result.Port, port)
			}
		})
	}
}
