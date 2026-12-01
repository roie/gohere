package router

import (
	"errors"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestActivateRoutesPersistsProcessesByRef(t *testing.T) {
	store := NewRouteStore(filepath.Join(t.TempDir(), "routes.json"))
	now := time.Now().UTC()
	result, err := ReserveRoutes(store, ReservationRequest{RunID: "group", TTL: time.Minute, Routes: []RouteReservation{
		{DesiredHost: "web.localhost", PreferredScheme: "http", Target: "http://127.0.0.1:45001", CWD: "/web"},
		{DesiredHost: "api.localhost", PreferredScheme: "http", Target: "http://127.0.0.1:45002", CWD: "/api"},
	}}, now)
	if err != nil {
		t.Fatal(err)
	}
	refs := result.PendingRefs()
	processes := []RouteProcess{{Ref: refs[1], PID: 202, ProcessIdentity: "second"}, {Ref: refs[0], PID: 101, ProcessIdentity: "first"}}
	if _, err := ActivateRoutes(store, "group", refs, processes, now, time.Minute); err != nil {
		t.Fatal(err)
	}
	routes, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(routes) != 2 {
		t.Fatalf("routes = %+v", routes)
	}
	for _, route := range routes {
		if route.EffectiveState() != RouteStateActive {
			t.Fatalf("not active: %+v", route)
		}
		for _, process := range processes {
			if route.Ref() == process.Ref && (route.PID != process.PID || route.ProcessIdentity != process.ProcessIdentity) {
				t.Fatalf("process lost after reload: %+v, want %+v", route, process)
			}
		}
	}
}

func TestActivateRoutesRejectsInvalidProcessesAtomically(t *testing.T) {
	for _, kind := range []string{"stale-generation", "unknown-route", "duplicate", "zero-pid", "negative-pid", "blank-identity", "reused-route"} {
		t.Run(kind, func(t *testing.T) {
			store := NewMemoryStore()
			now := time.Now().UTC()
			existing := Route{ID: "external", Generation: 3, State: RouteStateActive, Host: "external.localhost", Target: "http://127.0.0.1:45003", PID: 303, ProcessIdentity: "external"}
			if err := store.Save([]Route{existing}); err != nil {
				t.Fatal(err)
			}
			result, err := ReserveRoutes(store, ReservationRequest{RunID: "group", TTL: time.Minute, Routes: []RouteReservation{
				{DesiredHost: "web.localhost", PreferredScheme: "http", Target: "http://127.0.0.1:45001", CWD: "/web"},
				{DesiredHost: "api.localhost", PreferredScheme: "http", Target: "http://127.0.0.1:45002", CWD: "/api"},
			}}, now)
			if err != nil {
				t.Fatal(err)
			}
			refs := result.PendingRefs()
			processes := []RouteProcess{{Ref: refs[0], PID: 101, ProcessIdentity: "first"}, {Ref: refs[1], PID: 202, ProcessIdentity: "second"}}
			switch kind {
			case "stale-generation":
				processes[1].Ref.Generation++
			case "unknown-route":
				processes[1].Ref.ID = "missing"
			case "duplicate":
				processes[1].Ref = refs[0]
			case "zero-pid":
				processes[1].PID = 0
			case "negative-pid":
				processes[1].PID = -1
			case "blank-identity":
				processes[1].ProcessIdentity = " "
			case "reused-route":
				processes[1].Ref = existing.Ref()
			}
			before, _ := store.Load()
			if _, err := ActivateRoutes(store, "group", refs, processes, now, time.Minute); err == nil {
				t.Fatal("invalid activation succeeded")
			}
			after, _ := store.Load()
			if !reflect.DeepEqual(after, before) {
				t.Fatalf("failed activation changed routes: %+v", after)
			}
		})
	}
}

func reserveLoopbackPair(t *testing.T, store Store, now time.Time, second string) []RouteRef {
	t.Helper()
	result, err := ReserveRoutes(store, ReservationRequest{RunID: "group", TTL: time.Minute, Routes: []RouteReservation{
		{DesiredHost: "web.localhost", PreferredScheme: "http", Target: "http://127.0.0.1:45001", ListenTarget: "http://127.0.0.1:45001", CWD: "/web"},
		{DesiredHost: "api.localhost", PreferredScheme: "http", Target: second, ListenTarget: second, CWD: "/api"},
	}}, now)
	if err != nil {
		t.Fatal(err)
	}
	return result.PendingRefs()
}

func TestActivateRoutesMovesAMemberToItsVerifiedIPv6Loopback(t *testing.T) {
	store := NewMemoryStore()
	now := time.Now().UTC()
	refs := reserveLoopbackPair(t, store, now, "http://127.0.0.1:45002")
	processes := []RouteProcess{
		{Ref: refs[1], PID: 202, ProcessIdentity: "second"},
		{Ref: refs[0], PID: 101, ProcessIdentity: "first", Target: "http://[::1]:45001"},
	}
	active, err := ActivateRoutes(store, "group", refs, processes, now, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	want := map[RouteRef]string{refs[0]: "http://[::1]:45001", refs[1]: "http://127.0.0.1:45002"}
	routes, _ := store.Load()
	for _, list := range [][]Route{active, routes} {
		for _, route := range list {
			if route.EffectiveState() != RouteStateActive || route.Target != want[route.Ref()] || route.ListenTarget != want[route.Ref()] || route.PendingTarget != "" {
				t.Fatalf("route = %+v, want active at %s", route, want[route.Ref()])
			}
		}
	}
}

func TestActivateRoutesRejectsInvalidOrConflictingTargetsAtomically(t *testing.T) {
	for _, test := range []struct {
		name, second, target string
		existing             *Route
	}{
		{name: "other-port", target: "http://[::1]:45009"},
		{name: "other-scheme", target: "https://[::1]:45001"},
		{name: "not-loopback", target: "http://192.168.1.2:45001"},
		{name: "hostname", target: "http://localhost:45001"},
		{name: "path", target: "http://[::1]:45001/app"},
		{name: "alternate-spelling", target: "http://[0:0:0:0:0:0:0:1]:45001"},
		{name: "padded-port", target: "http://[::1]:045001"},
		{name: "occupied-alternate-spelling", target: "http://[::1]:45001", existing: &Route{ID: "other", Generation: 1, State: RouteStateActive, Host: "other.localhost", Target: "http://[0:0:0:0:0:0:0:1]:45001"}},
		{name: "active-elsewhere", target: "http://[::1]:45001", existing: &Route{ID: "other", Generation: 1, State: RouteStateActive, Host: "other.localhost", Target: "http://[::1]:45001"}},
		{name: "pending-elsewhere", target: "http://[::1]:45001", existing: &Route{ID: "other", Generation: 1, State: RouteStatePending, RunID: "other-run", Host: "other.localhost", PendingTarget: "http://[::1]:45001", ReservationExpiresAt: time.Now().Add(time.Hour)}},
		{name: "unchanged-member-final-target", second: "http://[::1]:45001", target: "http://[::1]:45001"},
	} {
		t.Run(test.name, func(t *testing.T) {
			store := NewMemoryStore()
			if test.existing != nil {
				if err := store.Save([]Route{*test.existing}); err != nil {
					t.Fatal(err)
				}
			}
			now := time.Now().UTC()
			second := test.second
			if second == "" {
				second = "http://127.0.0.1:45002"
			}
			refs := reserveLoopbackPair(t, store, now, second)
			processes := []RouteProcess{
				{Ref: refs[0], PID: 101, ProcessIdentity: "first", Target: test.target},
				{Ref: refs[1], PID: 202, ProcessIdentity: "second"},
			}
			before, _ := store.Load()
			_, err := ActivateRoutes(store, "group", refs, processes, now, time.Minute)
			if err == nil {
				t.Fatal("invalid activation target accepted")
			}
			if conflict := (test.existing != nil || test.second != ""); conflict != errors.Is(err, ErrReservationConflict) {
				t.Fatalf("err = %v, conflict expected = %t", err, conflict)
			}
			after, _ := store.Load()
			if !reflect.DeepEqual(after, before) {
				t.Fatalf("failed activation changed routes: %+v", after)
			}
		})
	}
}

func TestActivateRoutesRetargetKeepsNonHostComponents(t *testing.T) {
	store := NewMemoryStore()
	now := time.Now().UTC()
	result, err := ReserveRoutes(store, ReservationRequest{RunID: "run", TTL: time.Minute, Routes: []RouteReservation{
		{DesiredHost: "web.localhost", PreferredScheme: "http", Target: "http://127.0.0.1:45001/base", CWD: "/web"},
	}}, now)
	if err != nil {
		t.Fatal(err)
	}
	refs := result.PendingRefs()
	for _, target := range []string{"http://[::1]:45001/other", "http://[::1]:45001", "http://[::1]:45001/base?x=1"} {
		if _, err := ActivateRoutes(store, "run", refs, []RouteProcess{{Ref: refs[0], PID: 1, ProcessIdentity: "p", Target: target}}, now, time.Minute); err == nil {
			t.Fatalf("retarget to %s accepted", target)
		}
	}
	active, err := ActivateRoutes(store, "run", refs, []RouteProcess{{Ref: refs[0], PID: 1, ProcessIdentity: "p", Target: "http://[::1]:45001/base"}}, now, time.Minute)
	if err != nil || len(active) != 1 || active[0].Target != "http://[::1]:45001/base" {
		t.Fatalf("active=%+v err=%v", active, err)
	}
}
