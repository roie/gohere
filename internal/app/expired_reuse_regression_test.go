package app

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/roie/gohere/internal/admin"
	"github.com/roie/gohere/internal/cli"
	"github.com/roie/gohere/internal/lifecycle"
	"github.com/roie/gohere/internal/router"
)

func TestExpiredNativeRouteIsReclaimedInsteadOfReused(t *testing.T) {
	oldDetect := detectWSLFunc
	detectWSLFunc = func() bool { return false }
	t.Cleanup(func() { detectWSLFunc = oldDetect })
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer upstream.Close()
	cwd := t.TempDir()
	now := time.Now()
	route := router.Route{ID: "expired-native", Generation: 1, RunID: "old-run", State: router.RouteStateActive, Host: "reuse.localhost", Target: upstream.URL, PreferredScheme: "https", CWD: cwd, OwnerCWD: cwd, OwnerEnv: "native", LeaseExpiresAt: now.Add(-time.Minute)}
	store := router.NewMemoryStore()
	if err := store.Save([]router.Route{route}); err != nil {
		t.Fatal(err)
	}
	authority := httptest.NewServer(router.NewServer(router.Config{Token: "test-token", Store: store}).AdminHandler())
	defer authority.Close()
	client := admin.NewClient(authority.URL, "test-token")
	statuses, err := adminRouteStatuses(t.Context(), client)
	if err != nil {
		t.Fatal(err)
	}
	if len(statuses) != 1 || statuses[0].Status != lifecycle.RouteStatusUnknown {
		t.Fatalf("expired route status=%v", statuses)
	}
	plan := RunPlan{CWD: cwd, Host: route.Host, URLScheme: "https", Port: 45123, OwnerEnv: "native"}
	if _, reused, err := plannedReusableRoute(t.Context(), client, plan); err != nil || reused {
		t.Errorf("single launch reuse=%v err=%v", reused, err)
	}
	candidate := routeReservationForPlan(cli.Command{}, plan)
	if existing, reused := reusableExistingRoute(plan, []router.Route{route}); reused {
		ref := existing.Ref()
		candidate.Reuse = &ref
	}
	reservation, err := router.ReserveRoutes(store, router.ReservationRequest{RunID: "new-run", TTL: time.Minute, Routes: []router.RouteReservation{candidate}}, now)
	if err != nil {
		t.Fatalf("group selection/reservation did not reclaim expired route: %v", err)
	}
	if len(reservation.Routes) != 1 || reservation.Routes[0].Reused || reservation.Routes[0].Route.ID == route.ID {
		t.Fatal("expired route was not replaced")
	}
}
