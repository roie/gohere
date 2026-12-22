package router

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func slowRouteStatuses(t testing.TB, count int, handler http.HandlerFunc) http.Handler {
	t.Helper()
	routes := make([]Route, count)
	for i := range routes {
		upstream := httptest.NewServer(handler)
		t.Cleanup(upstream.Close)
		routes[i] = Route{Host: fmt.Sprintf("site%02d.localhost", i), Target: fmt.Sprintf("%s/%d", upstream.URL, i)}
	}
	store := NewMemoryStore()
	if err := store.Save(routes); err != nil {
		t.Fatal(err)
	}
	return NewServer(Config{Store: store, Token: "test"}).AdminHandler()
}

func statusRequest(ctx context.Context) *http.Request {
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/route-statuses", nil)
	req.Header.Set("X-Gohere-Token", "test")
	return req
}

func TestStatusProbesBoundedAndOrdered(t *testing.T) {
	var running, peak atomic.Int32
	handler := slowRouteStatuses(t, 24, func(w http.ResponseWriter, r *http.Request) {
		n := running.Add(1)
		defer running.Add(-1)
		for old := peak.Load(); n > old && !peak.CompareAndSwap(old, n); old = peak.Load() {
		}
		time.Sleep(25 * time.Millisecond)
	})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, statusRequest(t.Context()))
	var statuses []RouteStatus
	if err := json.Unmarshal(response.Body.Bytes(), &statuses); err != nil {
		t.Fatal(err)
	}
	if len(statuses) != 24 || peak.Load() < 2 || peak.Load() > 8 {
		t.Fatalf("count=%d peak=%d", len(statuses), peak.Load())
	}
	for i, status := range statuses {
		if status.Route.Host != fmt.Sprintf("site%02d.localhost", i) || status.Status != "ready" {
			t.Fatalf("status[%d]=%+v", i, status)
		}
	}
}

func TestStatusProbeCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var calls atomic.Int32
	handler := slowRouteStatuses(t, 16, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		cancel()
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
			t.Error("upstream request not canceled")
		}
	})
	handler.ServeHTTP(httptest.NewRecorder(), statusRequest(ctx))
	if calls.Load() > 8 {
		t.Fatalf("continued probing %d targets after cancellation", calls.Load())
	}
}

func BenchmarkSlowRouteStatuses(b *testing.B) {
	handler := slowRouteStatuses(b, 16, func(http.ResponseWriter, *http.Request) { time.Sleep(75 * time.Millisecond) })
	for b.Loop() {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, statusRequest(b.Context()))
		if response.Code != http.StatusOK {
			b.Fatal(response.Code)
		}
	}
}
