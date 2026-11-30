package router

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

type lanRouteReplacementStore struct {
	*MemoryStore
	replacement Route
	armed       bool
	reads       int
}

func (s *lanRouteReplacementStore) Load() ([]Route, error) {
	if s.armed {
		s.reads++
		if s.reads == 2 {
			if err := s.MemoryStore.Save([]Route{s.replacement}); err != nil {
				return nil, err
			}
		}
	}
	return s.MemoryStore.Load()
}

func TestLANHandlerRejectsRouteChangedBeforeDispatch(t *testing.T) {
	for _, change := range []string{"successor", "unshared", "suspended"} {
		t.Run(change, func(t *testing.T) {
			var called atomic.Bool
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { called.Store(true); w.WriteHeader(http.StatusNoContent) }))
			defer upstream.Close()
			route := Route{ID: "original", Generation: 1, State: RouteStateActive, Host: "shop.localhost", Target: upstream.URL, PreferredScheme: "https", LANShare: &LANShare{State: LANShareActive, Hostname: "shop.local.", RequestedHostname: "shop.local.", CreatedAt: time.Now()}}
			replacement := route
			switch change {
			case "successor":
				replacement.ID = "successor"
				replacement.LANShare = nil
			case "unshared":
				replacement.LANShare = nil
			case "suspended":
				replacement.LANShare = &LANShare{State: LANShareSuspended, Hostname: "shop.local."}
			}
			store := &lanRouteReplacementStore{MemoryStore: NewMemoryStore(), replacement: replacement}
			if err := store.Save([]Route{route}); err != nil {
				t.Fatal(err)
			}
			server := NewServer(Config{Store: store})
			if err := server.RegisterLANRoute(route.Ref(), "shop.local.", tls.Certificate{}); err != nil {
				t.Fatal(err)
			}
			store.armed = true
			request := httptest.NewRequest(http.MethodGet, "https://shop.local/", nil)
			request.TLS = &tls.ConnectionState{ServerName: "shop.local"}
			response := httptest.NewRecorder()
			server.LANHandler().ServeHTTP(response, request)
			if called.Load() || response.Code != http.StatusNotFound {
				t.Fatalf("status=%d upstream_called=%v", response.Code, called.Load())
			}
		})
	}
}
