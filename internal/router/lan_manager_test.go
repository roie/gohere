package router

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/roie/gohere/internal/laninterface"
	"github.com/roie/gohere/internal/lanmdns"
)

func TestLANManagerCertificateFailureDirectsUserToSetup(t *testing.T) {
	server := NewServer(Config{Token: "secret", Store: NewMemoryStore()})
	manager := NewLANManager(t.Context(), server, t.TempDir(), nil)
	defer manager.Close()

	_, err := manager.config.issueCertificate("shop.local", time.Now())
	if err == nil || !strings.Contains(err.Error(), "run gohere setup") {
		t.Fatalf("error = %v, want setup guidance", err)
	}
}

func TestLANTrustTokenIsCompactAndRetains128BitsOfEntropy(t *testing.T) {
	token, err := newLANTrustToken()
	if err != nil {
		t.Fatal(err)
	}
	if len(token) != 22 {
		t.Fatalf("token length = %d, want 22: %q", len(token), token)
	}
	for _, char := range token {
		if !(char >= 'a' && char <= 'z') && !(char >= 'A' && char <= 'Z') && !(char >= '0' && char <= '9') && char != '-' && char != '_' {
			t.Fatalf("token contains non-URL-safe character %q", char)
		}
	}
}

func TestLANManagerCoordinatesRouteBeforeMDNSActivationAndRemovesIt(t *testing.T) {
	store, server, route := lanManagerFixture(t)
	fakeIngress := &fakeLANIngress{}
	var responder *fakeLANHostnameResponder
	manager := newLANManager(t.Context(), server, lanManagerConfig{
		routeOwnerVerified: func(Route) bool { return true },
		store:              store,
		selectInterface: func(context.Context) (laninterface.Candidate, error) {
			return laninterface.Candidate{Index: 7, Name: "Wi-Fi", Prefix: netip.MustParsePrefix("192.168.1.42/24"), Flags: net.FlagUp | net.FlagMulticast}, nil
		},
		issueCertificate: func(string, time.Time) (lanCertificateMaterial, error) {
			return lanCertificateMaterial{
				certificate:   tls.Certificate{},
				caFingerprint: "ca-1",
			}, nil
		},
		prepareTrust: func(
			_ laninterface.Candidate,
			_ string,
			material lanCertificateMaterial,
		) (lanTrustRegistration, error) {
			if material.caFingerprint != "ca-1" {
				t.Fatalf("trust material CA = %q, want ca-1", material.caFingerprint)
			}
			return lanTrustRegistration{token: "token", setupURL: "http://192.168.1.42/__gohere/trust/token", fingerprint: "AA:BB"}, nil
		},
		startIngress: func(context.Context, *Server, string, string) (lanIngress, error) { return fakeIngress, nil },
		newResponder: func(_ context.Context, _ lanmdns.Interface, coordinator lanmdns.Coordinator) (lanHostnameResponder, error) {
			responder = &fakeLANHostnameResponder{coordinator: coordinator}
			return responder, nil
		},
		now: func() time.Time { return time.Date(2026, 7, 18, 20, 0, 0, 0, time.UTC) },
	})

	result, err := manager.Create(t.Context(), route.Ref())
	if err != nil {
		t.Fatal(err)
	}
	if result.Hostname != "shop.local." || result.URL != "https://shop.local" || result.SetupURL != "http://192.168.1.42/__gohere/trust/token" || result.Fingerprint != "AA:BB" {
		t.Fatalf("result = %#v", result)
	}
	stored, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	share := stored[0].LANShare
	if share == nil || share.State != LANShareActive || share.Hostname != "shop.local." || share.InterfaceIndex != 7 {
		t.Fatalf("share = %#v", share)
	}
	if responder == nil || responder.registered != "shop.local." {
		t.Fatalf("responder = %#v", responder)
	}

	if err := manager.Remove(t.Context(), route.Ref()); err != nil {
		t.Fatal(err)
	}
	stored, _ = store.Load()
	if stored[0].LANShare != nil || !responder.registration.closed {
		t.Fatalf("removal left share=%#v registration=%#v", stored[0].LANShare, responder.registration)
	}
	if !fakeIngress.closed {
		t.Fatal("last share did not close ingress")
	}
}

func TestLANManagerRotatesCertificateWithoutReplacingMDNSRegistration(t *testing.T) {
	store, server, route := lanManagerFixture(t)
	now := time.Date(2026, 7, 19, 1, 0, 0, 0, time.UTC)
	issueCalls := 0
	var responder *fakeLANHostnameResponder
	manager := newLANManager(t.Context(), server, lanManagerConfig{
		routeOwnerVerified: func(Route) bool { return true },
		store:              store,
		selectInterface: func(context.Context) (laninterface.Candidate, error) {
			return laninterface.Candidate{Index: 7, Name: "Wi-Fi", Prefix: netip.MustParsePrefix("192.168.1.42/24"), Flags: net.FlagUp | net.FlagMulticast}, nil
		},
		issueCertificate: func(string, time.Time) (lanCertificateMaterial, error) {
			issueCalls++
			notAfter := now.Add(30 * time.Minute)
			if issueCalls > 1 {
				notAfter = now.Add(24 * time.Hour)
			}
			return lanCertificateMaterial{
				certificate:   tls.Certificate{Leaf: &x509.Certificate{NotAfter: notAfter}},
				caFingerprint: "ca-1",
			}, nil
		},
		startIngress: func(context.Context, *Server, string, string) (lanIngress, error) { return &fakeLANIngress{}, nil },
		newResponder: func(_ context.Context, _ lanmdns.Interface, coordinator lanmdns.Coordinator) (lanHostnameResponder, error) {
			responder = &fakeLANHostnameResponder{coordinator: coordinator}
			return responder, nil
		},
		networkStillValid: func(context.Context, laninterface.Candidate) bool { return true },
		now:               func() time.Time { return now },
	})
	if _, err := manager.Create(t.Context(), route.Ref()); err != nil {
		t.Fatal(err)
	}
	manager.reconcileNetwork(t.Context())
	if issueCalls != 2 {
		t.Fatalf("certificate issue calls = %d, want 2", issueCalls)
	}
	if responder.registerCalls != 1 {
		t.Fatalf("mDNS register calls = %d, want 1", responder.registerCalls)
	}
	server.lanMu.RLock()
	rotated := server.lanRoutes["shop.local."].certificate.Leaf
	server.lanMu.RUnlock()
	if rotated == nil || !rotated.NotAfter.Equal(now.Add(24*time.Hour)) {
		t.Fatalf("rotated certificate = %#v", rotated)
	}
}

func TestLANManagerRotatesCertificateWhenCAFingerprintChanges(t *testing.T) {
	store, server, route := lanManagerFixture(t)
	now := time.Now().UTC()
	currentFingerprint := "ca-1"
	issueCalls := 0
	trustCalls := 0
	failRotation := false
	var responder *fakeLANHostnameResponder
	manager := newLANManager(t.Context(), server, lanManagerConfig{
		routeOwnerVerified: func(Route) bool { return true },
		store:              store,
		selectInterface: func(context.Context) (laninterface.Candidate, error) {
			return laninterface.Candidate{Index: 7, Name: "Wi-Fi", Prefix: netip.MustParsePrefix("192.168.1.42/24"), Flags: net.FlagUp | net.FlagMulticast}, nil
		},
		issueCertificate: func(string, time.Time) (lanCertificateMaterial, error) {
			issueCalls++
			if failRotation && currentFingerprint == "ca-2" {
				return lanCertificateMaterial{}, errors.New("rotation failed")
			}
			return lanCertificateMaterial{
				certificate: tls.Certificate{
					Leaf: &x509.Certificate{NotAfter: now.Add(24 * time.Hour)},
				},
				caFingerprint: currentFingerprint,
			}, nil
		},
		currentCAFingerprint: func() (string, error) {
			return currentFingerprint, nil
		},
		prepareTrust: func(
			iface laninterface.Candidate,
			hostname string,
			material lanCertificateMaterial,
		) (lanTrustRegistration, error) {
			trustCalls++
			token := "token-1"
			if material.caFingerprint == "ca-2" {
				token = "token-2"
			}
			server.ConfigureLANTrust(LANTrustSession{
				Address: iface.Prefix.Addr().String(), Token: token,
				Hostname: hostname, Fingerprint: material.caFingerprint,
				CAFingerprint:    material.caFingerprint,
				CACertificatePEM: []byte("public-" + material.caFingerprint),
			})
			return lanTrustRegistration{
				token: token, fingerprint: material.caFingerprint,
			}, nil
		},
		startIngress: func(context.Context, *Server, string, string) (lanIngress, error) {
			return &fakeLANIngress{}, nil
		},
		newResponder: func(
			_ context.Context,
			_ lanmdns.Interface,
			coordinator lanmdns.Coordinator,
		) (lanHostnameResponder, error) {
			responder = &fakeLANHostnameResponder{coordinator: coordinator}
			return responder, nil
		},
		networkStillValid: func(context.Context, laninterface.Candidate) bool { return true },
		now:               func() time.Time { return now },
	})
	if _, err := manager.Create(t.Context(), route.Ref()); err != nil {
		t.Fatal(err)
	}
	currentFingerprint = "ca-2"
	failRotation = true
	manager.reconcileNetwork(t.Context())
	server.lanTrustMu.Lock()
	_, staleTrustExists := server.lanTrustSessions["token-1"]
	server.lanTrustMu.Unlock()
	if staleTrustExists {
		t.Fatal("old CA trust session survived a failed rotation")
	}
	failRotation = false
	manager.reconcileNetwork(t.Context())

	if issueCalls != 3 {
		t.Fatalf("certificate issue calls = %d, want 3", issueCalls)
	}
	if trustCalls != 2 {
		t.Fatalf("trust preparation calls = %d, want 2", trustCalls)
	}
	if responder.registerCalls != 1 {
		t.Fatalf("mDNS register calls = %d, want 1", responder.registerCalls)
	}
	manager.mu.Lock()
	state := manager.certificates[route.Ref()]
	manager.mu.Unlock()
	if state.caFingerprint != "ca-2" {
		t.Fatalf("certificate CA = %q, want ca-2", state.caFingerprint)
	}
	server.lanTrustMu.Lock()
	_, oldTrustExists := server.lanTrustSessions["token-1"]
	newTrust := server.lanTrustSessions["token-2"]
	server.lanTrustMu.Unlock()
	if oldTrustExists || newTrust.Fingerprint != "ca-2" {
		t.Fatalf("trust sessions = old:%v new:%#v", oldTrustExists, newTrust)
	}
	trustResponse := lanTrustRequest(server, "192.168.1.42", "/g/token-2/gohere-root.pem")
	if trustResponse.Code != http.StatusOK || trustResponse.Body.String() != "public-ca-2" {
		t.Fatalf("replacement trust response = %d %q", trustResponse.Code, trustResponse.Body.String())
	}
}

func TestLANManagerRejectsCARotationDuringPreparation(t *testing.T) {
	store, server, route := lanManagerFixture(t)
	currentFingerprint := "ca-1"
	var responder *fakeLANHostnameResponder
	manager := newLANManager(t.Context(), server, lanManagerConfig{
		routeOwnerVerified: func(Route) bool { return true },
		store:              store,
		selectInterface: func(context.Context) (laninterface.Candidate, error) {
			return laninterface.Candidate{Index: 7, Name: "Wi-Fi", Prefix: netip.MustParsePrefix("192.168.1.42/24"), Flags: net.FlagUp | net.FlagMulticast}, nil
		},
		issueCertificate: func(string, time.Time) (lanCertificateMaterial, error) {
			return lanCertificateMaterial{
				certificate:   tls.Certificate{},
				caFingerprint: currentFingerprint,
			}, nil
		},
		currentCAFingerprint: func() (string, error) {
			return currentFingerprint, nil
		},
		prepareTrust: func(
			_ laninterface.Candidate,
			_ string,
			material lanCertificateMaterial,
		) (lanTrustRegistration, error) {
			if material.caFingerprint != "ca-1" {
				t.Fatalf("trust material CA = %q, want ca-1", material.caFingerprint)
			}
			currentFingerprint = "ca-2"
			server.ConfigureLANTrust(LANTrustSession{Token: "token", Fingerprint: "ca-1"})
			return lanTrustRegistration{token: "token"}, nil
		},
		startIngress: func(context.Context, *Server, string, string) (lanIngress, error) {
			return &fakeLANIngress{}, nil
		},
		newResponder: func(
			_ context.Context,
			_ lanmdns.Interface,
			coordinator lanmdns.Coordinator,
		) (lanHostnameResponder, error) {
			responder = &fakeLANHostnameResponder{coordinator: coordinator}
			return responder, nil
		},
		now: time.Now,
	})

	if _, err := manager.Create(t.Context(), route.Ref()); err == nil {
		t.Fatal("LAN preparation accepted a certificate from the previous CA")
	}
	if _, ok := server.lanRoutes["shop.local."]; ok {
		t.Fatal("stale CA certificate was registered")
	}
	server.lanTrustMu.Lock()
	_, trustExists := server.lanTrustSessions["token"]
	server.lanTrustMu.Unlock()
	if trustExists {
		t.Fatal("stale CA trust session survived preparation rollback")
	}
}

func TestLANManagerRollsBackCoordinatorFailure(t *testing.T) {
	store, server, route := lanManagerFixture(t)
	manager := newLANManager(t.Context(), server, lanManagerConfig{
		routeOwnerVerified: func(Route) bool { return true },
		store:              store,
		selectInterface: func(context.Context) (laninterface.Candidate, error) {
			return laninterface.Candidate{Index: 7, Name: "Wi-Fi", Prefix: netip.MustParsePrefix("192.168.1.42/24"), Flags: net.FlagUp | net.FlagMulticast}, nil
		},
		issueCertificate: func(string, time.Time) (lanCertificateMaterial, error) {
			return lanCertificateMaterial{}, errors.New("certificate failed")
		},
		startIngress: func(context.Context, *Server, string, string) (lanIngress, error) { return &fakeLANIngress{}, nil },
		newResponder: func(_ context.Context, _ lanmdns.Interface, coordinator lanmdns.Coordinator) (lanHostnameResponder, error) {
			return &fakeLANHostnameResponder{coordinator: coordinator}, nil
		},
		now: time.Now,
	})
	if _, err := manager.Create(t.Context(), route.Ref()); err == nil {
		t.Fatal("Create() error = nil")
	}
	stored, _ := store.Load()
	if stored[0].LANShare != nil {
		t.Fatalf("failed creation left share = %#v", stored[0].LANShare)
	}
	if _, err := lanCertificateForServer(server, "shop.local"); err == nil {
		t.Fatal("failed creation left TLS registration")
	}
}

func TestLANManagerRecoversOnlyVerifiedReachableRoute(t *testing.T) {
	store, server, route := lanManagerFixture(t)
	route.LANShare = &LANShare{State: LANShareActive, RequestedHostname: "shop.local.", Hostname: "shop.local.", CreatedAt: time.Now()}
	if err := store.Save([]Route{route}); err != nil {
		t.Fatal(err)
	}
	var responder *fakeLANHostnameResponder
	manager := newTestLANManager(t, store, server, func(value *fakeLANHostnameResponder) { responder = value })
	manager.config.routeOwnerVerified = func(Route) bool { return true }
	manager.config.targetReachable = func(Route) bool { return true }
	if err := manager.Recover(t.Context()); err != nil {
		t.Fatal(err)
	}
	stored, _ := store.Load()
	if responder == nil || stored[0].LANShare == nil || stored[0].LANShare.State != LANShareActive {
		t.Fatalf("recovery responder=%#v share=%#v", responder, stored[0].LANShare)
	}
}

func TestLANManagerSuspendsUnverifiedRouteWithoutExposure(t *testing.T) {
	store, server, route := lanManagerFixture(t)
	route.LANShare = &LANShare{State: LANShareActive, RequestedHostname: "shop.local.", Hostname: "shop.local.", CreatedAt: time.Now()}
	if err := store.Save([]Route{route}); err != nil {
		t.Fatal(err)
	}
	manager := newTestLANManager(t, store, server, func(*fakeLANHostnameResponder) { t.Fatal("unverified route started responder") })
	manager.config.routeOwnerVerified = func(Route) bool { return false }
	manager.config.targetReachable = func(Route) bool { return true }
	if err := manager.Recover(t.Context()); err != nil {
		t.Fatal(err)
	}
	stored, _ := store.Load()
	if stored[0].LANShare == nil || stored[0].LANShare.State != LANShareSuspended || stored[0].LANShare.SuspendedReason == "" {
		t.Fatalf("suspended share = %#v", stored[0].LANShare)
	}
}

func TestSelectedLANNetworkRejectsPublicProfileTransition(t *testing.T) {
	selected := laninterface.Candidate{Index: 7, Name: "Wi-Fi", Prefix: netip.MustParsePrefix("192.168.1.42/24"), Flags: net.FlagUp | net.FlagMulticast, Profile: laninterface.ProfilePrivate}
	if !selectedLANNetworkStillValid(selected, []laninterface.Candidate{selected}) {
		t.Fatal("unchanged private network was rejected")
	}
	becamePublic := selected
	becamePublic.Profile = laninterface.ProfilePublic
	if selectedLANNetworkStillValid(selected, []laninterface.Candidate{becamePublic}) {
		t.Fatal("public profile transition remained valid")
	}
}

func TestLANManagerReplacesFailedResponderOnSameNetwork(t *testing.T) {
	store, server, route := lanManagerFixture(t)
	var current *fakeLANHostnameResponder
	manager := newTestLANManager(t, store, server, func(r *fakeLANHostnameResponder) { current = r })
	defer manager.Close()
	manager.config.networkStillValid = func(context.Context, laninterface.Candidate) bool { return true }
	manager.config.targetReachable = func(Route) bool { return true }
	if _, err := manager.Create(t.Context(), route.Ref()); err != nil {
		t.Fatal(err)
	}
	original := current
	original.failure = errors.New("transport stopped")
	manager.reconcileNetwork(t.Context())
	if current == original || !original.closed || readLANShareRoute(t, store, route.Ref()).LANShare.State != LANShareActive {
		t.Fatal("dead responder retained on healthy network")
	}
}

func TestRunningShutdownKeepsResponderAliveForWithdrawal(t *testing.T) {
	store, server, route := lanManagerFixture(t)
	var responder *fakeLANHostnameResponder
	manager := newTestLANManager(t, store, server, func(r *fakeLANHostnameResponder) { responder = r })
	if _, err := manager.Create(t.Context(), route.Ref()); err != nil {
		t.Fatal(err)
	}
	running := &Running{lanManager: manager, done: make(chan struct{})}
	if err := running.Close(); err != nil {
		t.Fatal(err)
	}
	if !responder.closed || responder.canceledAtClose {
		t.Fatal("responder canceled before goodbye")
	}
	if readLANShareRoute(t, store, route.Ref()).LANShare.State != LANShareSuspended {
		t.Fatal("share not suspended")
	}
}

func TestLANManagerPreservesShareUntilEligibleNetworkReturns(t *testing.T) {
	store, server, route := lanManagerFixture(t)
	var responder *fakeLANHostnameResponder
	manager := newTestLANManager(t, store, server, func(value *fakeLANHostnameResponder) { responder = value })
	manager.config.routeOwnerVerified = func(Route) bool { return true }
	manager.config.targetReachable = func(Route) bool { return true }
	if _, err := manager.Create(t.Context(), route.Ref()); err != nil {
		t.Fatal(err)
	}
	original := readLANShareRoute(t, store, route.Ref()).LANShare
	oldResponder := responder
	selectInterface := manager.config.selectInterface
	available := false
	manager.config.networkStillValid = func(context.Context, laninterface.Candidate) bool { return available }
	manager.config.selectInterface = func(ctx context.Context) (laninterface.Candidate, error) {
		if !available {
			return laninterface.Candidate{}, laninterface.ErrNoPrivateNetwork
		}
		return selectInterface(ctx)
	}
	manager.reconcileNetwork(t.Context())
	share := readLANShareRoute(t, store, route.Ref()).LANShare
	if !oldResponder.registration.closed || share == nil || share.State != LANShareSuspended || share.CreatedAt != original.CreatedAt {
		t.Fatalf("network loss left mDNS closed=%v and share=%#v", oldResponder.registration.closed, share)
	}
	if _, err := lanCertificateForServer(server, "shop.local"); err == nil {
		t.Fatal("missing network retained LAN TLS authorization")
	}

	available = true
	manager.reconcileNetwork(t.Context())
	share = readLANShareRoute(t, store, route.Ref()).LANShare
	if responder == oldResponder || share == nil || share.State != LANShareActive || share.CreatedAt != original.CreatedAt {
		t.Fatalf("returning network left same responder=%v and share=%#v", responder == oldResponder, share)
	}
}

func TestLANShareRecoversAfterTargetReturnsOnAuthenticatedRenewal(t *testing.T) {
	store, server, route := lanManagerFixture(t)
	server.token = "secret"
	route.RunID = "owner-run"
	route.PID = 0
	route.LeaseExpiresAt = time.Now().Add(time.Hour)
	if err := store.Save([]Route{route}); err != nil {
		t.Fatal(err)
	}
	var responder *fakeLANHostnameResponder
	server.lanManager = newTestLANManager(t, store, server, func(value *fakeLANHostnameResponder) { responder = value })
	reachable := true
	server.lanManager.config.targetReachable = func(Route) bool { return reachable }
	if _, err := server.lanManager.Create(t.Context(), route.Ref()); err != nil {
		t.Fatal(err)
	}
	oldResponder := responder
	payload, err := json.Marshal(RouteRefsRequest{Refs: []RouteRef{route.Ref()}})
	if err != nil {
		t.Fatal(err)
	}
	renew := func(token, runID string, want int) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/v2/route-reservations/"+runID+"/renew", bytes.NewReader(payload))
		req.Header.Set("X-Gohere-Token", token)
		rec := httptest.NewRecorder()
		server.AdminHandler().ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("renewal status = %d, want %d: %s", rec.Code, want, rec.Body)
		}
	}
	reachable = false
	renew("secret", route.RunID, http.StatusNoContent)
	if share := readLANShareRoute(t, store, route.Ref()).LANShare; share == nil || share.State != LANShareSuspended {
		t.Fatalf("target outage left share=%#v", share)
	}
	reachable = true
	renew("bad-token", route.RunID, http.StatusUnauthorized)
	renew("secret", "wrong-run", http.StatusConflict)
	if share := readLANShareRoute(t, store, route.Ref()).LANShare; share == nil || share.State != LANShareSuspended {
		t.Fatalf("unauthorized renewal changed share=%#v", share)
	}
	renew("secret", route.RunID, http.StatusNoContent)
	if share := readLANShareRoute(t, store, route.Ref()).LANShare; share == nil || share.State != LANShareActive {
		t.Fatalf("target recovery left share=%#v", share)
	}
	if !oldResponder.registration.closed || responder == oldResponder {
		t.Fatal("outage did not withdraw the old publication and restore a new one")
	}
	if _, err := lanCertificateForServer(server, "shop.local"); err != nil {
		t.Fatalf("recovered LAN TLS authorization: %v", err)
	}
}

func TestLANShareRechecksActiveNativeListener(t *testing.T) {
	store, server, route := lanManagerFixture(t)
	route.RunID = "watcher"
	route.LeaseExpiresAt = time.Now().Add(time.Minute)
	if err := store.Save([]Route{route}); err != nil {
		t.Fatal(err)
	}
	var responder *fakeLANHostnameResponder
	manager := newTestLANManager(t, store, server, func(r *fakeLANHostnameResponder) { responder = r })
	defer manager.Close()
	verified := true
	manager.config.routeOwnerVerified = func(Route) bool { return verified }
	manager.config.targetReachable = func(Route) bool { return true }
	if _, err := manager.Create(t.Context(), route.Ref()); err != nil {
		t.Fatal(err)
	}
	verified = false
	manager.recoverRenewed(t.Context(), route.RunID, []RouteRef{route.Ref()})
	if !responder.registration.closed || readLANShareRoute(t, store, route.Ref()).LANShare.State != LANShareSuspended {
		t.Fatal("renewal kept foreign listener published")
	}
	verified = true
	manager.recoverRenewed(t.Context(), route.RunID, []RouteRef{route.Ref()})
	if readLANShareRoute(t, store, route.Ref()).LANShare.State != LANShareActive {
		t.Fatal("owned listener did not recover")
	}
}

func TestLANShareRevalidatesOwnershipWhenRenewingExpiredLease(t *testing.T) {
	for _, owner := range []string{"native", "wsl"} {
		t.Run(owner, func(t *testing.T) {
			store, server, route := lanManagerFixture(t)
			server.token = "secret"
			route.OwnerEnv = owner
			route.RunID = "owner-run"
			route.LeaseExpiresAt = time.Now().Add(time.Hour)
			if err := store.Save([]Route{route}); err != nil {
				t.Fatal(err)
			}
			var responder *fakeLANHostnameResponder
			manager := newTestLANManager(t, store, server, func(value *fakeLANHostnameResponder) { responder = value })
			server.lanManager = manager
			manager.config.targetReachable = func(Route) bool { return true }
			verified := true
			manager.config.routeOwnerVerified = func(Route) bool {
				if owner == "wsl" {
					t.Fatal("Windows router tried to verify a Linux PID")
				}
				return verified
			}
			if _, err := manager.Create(t.Context(), route.Ref()); err != nil {
				t.Fatal(err)
			}
			verified = false
			oldResponder := responder
			expired := readLANShareRoute(t, store, route.Ref())
			expired.LeaseExpiresAt = time.Now().Add(-time.Second)
			if err := store.Save([]Route{expired}); err != nil {
				t.Fatal(err)
			}
			if _, err := lanCertificateForServer(server, "shop.local"); err == nil {
				t.Fatal("expired route still authorized TLS")
			}
			renew := func() {
				t.Helper()
				var body bytes.Buffer
				if err := json.NewEncoder(&body).Encode(RouteRefsRequest{Refs: []RouteRef{route.Ref()}}); err != nil {
					t.Fatal(err)
				}
				resp := reservationAPIRequest(t, server, http.MethodPost, "/v2/route-reservations/owner-run/renew", &body)
				if resp.Code != http.StatusNoContent {
					t.Fatalf("renewal = %d: %s", resp.Code, resp.Body)
				}
			}
			renew()
			if !oldResponder.registration.closed {
				t.Fatal("expired share kept old mDNS registration after renewal")
			}
			if owner == "native" {
				if share := readLANShareRoute(t, store, route.Ref()).LANShare; share.State != LANShareSuspended {
					t.Fatalf("unverified native renewal left share=%#v", share)
				}
				if _, err := lanCertificateForServer(server, "shop.local"); err == nil {
					t.Fatal("unverified native owner authorized TLS")
				}
				verified = true
				renew()
			}
			if _, err := lanCertificateForServer(server, "shop.local"); err != nil {
				t.Fatalf("verified renewed share did not authorize TLS: %v", err)
			}
		})
	}
}

func TestLANCreateRollsBackNewIntentButRecoveryPreservesIt(t *testing.T) {
	for _, state := range []LANShareState{LANShareRequested, LANShareSuspended} {
		t.Run(string(state), func(t *testing.T) {
			store, server, route := lanManagerFixture(t)
			route.LANShare = requestedLANShare("lan", route.Host, time.Now())
			route.LANShare.State = state
			if err := store.Save([]Route{route}); err != nil {
				t.Fatal(err)
			}
			manager := newTestLANManager(t, store, server, func(*fakeLANHostnameResponder) { t.Fatal("ineligible network started responder") })
			manager.config.selectInterface = func(context.Context) (laninterface.Candidate, error) {
				return laninterface.Candidate{}, laninterface.ErrNoPrivateNetwork
			}
			manager.config.routeOwnerVerified = func(Route) bool { return true }
			manager.config.targetReachable = func(Route) bool { return true }
			_, err := manager.Create(t.Context(), route.Ref())
			if !errors.Is(err, laninterface.ErrNoPrivateNetwork) {
				t.Fatalf("Create() error = %v, want ineligible network", err)
			}
			stored := readLANShareRoute(t, store, route.Ref()).LANShare
			if state == LANShareRequested && stored != nil {
				t.Fatalf("failed initial creation did not roll back requested intent: %#v", stored)
			}
			if state == LANShareSuspended && (stored == nil || stored.State != LANShareSuspended || stored.CreatedAt != route.LANShare.CreatedAt) {
				t.Fatalf("failed recovery did not preserve intent: %#v", stored)
			}
		})
	}
}

func TestRouteRemovalWithdrawsLANShareBeforeReplacement(t *testing.T) {
	for _, action := range []string{"expiry", "legacy delete", "legacy replacement", "legacy identity replay", "release", "route ref"} {
		t.Run(action, func(t *testing.T) {
			store, server, route := lanManagerFixture(t)
			server.token = "secret"
			route.RunID = "owner-run"
			route.CWD = "/work/shop"
			route.LaunchID = "original"
			if err := store.Save([]Route{route}); err != nil {
				t.Fatal(err)
			}
			var responder *fakeLANHostnameResponder
			server.lanManager = newTestLANManager(t, store, server, func(value *fakeLANHostnameResponder) { responder = value })
			if _, err := server.lanManager.Create(t.Context(), route.Ref()); err != nil {
				t.Fatal(err)
			}
			oldResponder := responder
			var replacement Route
			request := func(method, path string, payload any, want int) *httptest.ResponseRecorder {
				t.Helper()
				body, err := json.Marshal(payload)
				if err != nil {
					t.Fatal(err)
				}
				response := reservationAPIRequest(t, server, method, path, bytes.NewBuffer(body))
				if response.Code != want {
					t.Fatalf("%s %s status = %d, want %d: %s", method, path, response.Code, want, response.Body)
				}
				return response
			}
			switch action {
			case "expiry":
				expiring := readLANShareRoute(t, store, route.Ref())
				expiring.LeaseExpiresAt = time.Now().Add(-time.Second)
				if err := store.Save([]Route{expiring}); err != nil {
					t.Fatal(err)
				}
				response := request(http.MethodPost, "/v2/route-reservations", ReservationRequest{RunID: "new-run", Routes: []RouteReservation{{
					DesiredHost: route.Host, PreferredScheme: route.PreferredScheme, Target: "http://127.0.0.1:48100", CWD: route.CWD,
				}}}, http.StatusCreated)
				var result ReservationResult
				if err := json.NewDecoder(response.Body).Decode(&result); err != nil || len(result.Routes) != 1 {
					t.Fatalf("reserve replacement = %#v, %v", result, err)
				}
				request(http.MethodPost, "/v4/route-reservations/new-run/activate", RouteActivationRequest{Refs: result.PendingRefs()}, http.StatusOK)
				replacement = readLANShareRoute(t, store, result.Routes[0].Route.Ref())
			case "legacy delete":
				request(http.MethodDelete, "/routes/shop.localhost", nil, http.StatusNoContent)
			case "legacy replacement":
				replacement = route
				replacement.Generation++
				replacement.Target = "http://127.0.0.1:48101"
				request(http.MethodPost, "/routes", replacement, http.StatusNoContent)
			case "legacy identity replay":
				replayed := readLANShareRoute(t, store, route.Ref())
				replayed.Target = "http://127.0.0.1:48101"
				request(http.MethodPost, "/routes", replayed, http.StatusNoContent)
				routes, err := store.Load()
				if err != nil || len(routes) != 1 || routes[0].LANShare != nil || routes[0].LaunchID != "" {
					t.Fatalf("legacy replacement inherited sharing intent or launch identity: %#v, %v", routes, err)
				}
				replacement = routes[0]
			case "release":
				request(http.MethodDelete, "/v2/route-reservations/owner-run", RouteRefsRequest{Refs: []RouteRef{route.Ref()}}, http.StatusNoContent)
			case "route ref":
				request(http.MethodDelete, "/v2/routes/route-1/1", nil, http.StatusNoContent)
			}
			if !oldResponder.registration.closed {
				t.Fatal("route removal left old mDNS registration")
			}
			if _, err := lanCertificateForServer(server, "shop.local"); err == nil {
				t.Fatal("route removal left old LAN TLS authorization")
			}
			if replacement.ID == "" {
				replacement = route
				replacement.Generation++
				replacement.Target = "http://127.0.0.1:48102"
				request(http.MethodPost, "/routes", replacement, http.StatusNoContent)
			}
			if replacement.Ref() == route.Ref() || replacement.Host != route.Host {
				t.Fatalf("replacement did not reuse hostname with a new identity: %#v", replacement)
			}
			if _, err := server.lanManager.Create(t.Context(), replacement.Ref()); err != nil {
				t.Fatalf("replacement could not opt into sharing: %v", err)
			}
			if responder == oldResponder {
				t.Fatal("replacement inherited old responder instead of a fresh publication")
			}
		})
	}
}

func TestLANCreateReconcilesDirectReservationExpiryWithoutDisruptingOtherShare(t *testing.T) {
	store, server, route := lanManagerFixture(t)
	other := Route{ID: "other", Generation: 1, Host: "other.localhost", Target: "http://127.0.0.1:48103"}
	if err := store.Save([]Route{route, other}); err != nil {
		t.Fatal(err)
	}
	var responder *fakeLANHostnameResponder
	manager := newTestLANManager(t, store, server, func(value *fakeLANHostnameResponder) { responder = value })
	if _, err := manager.Create(t.Context(), route.Ref()); err != nil {
		t.Fatal(err)
	}
	old, originalResponder := responder.registration, responder
	if _, err := manager.Create(t.Context(), other.Ref()); err != nil {
		t.Fatal(err)
	}
	unrelated := responder.registration
	now := time.Now()
	expired := readLANShareRoute(t, store, route.Ref())
	expired.LeaseExpiresAt = now.Add(-time.Second)
	if err := store.Save([]Route{expired, readLANShareRoute(t, store, other.Ref())}); err != nil {
		t.Fatal(err)
	}
	result, err := ReserveRoutes(store, ReservationRequest{RunID: "replacement", TTL: time.Minute, Routes: []RouteReservation{{
		DesiredHost: route.Host, PreferredScheme: route.PreferredScheme, Target: "http://127.0.0.1:48104", CWD: "/work/shop",
	}}}, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ActivateRoutes(store, result.RunID, result.PendingRefs(), nil, now, time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := lanCertificateForServer(server, "shop.local"); err == nil {
		t.Fatal("old TLS binding exposed replacement before opt-in")
	}
	if _, err := manager.Create(t.Context(), result.PendingRefs()[0]); err != nil {
		t.Fatalf("replacement could not opt in: %v", err)
	}
	if !old.closed || unrelated.closed || responder != originalResponder {
		t.Fatalf("wrong withdrawal: expired closed=%v, unrelated closed=%v, responder replaced=%v", old.closed, unrelated.closed, responder != originalResponder)
	}
}

func readLANShareRoute(t *testing.T, store Store, ref RouteRef) Route {
	t.Helper()
	route, err := routeForRef(store, ref)
	if err != nil {
		t.Fatal(err)
	}
	return route
}

func TestLANShareAdminHandlerCreatesAndRemovesShare(t *testing.T) {
	store, server, route := lanManagerFixture(t)
	server.token = "secret"
	server.lanManager = newTestLANManager(t, store, server, func(*fakeLANHostnameResponder) {})
	payload, err := json.Marshal(route.Ref())
	if err != nil {
		t.Fatal(err)
	}
	create := httptest.NewRequest(http.MethodPost, "/v2/lan-shares", bytes.NewReader(payload))
	create.Header.Set("X-Gohere-Token", "secret")
	createResponse := httptest.NewRecorder()
	server.AdminHandler().ServeHTTP(createResponse, create)
	if createResponse.Code != http.StatusOK {
		t.Fatalf("create status = %d, body = %q", createResponse.Code, createResponse.Body.String())
	}
	var result LANShareResult
	if err := json.NewDecoder(createResponse.Body).Decode(&result); err != nil {
		t.Fatal(err)
	}
	if result.Hostname != "shop.local." {
		t.Fatalf("result = %#v", result)
	}

	remove := httptest.NewRequest(http.MethodDelete, "/v2/lan-shares", bytes.NewReader(payload))
	remove.Header.Set("X-Gohere-Token", "secret")
	removeResponse := httptest.NewRecorder()
	server.AdminHandler().ServeHTTP(removeResponse, remove)
	if removeResponse.Code != http.StatusNoContent {
		t.Fatalf("remove status = %d, body = %q", removeResponse.Code, removeResponse.Body.String())
	}
}

func TestLANCreateRefusesUnverifiedNativeProcess(t *testing.T) {
	store, server, route := lanManagerFixture(t)
	manager := newTestLANManager(t, store, server, func(*fakeLANHostnameResponder) {})
	manager.config.routeOwnerVerified = func(Route) bool { return false }
	manager.config.targetReachable = func(Route) bool { return true }
	if _, err := manager.Create(t.Context(), route.Ref()); err == nil || readLANShareRoute(t, store, route.Ref()).LANShare != nil {
		t.Fatalf("published unverified process: %v", err)
	}
}

func TestUnrelatedReservationDoesNotWaitForLANApproval(t *testing.T) {
	store, server, _ := lanManagerFixture(t)
	server.token = "secret"
	manager := newTestLANManager(t, store, server, func(*fakeLANHostnameResponder) {})
	server.lanManager = manager
	body := strings.NewReader(`{"runId":"other","routes":[{"desiredHost":"other.localhost","preferredScheme":"http","target":"http://127.0.0.1:48002","cwd":"/other"}]}`)
	req := httptest.NewRequest(http.MethodPost, "/v2/route-reservations", body)
	req.Header.Set("X-Gohere-Token", "secret")
	done := make(chan int, 1)
	manager.lifecycleMu.Lock()
	manager.mu.Lock()
	go func() {
		rec := httptest.NewRecorder()
		server.AdminHandler().ServeHTTP(rec, req)
		done <- rec.Code
	}()
	select {
	case code := <-done:
		if code != http.StatusCreated {
			t.Errorf("reservation status %d", code)
		}
	case <-time.After(time.Second):
		t.Error("unrelated reservation blocked on LAN setup")
	}
	manager.mu.Unlock()
	manager.lifecycleMu.Unlock()
}

func TestLANManagerHandlesRenameDuringInitialAnnouncement(t *testing.T) {
	store, server, route := lanManagerFixture(t)
	manager := newTestLANManager(t, store, server, func(r *fakeLANHostnameResponder) { r.earlyConflict = true })
	result, err := manager.Create(t.Context(), route.Ref())
	if err != nil || result.URL != "https://shop-2.local" {
		t.Fatalf("rename = %+v, %v", result, err)
	}
}

func TestLANManagerCoordinatesRuntimeRename(t *testing.T) {
	store, server, route := lanManagerFixture(t)
	var responder *fakeLANHostnameResponder
	manager := newTestLANManager(t, store, server, func(value *fakeLANHostnameResponder) { responder = value })
	if _, err := manager.Create(t.Context(), route.Ref()); err != nil {
		t.Fatal(err)
	}
	if err := manager.Prepare(t.Context(), lanmdns.Change{Registration: "registration-1", Requested: "shop.local.", Previous: "shop.local.", Proposed: "shop-2.local."}); err != nil {
		t.Fatal(err)
	}
	stored, _ := store.Load()
	if stored[0].LANShare.Hostname != "shop-2.local." {
		t.Fatalf("hostname = %q", stored[0].LANShare.Hostname)
	}
	if _, err := lanCertificateForServer(server, "shop.local"); err == nil {
		t.Fatal("old hostname still has certificate")
	}
	if responder == nil {
		t.Fatal("responder was not created")
	}
}

func newTestLANManager(t *testing.T, store Store, server *Server, capture func(*fakeLANHostnameResponder)) *LANManager {
	t.Helper()
	return newLANManager(t.Context(), server, lanManagerConfig{
		routeOwnerVerified: func(Route) bool { return true },
		store:              store,
		selectInterface: func(context.Context) (laninterface.Candidate, error) {
			return laninterface.Candidate{Index: 7, Name: "Wi-Fi", Prefix: netip.MustParsePrefix("192.168.1.42/24"), Flags: net.FlagUp | net.FlagMulticast}, nil
		},
		issueCertificate: func(string, time.Time) (lanCertificateMaterial, error) {
			return lanCertificateMaterial{certificate: tls.Certificate{}}, nil
		},
		startIngress: func(context.Context, *Server, string, string) (lanIngress, error) { return &fakeLANIngress{}, nil },
		newResponder: func(ctx context.Context, _ lanmdns.Interface, coordinator lanmdns.Coordinator) (lanHostnameResponder, error) {
			responder := &fakeLANHostnameResponder{coordinator: coordinator, ctx: ctx}
			capture(responder)
			return responder, nil
		},
		now: time.Now,
	})
}

func lanManagerFixture(t *testing.T) (Store, *Server, Route) {
	t.Helper()
	store := NewMemoryStore()
	route := Route{ID: "route-1", Generation: 1, State: RouteStateActive, Host: "shop.localhost", Target: "http://127.0.0.1:5173", PreferredScheme: "https", PID: 123}
	if err := store.Save([]Route{route}); err != nil {
		t.Fatal(err)
	}
	return store, NewServer(Config{Store: store}), route
}

type fakeLANIngress struct{ closed bool }

func (i *fakeLANIngress) Close() error { i.closed = true; return nil }

type fakeLANHostnameResponder struct {
	ctx             context.Context
	failure         error
	canceledAtClose bool
	earlyConflict   bool
	coordinator     lanmdns.Coordinator
	registration    *fakeLANRegistration
	registered      string
	registerCalls   int
	closed          bool
}

func (r *fakeLANHostnameResponder) Register(ctx context.Context, hostname string) (lanmdns.Registration, error) {
	r.registered = hostname
	r.registerCalls++
	r.registration = &fakeLANRegistration{id: lanmdns.RegistrationID(fmt.Sprintf("registration-%d", r.registerCalls)), requested: hostname, current: hostname}
	if err := r.coordinator.Prepare(ctx, lanmdns.Change{Registration: r.registration.id, Requested: hostname, Proposed: hostname}); err != nil {
		return nil, err
	}
	if r.earlyConflict {
		r.registration.current = "shop-2.local."
		if err := r.coordinator.Prepare(ctx, lanmdns.Change{Registration: r.registration.id, Requested: hostname, Previous: hostname, Proposed: r.registration.current}); err != nil {
			return nil, err
		}
	}
	return r.registration, nil
}
func (r *fakeLANHostnameResponder) Err() error { return r.failure }
func (r *fakeLANHostnameResponder) Close() error {
	r.closed = true
	r.canceledAtClose = r.ctx != nil && r.ctx.Err() != nil
	return nil
}

type fakeLANRegistration struct {
	id        lanmdns.RegistrationID
	requested string
	current   string
	closed    bool
}

func (r *fakeLANRegistration) ID() lanmdns.RegistrationID  { return r.id }
func (r *fakeLANRegistration) RequestedHostname() string   { return r.requested }
func (r *fakeLANRegistration) CurrentHostname() string     { return r.current }
func (r *fakeLANRegistration) Close(context.Context) error { r.closed = true; return nil }
