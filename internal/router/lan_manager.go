package router

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	goherecert "github.com/roie/gohere/internal/cert"
	"github.com/roie/gohere/internal/lanfirewall"
	"github.com/roie/gohere/internal/laninterface"
	"github.com/roie/gohere/internal/lanmdns"
)

type lanIngress interface {
	Close() error
}

type lanHostnameResponder interface {
	Err() error
	Register(context.Context, string) (lanmdns.Registration, error)
	Close() error
}

type lanTrustRegistration struct {
	token       string
	setupURL    string
	fingerprint string
}

type lanCertificateMaterial struct {
	certificate      tls.Certificate
	caFingerprint    string
	caCertificateDER []byte
}

type lanCertificateState struct {
	hostname      string
	notAfter      time.Time
	caFingerprint string
}

type lanManagerConfig struct {
	store                   Store
	selectInterface         func(context.Context) (laninterface.Candidate, error)
	issueCertificate        func(string, time.Time) (lanCertificateMaterial, error)
	prepareTrust            func(laninterface.Candidate, string, lanCertificateMaterial) (lanTrustRegistration, error)
	currentCAFingerprint    func() (string, error)
	prepareFirewall         func(context.Context) error
	startIngress            func(context.Context, *Server, string, string) (lanIngress, error)
	newResponder            func(context.Context, lanmdns.Interface, lanmdns.Coordinator) (lanHostnameResponder, error)
	routeOwnerVerified      func(Route) bool
	targetReachable         func(Route) bool
	networkStillValid       func(context.Context, laninterface.Candidate) bool
	monitorInterval         time.Duration
	certificateRotateBefore time.Duration
	now                     func() time.Time
}

type LANShareResult struct {
	Hostname    string     `json:"hostname"`
	URL         string     `json:"url"`
	Address     netip.Addr `json:"address"`
	SetupURL    string     `json:"setupUrl"`
	Fingerprint string     `json:"fingerprint"`
}

type LANManager struct {
	ctx    context.Context
	cancel context.CancelFunc
	server *Server
	config lanManagerConfig

	// Lifecycle operations may wait for mDNS callbacks, which acquire mu independently.
	lifecycleMu      sync.Mutex
	mu               sync.Mutex
	iface            laninterface.Candidate
	ingress          lanIngress
	responder        lanHostnameResponder
	pending          map[string]RouteRef
	registrations    map[RouteRef]lanmdns.Registration
	registrationRefs map[lanmdns.RegistrationID]RouteRef
	trust            map[RouteRef]lanTrustRegistration
	certificates     map[RouteRef]lanCertificateState
	monitorStarted   bool
	closeOnce        sync.Once
	closeErr         error
}

func NewLANManager(ctx context.Context, server *Server, stateDir string, routeOwnerVerified func(Route) bool) *LANManager {
	certificateStore := goherecert.Store{StateDir: stateDir}
	return newLANManager(ctx, server, lanManagerConfig{
		store: server.store,
		selectInterface: func(ctx context.Context) (laninterface.Candidate, error) {
			return laninterface.DiscoverAndSelect(ctx, nil)
		},
		issueCertificate: func(host string, now time.Time) (lanCertificateMaterial, error) {
			ca, err := certificateStore.LoadCA()
			if err != nil {
				return lanCertificateMaterial{}, fmt.Errorf(
					"HTTPS certificate authority is unavailable; run gohere setup: %w",
					err,
				)
			}
			certificate, err := certificateStore.IssueLANHostCert(ca, host, now)
			if err != nil {
				return lanCertificateMaterial{}, fmt.Errorf(
					"HTTPS certificate authority is unavailable; run gohere setup: %w",
					err,
				)
			}
			return lanCertificateMaterial{
				certificate:      certificate,
				caFingerprint:    ca.Fingerprint,
				caCertificateDER: append([]byte(nil), ca.Cert.Raw...),
			}, nil
		},
		prepareFirewall: lanfirewall.Ensure,
		prepareTrust: func(
			iface laninterface.Candidate,
			hostname string,
			material lanCertificateMaterial,
		) (lanTrustRegistration, error) {
			token, err := newLANTrustToken()
			if err != nil {
				return lanTrustRegistration{}, err
			}
			fingerprint := formatLANFingerprint(material.caCertificateDER)
			server.ConfigureLANTrust(LANTrustSession{
				Address: iface.Prefix.Addr().String(), Token: token, Hostname: hostname, Fingerprint: fingerprint,
				CAFingerprint:    material.caFingerprint,
				CACertificatePEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: material.caCertificateDER}),
			})
			return lanTrustRegistration{
				token: token, fingerprint: fingerprint,
				setupURL: "http://" + iface.Prefix.Addr().String() + lanTrustPathPrefix + token,
			}, nil
		},
		currentCAFingerprint: func() (string, error) {
			ca, err := certificateStore.LoadCA()
			if err != nil {
				return "", err
			}
			return ca.Fingerprint, nil
		},
		startIngress: func(ctx context.Context, server *Server, httpAddr, httpsAddr string) (lanIngress, error) {
			return StartLANIngress(ctx, server, httpAddr, httpsAddr)
		},
		newResponder: func(ctx context.Context, iface lanmdns.Interface, coordinator lanmdns.Coordinator) (lanHostnameResponder, error) {
			return lanmdns.New(ctx, iface, coordinator)
		},
		routeOwnerVerified: routeOwnerVerified,
		targetReachable: func(route Route) bool {
			target, err := url.Parse(route.Target)
			return err == nil && validateRouteTarget(target) == nil && probeTargetReachable(target)
		},
		networkStillValid: func(ctx context.Context, selected laninterface.Candidate) bool {
			candidates, err := laninterface.Discover(ctx)
			return err == nil && selectedLANNetworkStillValid(selected, candidates)
		},
		monitorInterval: 10 * time.Second,
		now:             time.Now,
	})
}

func selectedLANNetworkStillValid(selected laninterface.Candidate, candidates []laninterface.Candidate) bool {
	candidate, err := laninterface.Select(candidates, nil)
	return err == nil && candidate.Index == selected.Index && candidate.Name == selected.Name && candidate.Prefix == selected.Prefix
}

func newLANManager(ctx context.Context, server *Server, config lanManagerConfig) *LANManager {
	if ctx == nil {
		ctx = context.Background()
	}
	if config.certificateRotateBefore <= 0 {
		config.certificateRotateBefore = time.Hour
	}
	server.lanMu.Lock()
	server.currentLANCAFingerprint = config.currentCAFingerprint
	server.lanMu.Unlock()
	managerCtx, cancel := context.WithCancel(ctx)
	return &LANManager{
		ctx: managerCtx, cancel: cancel, server: server, config: config,
		pending: make(map[string]RouteRef), registrations: make(map[RouteRef]lanmdns.Registration),
		registrationRefs: make(map[lanmdns.RegistrationID]RouteRef), trust: make(map[RouteRef]lanTrustRegistration),
		certificates: make(map[RouteRef]lanCertificateState),
	}
}

func (m *LANManager) Recover(ctx context.Context) error {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	if !m.monitorStarted && m.config.monitorInterval > 0 {
		m.monitorStarted = true
		go m.monitorNetwork()
	}
	return m.reconcile(ctx, true)
}

func (m *LANManager) recoverRenewed(ctx context.Context, runID string, refs []RouteRef) {
	routes, err := m.config.store.Load()
	if err != nil || !slices.ContainsFunc(refs, func(ref RouteRef) bool {
		route, ok := routeByRef(routes, ref)
		return ok && renewableLANShare(route, runID)
	}) {
		return
	}
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	for _, ref := range refs {
		route, err := routeForRef(m.config.store, ref)
		if err == nil && renewableLANShare(route, runID) {
			_, _ = m.recoverRoute(ctx, route, true)
		}
	}
}

func renewableLANShare(route Route, runID string) bool {
	return route.RunID == runID && !route.LeaseExpiresAt.IsZero() && route.LANShare != nil &&
		(route.LANShare.State == LANShareActive || route.LANShare.State == LANShareSuspended)
}

func (m *LANManager) recoverRoute(ctx context.Context, route Route, renewed bool) (LANShareResult, error) {
	if err := m.ctx.Err(); err != nil {
		return LANShareResult{}, err
	}
	ref := route.Ref()
	registration := m.registration(ref)
	ready := registration != nil && route.LANShare.State == LANShareActive
	var err error
	switch {
	case route.EffectiveState() != RouteStateActive:
		err = errors.New("LAN sharing requires an active route")
	case RouteLeaseExpired(route, m.config.now()):
		err = errors.New("route owner lease expired")
	case !m.ownerVerified(route, ready || renewed):
		err = errors.New("route ownership could not be verified")
	case m.config.targetReachable == nil || !m.config.targetReachable(route):
		err = errors.New("route target is unreachable")
	}
	if err != nil {
		return LANShareResult{}, m.suspend(ref, err)
	}
	if ready {
		return m.resultFor(ref, registration.CurrentHostname()), nil
	}
	_ = m.withdraw(ref)
	m.withdrawInvalidNetwork(ctx)
	return m.activate(ctx, route, false)
}

func (m *LANManager) ownerVerified(route Route, leaseVerified bool) bool {
	if route.OwnerEnv == "wsl" || route.PID <= 0 {
		return leaseVerified
	}
	return m.config.routeOwnerVerified != nil && m.config.routeOwnerVerified(route)
}

func (m *LANManager) Create(ctx context.Context, ref RouteRef) (LANShareResult, error) {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	if err := m.ctx.Err(); err != nil {
		return LANShareResult{}, err
	}
	routes, err := m.config.store.Load()
	if err != nil {
		return LANShareResult{}, err
	}
	m.withdrawStale(routes)
	m.withdrawInvalidNetwork(ctx)
	route, err := routeForRef(m.config.store, ref)
	if err != nil {
		return LANShareResult{}, err
	}
	if route.EffectiveState() != RouteStateActive || RouteLeaseExpired(route, m.config.now()) {
		return LANShareResult{}, errors.New("LAN sharing requires an active route with a live lease")
	}
	if route.LANShare != nil && route.LANShare.State != LANShareRequested {
		if route.LANShare.State == LANShareRemoving {
			return LANShareResult{}, errors.New("LAN share is being removed")
		}
		return m.recoverRoute(ctx, route, false)
	}
	route, err = RequestLANShare(m.config.store, ref, m.config.now())
	if err != nil {
		return LANShareResult{}, err
	}
	return m.activate(ctx, route, true)
}

func (m *LANManager) activate(ctx context.Context, route Route, initial bool) (LANShareResult, error) {
	ref, requested := route.Ref(), route.LANShare.RequestedHostname
	m.mu.Lock()
	for _, registration := range m.registrations {
		if registration.RequestedHostname() == requested {
			m.mu.Unlock()
			return LANShareResult{}, m.activationFailed(ref, initial, fmt.Errorf("LAN hostname %s is already registered", requested))
		}
	}
	if err := m.ensureNetworkLocked(ctx); err != nil {
		m.mu.Unlock()
		return LANShareResult{}, m.activationFailed(ref, initial, err)
	}
	responder := m.responder
	m.pending[requested] = ref
	m.mu.Unlock()

	registerCtx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(m.ctx, cancel)
	registration, err := responder.Register(registerCtx, requested)
	stop()
	cancel()
	m.mu.Lock()
	delete(m.pending, requested)
	if err == nil {
		m.registrations[ref] = registration
	} else {
		maps.DeleteFunc(m.registrationRefs, func(_ lanmdns.RegistrationID, owner RouteRef) bool { return owner == ref })
	}
	m.mu.Unlock()
	if err != nil {
		return LANShareResult{}, m.activationFailed(ref, initial, err)
	}
	return m.resultFor(ref, registration.CurrentHostname()), nil
}

func (m *LANManager) activationFailed(ref RouteRef, initial bool, cause error) error {
	if initial {
		return errors.Join(cause, m.withdraw(ref), removeLANShareIfPresent(m.config.store, ref))
	}
	return m.suspend(ref, cause)
}

func (m *LANManager) suspend(ref RouteRef, cause error) error {
	withdrawErr := m.withdraw(ref)
	storeErr := SuspendLANShare(m.config.store, ref, cause.Error())
	if errors.Is(storeErr, ErrRouteRefMismatch) {
		storeErr = nil
	}
	return errors.Join(cause, withdrawErr, storeErr)
}

func (m *LANManager) registration(ref RouteRef) lanmdns.Registration {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.registrations[ref]
}

func (m *LANManager) Prepare(_ context.Context, change lanmdns.Change) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	ref, registered := m.registrationRefs[change.Registration]
	ok := registered
	if !ok && change.Previous == "" {
		ref, ok = m.pending[change.Requested]
	}
	if !ok {
		return fmt.Errorf("no LAN route owns mDNS registration %s", change.Registration)
	}
	route, err := routeForRef(m.config.store, ref)
	if err != nil {
		return err
	}
	if route.EffectiveState() != RouteStateActive || RouteLeaseExpired(route, m.config.now()) || route.LANShare == nil ||
		route.LANShare.State == LANShareRemoving || (registered && !activeLANShare(route, change.Previous)) ||
		(route.PID > 0 && route.OwnerEnv != "wsl" && !m.ownerVerified(route, false)) {
		return errors.New("LAN route cannot authorize mDNS registration")
	}
	iface := m.iface
	material, err := m.config.issueCertificate(change.Proposed, m.config.now())
	if err != nil {
		return err
	}
	if err := m.validateCertificateMaterial(material); err != nil {
		return err
	}
	var trust lanTrustRegistration
	if m.config.prepareTrust != nil {
		trust, err = m.config.prepareTrust(iface, change.Proposed, material)
		if err != nil {
			return err
		}
	}
	if err := m.validateCertificateMaterial(material); err != nil {
		if trust.token != "" {
			m.server.ClearLANTrust(trust.token)
		}
		return err
	}
	if err := m.server.RegisterLANRoute(ref, change.Proposed, material.certificate); err != nil {
		if trust.token != "" {
			m.server.ClearLANTrust(trust.token)
		}
		return err
	}
	if err := m.validateCertificateMaterial(material); err != nil {
		m.server.RemoveLANHostname(ref, change.Proposed)
		if trust.token != "" {
			m.server.ClearLANTrust(trust.token)
		}
		return err
	}
	activation := LANActivation{
		Hostname: change.Proposed, InterfaceIndex: iface.Index, InterfaceName: iface.Name,
		Address: iface.Prefix.Addr().String(), Prefix: iface.Prefix.String(),
	}
	if err := ActivateLANShare(m.config.store, ref, activation, m.config.now()); err != nil {
		m.server.RemoveLANHostname(ref, change.Proposed)
		if trust.token != "" {
			m.server.ClearLANTrust(trust.token)
		}
		return err
	}
	m.registrationRefs[change.Registration] = ref
	previousTrust := m.trust[ref]
	if trust.token != "" {
		m.trust[ref] = trust
	}
	if notAfter := lanCertificateNotAfter(material.certificate); !notAfter.IsZero() {
		m.certificates[ref] = lanCertificateState{
			hostname: change.Proposed, notAfter: notAfter,
			caFingerprint: material.caFingerprint,
		}
	}
	if previousTrust.token != "" && previousTrust.token != trust.token {
		m.server.ClearLANTrust(previousTrust.token)
	}
	if change.Previous != "" && change.Previous != change.Proposed {
		m.server.RemoveLANHostname(ref, change.Previous)
	}
	return nil
}

func (m *LANManager) Remove(_ context.Context, ref RouteRef) error {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	return errors.Join(m.withdraw(ref), removeLANShareIfPresent(m.config.store, ref))
}

func removeLANShareIfPresent(store Store, ref RouteRef) error {
	err := RemoveLANShare(store, ref)
	if errors.Is(err, ErrRouteRefMismatch) {
		return nil
	}
	return err
}

func (m *LANManager) withdraw(ref RouteRef) error {
	m.mu.Lock()
	registration := m.registrations[ref]
	trust := m.trust[ref]
	delete(m.trust, ref)
	delete(m.certificates, ref)
	if registration != nil {
		delete(m.registrations, ref)
		delete(m.registrationRefs, registration.ID())
	}
	var responder lanHostnameResponder
	var ingress lanIngress
	if len(m.registrations) == 0 {
		responder, ingress = m.responder, m.ingress
		m.responder, m.ingress = nil, nil
		m.iface = laninterface.Candidate{}
	}
	m.mu.Unlock()

	m.server.RemoveLANRoute(ref)
	if trust.token != "" {
		m.server.ClearLANTrust(trust.token)
	}
	var err error
	if registration != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		err = registration.Close(ctx)
	}
	if responder != nil {
		err = errors.Join(err, responder.Close())
	}
	if ingress != nil {
		err = errors.Join(err, ingress.Close())
	}
	return err
}

func (m *LANManager) Close() error {
	if m == nil {
		return nil
	}
	m.closeOnce.Do(func() {
		m.cancel()
		m.lifecycleMu.Lock()
		defer m.lifecycleMu.Unlock()
		for _, ref := range m.registeredRefs() {
			m.closeErr = errors.Join(m.closeErr, m.withdraw(ref))
			err := SetLANShareState(m.config.store, ref, LANShareSuspended)
			if !errors.Is(err, ErrRouteRefMismatch) {
				m.closeErr = errors.Join(m.closeErr, err)
			}
		}
	})
	return m.closeErr
}

func (m *LANManager) ensureNetworkLocked(ctx context.Context) error {
	if m.responder != nil && m.ingress != nil {
		return nil
	}
	iface, err := m.config.selectInterface(ctx)
	if err != nil {
		return err
	}
	if m.config.prepareFirewall != nil {
		if err := m.config.prepareFirewall(ctx); err != nil {
			return err
		}
	}
	address := iface.Prefix.Addr().String()
	ingress, err := m.config.startIngress(m.ctx, m.server, net.JoinHostPort(address, "80"), net.JoinHostPort(address, "443"))
	if err != nil {
		return err
	}
	responder, err := m.config.newResponder(context.WithoutCancel(m.ctx), lanmdns.Interface{Index: iface.Index, Name: iface.Name, Prefix: iface.Prefix}, m)
	if err != nil {
		_ = ingress.Close()
		return err
	}
	m.iface = iface
	m.ingress = ingress
	m.responder = responder
	return nil
}

func (m *LANManager) monitorNetwork() {
	ticker := time.NewTicker(m.config.monitorInterval)
	defer ticker.Stop()
	for {
		select {
		case <-m.ctx.Done():
			return
		case <-ticker.C:
			m.reconcileNetwork(m.ctx)
		}
	}
}

func (m *LANManager) reconcileNetwork(ctx context.Context) {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	_ = m.reconcile(ctx, false)
}

func (m *LANManager) reconcile(ctx context.Context, startup bool) error {
	if err := m.ctx.Err(); err != nil {
		return err
	}
	routes, err := m.config.store.Load()
	if err != nil {
		return err
	}
	m.withdrawStale(routes)
	if m.withdrawInvalidNetwork(ctx) {
		routes, err = m.config.store.Load()
		if err != nil {
			return err
		}
	}
	for _, route := range routes {
		if route.LANShare == nil {
			continue
		}
		switch route.LANShare.State {
		case LANShareRemoving:
			_ = removeLANShareIfPresent(m.config.store, route.Ref())
		case LANShareRequested:
			if startup && route.EffectiveState() == RouteStateActive && m.ownerVerified(route, false) {
				_, _ = m.recoverRoute(ctx, route, false)
			}
		case LANShareActive, LANShareSuspended:
			if m.registration(route.Ref()) == nil && (startup || (route.EffectiveState() == RouteStateActive && !RouteLeaseExpired(route, m.config.now()))) {
				_, _ = m.recoverRoute(ctx, route, false)
			}
		}
	}
	m.mu.Lock()
	active := len(m.registrations) > 0
	m.mu.Unlock()
	if active {
		m.rotateCertificates()
	}
	return nil
}

func (m *LANManager) registeredRefs() []RouteRef {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Collect(maps.Keys(m.registrations))
}

func (s *Server) reconcileRemovedLANShares() {
	if s.lanManager == nil {
		return
	}
	s.lanMu.RLock()
	refs := make([]RouteRef, 0, len(s.lanRoutes))
	for _, binding := range s.lanRoutes {
		refs = append(refs, binding.ref)
	}
	s.lanMu.RUnlock()
	if len(refs) == 0 {
		return
	}
	routes, err := s.store.Load()
	if err != nil {
		return
	}
	for _, ref := range refs {
		if _, found := routeByRef(routes, ref); !found {
			s.lanManager.reconcileRemoved()
			return
		}
	}
}

func (m *LANManager) reconcileRemoved() {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	if routes, err := m.config.store.Load(); err == nil {
		m.withdrawStale(routes)
	}
}

func (m *LANManager) withdrawStale(routes []Route) {
	for _, ref := range m.registeredRefs() {
		route, ok := routeByRef(routes, ref)
		if !ok || route.LANShare == nil || route.LANShare.State != LANShareActive {
			_ = m.withdraw(ref)
		} else if route.EffectiveState() != RouteStateActive {
			_ = m.suspend(ref, errors.New("LAN sharing requires an active route"))
		} else if RouteLeaseExpired(route, m.config.now()) {
			_ = m.suspend(ref, errors.New("route owner lease expired"))
		}
	}
}

func (m *LANManager) withdrawInvalidNetwork(ctx context.Context) bool {
	m.mu.Lock()
	iface, responder := m.iface, m.responder
	m.mu.Unlock()
	if responder == nil {
		return false
	}
	cause := responder.Err()
	if cause == nil {
		if m.config.networkStillValid == nil || m.config.networkStillValid(ctx, iface) {
			return false
		}
		cause = errors.New("selected LAN interface or address changed")
	}
	refs := m.registeredRefs()
	for _, ref := range refs {
		m.server.RemoveLANRoute(ref)
	}
	for _, ref := range refs {
		_ = m.suspend(ref, cause)
	}
	return true
}

func (m *LANManager) validateCertificateMaterial(material lanCertificateMaterial) error {
	if m.config.currentCAFingerprint == nil {
		return nil
	}
	if material.caFingerprint == "" {
		return errors.New("LAN certificate has no certificate authority identity")
	}
	current, err := m.config.currentCAFingerprint()
	if err != nil {
		return fmt.Errorf("load current LAN certificate authority: %w", err)
	}
	if current != material.caFingerprint {
		return errors.New("LAN certificate authority changed during issuance")
	}
	return nil
}

func (m *LANManager) rotateCertificates() {
	now := m.config.now()
	cutoff := now.Add(m.config.certificateRotateBefore)
	currentCAFingerprint := ""
	if m.config.currentCAFingerprint != nil {
		var err error
		currentCAFingerprint, err = m.config.currentCAFingerprint()
		if err != nil {
			return
		}
	}
	m.mu.Lock()
	candidates := make(map[RouteRef]lanCertificateState)
	for ref, state := range m.certificates {
		caChanged := currentCAFingerprint != "" && state.caFingerprint != currentCAFingerprint
		if caChanged || !state.notAfter.After(cutoff) {
			candidates[ref] = state
		}
	}
	iface := m.iface
	m.mu.Unlock()

	for ref, state := range candidates {
		if currentCAFingerprint != "" && state.caFingerprint != currentCAFingerprint {
			m.mu.Lock()
			staleTrust := lanTrustRegistration{}
			if current, ok := m.certificates[ref]; ok && current == state {
				staleTrust = m.trust[ref]
				delete(m.trust, ref)
			}
			m.mu.Unlock()
			if staleTrust.token != "" {
				m.server.ClearLANTrust(staleTrust.token)
			}
		}
		material, err := m.config.issueCertificate(state.hostname, now)
		if err != nil || m.validateCertificateMaterial(material) != nil {
			continue
		}
		caChanged := state.caFingerprint != material.caFingerprint
		var nextTrust lanTrustRegistration
		if caChanged && m.config.prepareTrust != nil {
			nextTrust, err = m.config.prepareTrust(iface, state.hostname, material)
			if err != nil {
				continue
			}
		}
		if !m.server.replaceLANCertificate(ref, state.hostname, material.certificate) {
			if nextTrust.token != "" {
				m.server.ClearLANTrust(nextTrust.token)
			}
			continue
		}
		if err := m.validateCertificateMaterial(material); err != nil {
			if nextTrust.token != "" {
				m.server.ClearLANTrust(nextTrust.token)
			}
			continue
		}
		notAfter := lanCertificateNotAfter(material.certificate)
		if notAfter.IsZero() {
			if nextTrust.token != "" {
				m.server.ClearLANTrust(nextTrust.token)
			}
			continue
		}
		m.mu.Lock()
		previousTrust := m.trust[ref]
		updated := false
		if current, ok := m.certificates[ref]; ok && current == state {
			m.certificates[ref] = lanCertificateState{
				hostname: state.hostname, notAfter: notAfter,
				caFingerprint: material.caFingerprint,
			}
			if nextTrust.token != "" {
				m.trust[ref] = nextTrust
			}
			updated = true
		}
		m.mu.Unlock()
		if !updated {
			if nextTrust.token != "" {
				m.server.ClearLANTrust(nextTrust.token)
			}
			continue
		}
		if nextTrust.token != "" && previousTrust.token != "" && previousTrust.token != nextTrust.token {
			m.server.ClearLANTrust(previousTrust.token)
		}
	}
}

func lanCertificateNotAfter(certificate tls.Certificate) time.Time {
	if certificate.Leaf != nil {
		return certificate.Leaf.NotAfter.UTC()
	}
	if len(certificate.Certificate) == 0 {
		return time.Time{}
	}
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		return time.Time{}
	}
	return leaf.NotAfter.UTC()
}

func (m *LANManager) resultFor(ref RouteRef, hostname string) LANShareResult {
	m.mu.Lock()
	address := m.iface.Prefix.Addr()
	trust := m.trust[ref]
	m.mu.Unlock()
	return LANShareResult{
		Hostname: hostname, URL: "https://" + stringsTrimFinalDot(hostname), Address: address,
		SetupURL: trust.setupURL, Fingerprint: trust.fingerprint,
	}
}

func (s *Server) handleLANShare(w http.ResponseWriter, request *http.Request) {
	if !s.authorized(request) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if s.lanManager == nil {
		http.Error(w, "LAN sharing is unavailable", http.StatusServiceUnavailable)
		return
	}
	var ref RouteRef
	if err := json.NewDecoder(io.LimitReader(request.Body, maxAdminBodyBytes)).Decode(&ref); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	switch request.Method {
	case http.MethodPost:
		result, err := s.lanManager.Create(request.Context(), ref)
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(result)
	case http.MethodDelete:
		if err := s.lanManager.Remove(request.Context(), ref); err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func routeForRef(store Store, ref RouteRef) (Route, error) {
	routes, err := store.Load()
	if err != nil {
		return Route{}, err
	}
	index := routeRefIndex(routes, ref)
	if index < 0 {
		return Route{}, ErrRouteRefMismatch
	}
	return routes[index], nil
}

func newLANTrustToken() (string, error) {
	value := make([]byte, 16)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(value), nil
}

func formatLANFingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	encoded := strings.ToUpper(hex.EncodeToString(sum[:]))
	parts := make([]string, 0, len(encoded)/2)
	for index := 0; index < len(encoded); index += 2 {
		parts = append(parts, encoded[index:index+2])
	}
	return strings.Join(parts, ":")
}

func stringsTrimFinalDot(value string) string {
	if len(value) > 0 && value[len(value)-1] == '.' {
		return value[:len(value)-1]
	}
	return value
}
