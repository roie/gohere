package router

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/roie/gohere/internal/project"
)

var (
	ErrReservationConflict = errors.New("route reservation conflict")
	ErrRouteRefMismatch    = errors.New("route identity does not match")
)

type ReservationRequest struct {
	RunID  string             `json:"runId"`
	TTL    time.Duration      `json:"-"`
	Routes []RouteReservation `json:"routes"`
}

type RouteReservation struct {
	LaunchID        string    `json:"launchId,omitempty"`
	DesiredHost     string    `json:"desiredHost"`
	Service         string    `json:"service,omitempty"`
	PreferredScheme string    `json:"preferredScheme,omitempty"`
	URLPath         string    `json:"urlPath,omitempty"`
	Target          string    `json:"target"`
	CWD             string    `json:"cwd"`
	ProjectRoot     string    `json:"projectRoot,omitempty"`
	ProjectName     string    `json:"projectName,omitempty"`
	Source          string    `json:"source,omitempty"`
	OwnerCWD        string    `json:"ownerCwd,omitempty"`
	OwnerEnv        string    `json:"ownerEnv,omitempty"`
	OwnerInstance   string    `json:"ownerInstance,omitempty"`
	Distro          string    `json:"distro,omitempty"`
	LinuxUser       string    `json:"linuxUser,omitempty"`
	ListenTarget    string    `json:"listenTarget,omitempty"`
	PID             int       `json:"pid,omitempty"`
	Mode            string    `json:"mode,omitempty"`
	ShareMode       string    `json:"shareMode,omitempty"`
	ProcessIdentity string    `json:"processIdentity,omitempty"`
	RunnerID        string    `json:"runnerId,omitempty"`
	Reuse           *RouteRef `json:"reuse,omitempty"`
}

type RouteProcess struct {
	Ref             RouteRef `json:"ref"`
	PID             int      `json:"pid"`
	ProcessIdentity string   `json:"processIdentity"`
	Target          string   `json:"target,omitempty"`
}

type RouteActivationRequest struct {
	Refs      []RouteRef     `json:"refs"`
	Processes []RouteProcess `json:"processes"`
}

type ReservationResult struct {
	RunID  string          `json:"runId"`
	Routes []ReservedRoute `json:"routes"`
}

type ReservedRoute struct {
	Route  Route `json:"route"`
	Reused bool  `json:"reused"`
}

type routeSchemeConflictError struct {
	Host            string
	ExistingScheme  string
	RequestedScheme string
}

func (e *routeSchemeConflictError) Error() string {
	return fmt.Sprintf(
		"route %s already uses scheme %s; stop it before requesting %s",
		e.Host, e.ExistingScheme, e.RequestedScheme,
	)
}

func (r ReservationResult) PendingRefs() []RouteRef {
	refs := make([]RouteRef, 0, len(r.Routes))
	for _, reserved := range r.Routes {
		if !reserved.Reused && reserved.Route.EffectiveState() == RouteStatePending {
			refs = append(refs, reserved.Route.Ref())
		}
	}
	return refs
}

func (r Route) Ref() RouteRef {
	return RouteRef{ID: r.ID, Generation: r.Generation}
}

func schemeConflictForRoute(route Route, candidate RouteReservation) error {
	if route.PreferredScheme == candidate.PreferredScheme {
		return nil
	}
	return &routeSchemeConflictError{
		Host:            route.Host,
		ExistingScheme:  route.PreferredScheme,
		RequestedScheme: candidate.PreferredScheme,
	}
}

func (r Route) LogicalHost() string {
	if r.RequestedHost != "" {
		return r.RequestedHost
	}
	return r.Host
}

func reservationConflict(routes []Route, candidate RouteReservation) error {
	for _, route := range routes {
		if route.LogicalHost() != candidate.DesiredHost || !sameOwnerCWD(route, Route{CWD: candidate.CWD, OwnerCWD: candidate.OwnerCWD}) {
			continue
		}
		if reservationOwnerMatches(route, candidate) {
			if err := schemeConflictForRoute(route, candidate); err != nil {
				return err
			}
		}
		if candidate.Reuse == nil && (candidate.LaunchID != "" || route.LaunchID != "") {
			return fmt.Errorf("%w: %s is already in use; stop it before starting another command", ErrReservationConflict, route.Host)
		}
	}
	return nil
}

func ReserveRoutes(store Store, request ReservationRequest, now time.Time) (ReservationResult, error) {
	if store == nil {
		return ReservationResult{}, errors.New("route store is required")
	}
	if strings.TrimSpace(request.RunID) == "" {
		return ReservationResult{}, errors.New("run ID is required")
	}
	if request.TTL <= 0 {
		return ReservationResult{}, errors.New("reservation TTL must be positive")
	}
	if len(request.Routes) == 0 {
		return ReservationResult{}, errors.New("at least one route is required")
	}

	result := ReservationResult{RunID: request.RunID}
	err := UpdateStore(store, func(stored []Route) ([]Route, error) {
		routes := removeExpiredRoutes(stored, now)
		candidates := make([]RouteReservation, len(request.Routes))
		for i, raw := range request.Routes {
			candidate, err := validateReservation(raw)
			if err != nil {
				return nil, err
			}
			candidates[i] = candidate
		}
		if err := enforceSingleWSLOwner(routes, candidates); err != nil {
			return nil, err
		}

		reused := make([]*Route, len(candidates))
		logicalRoutes := append([]Route(nil), routes...)
		for i, candidate := range candidates {
			if candidate.Reuse != nil {
				existing, ok := routeByRef(routes, *candidate.Reuse)
				if !ok || existing.EffectiveState() != RouteStateActive || !reservationOwnerMatches(existing, candidate) {
					return nil, ErrRouteRefMismatch
				}
				if err := schemeConflictForRoute(existing, candidate); err != nil {
					return nil, err
				}
				if existing.LogicalHost() != candidate.DesiredHost || existing.LaunchID == "" || existing.LaunchID != candidate.LaunchID ||
					existing.Target != candidate.Target || existing.OwnerInstance != candidate.OwnerInstance || existing.OwnerEnv != candidate.OwnerEnv {
					return nil, fmt.Errorf("%w: cannot verify the same launch for %s; stop it before retrying", ErrReservationConflict, existing.Host)
				}
				if candidate.ShareMode == "lan" && existing.LANShare == nil {
					existing.LANShare = requestedLANShare(candidate.ShareMode, existing.Host, now)
					routes[routeRefIndex(routes, existing.Ref())] = existing
				}
				existingCopy := existing
				reused[i] = &existingCopy
			}
			if err := reservationConflict(logicalRoutes, candidate); err != nil {
				return nil, err
			}
			logicalRoutes = append(logicalRoutes, Route{
				Host:            candidate.DesiredHost,
				LaunchID:        candidate.LaunchID,
				PreferredScheme: candidate.PreferredScheme,
				CWD:             candidate.CWD,
				OwnerCWD:        candidate.OwnerCWD,
				ProjectRoot:     candidate.ProjectRoot,
				ProjectName:     candidate.ProjectName,
			})
		}

		occupiedHosts := make(map[string]string, len(routes)+len(candidates))
		occupiedTargets := make(map[string]bool, len(routes)+len(candidates))
		for _, route := range routes {
			occupiedHosts[route.Host] = "\x00occupied"
			target := route.Target
			if route.EffectiveState() == RouteStatePending {
				target = route.PendingTarget
			}
			if key, err := reservationTargetKey(target); err == nil && key != "" {
				occupiedTargets[key] = true
			}
		}
		for i, candidate := range candidates {
			if reused[i] != nil {
				continue
			}
			targetKey, err := reservationTargetKey(candidate.Target)
			if err != nil {
				return nil, err
			}
			if occupiedTargets[targetKey] {
				return nil, fmt.Errorf("%w: target %s is already reserved", ErrReservationConflict, candidate.Target)
			}
			occupiedTargets[targetKey] = true
		}

		reserved := make([]ReservedRoute, 0, len(candidates))
		for i, candidate := range candidates {
			if reused[i] != nil {
				reserved = append(reserved, ReservedRoute{Route: *reused[i], Reused: true})
				continue
			}
			finalHost := project.ResolveHostnameConflict(candidate.DesiredHost, candidate.CWD, occupiedHosts)
			id, err := newRouteID()
			if err != nil {
				return nil, err
			}
			ownerCWD := candidate.OwnerCWD
			if ownerCWD == "" {
				ownerCWD = candidate.CWD
			}
			route := Route{
				ID:                   id,
				Generation:           1,
				RunID:                request.RunID,
				LaunchID:             candidate.LaunchID,
				State:                RouteStatePending,
				LANShare:             requestedLANShare(candidate.ShareMode, finalHost, now),
				Service:              candidate.Service,
				PreferredScheme:      candidate.PreferredScheme,
				URLPath:              candidate.URLPath,
				PendingTarget:        candidate.Target,
				ReservationExpiresAt: now.Add(request.TTL),
				Host:                 finalHost,
				CWD:                  candidate.CWD,
				Name:                 strings.TrimSuffix(finalHost, ".localhost"),
				ProjectRoot:          candidate.ProjectRoot,
				ProjectName:          candidate.ProjectName,
				Source:               candidate.Source,
				OwnerCWD:             ownerCWD,
				OwnerEnv:             candidate.OwnerEnv,
				OwnerInstance:        candidate.OwnerInstance,
				Distro:               candidate.Distro,
				LinuxUser:            candidate.LinuxUser,
				RunnerID:             candidate.RunnerID,
				ListenTarget:         candidate.ListenTarget,
				PID:                  candidate.PID,
				Mode:                 candidate.Mode,
				ProcessIdentity:      candidate.ProcessIdentity,
				StartedAt:            now,
			}
			if finalHost != candidate.DesiredHost {
				route.RequestedHost = candidate.DesiredHost
			}
			if route.RunnerID == "" {
				route.RunnerID = request.RunID
			}
			routes = append(routes, route)
			occupiedHosts[finalHost] = "\x00occupied"
			reserved = append(reserved, ReservedRoute{Route: route})
		}
		result.Routes = reserved
		sortRoutes(routes)
		return routes, nil
	})
	if err != nil {
		return ReservationResult{}, err
	}
	return result, nil
}

func enforceSingleWSLOwner(routes []Route, candidates []RouteReservation) error {
	owner := ""
	for _, candidate := range candidates {
		if candidate.OwnerEnv != "wsl" || candidate.OwnerInstance == "" {
			continue
		}
		if owner != "" && owner != candidate.OwnerInstance {
			return fmt.Errorf("%w: another WSL owner (%s) is already using the Windows gohere authority", ErrReservationConflict, owner)
		}
		owner = candidate.OwnerInstance
	}
	if owner == "" {
		return nil
	}
	for _, route := range routes {
		if route.OwnerEnv == "wsl" && route.OwnerInstance != "" && route.OwnerInstance != owner {
			return fmt.Errorf("%w: another WSL owner (%s) is already using the Windows gohere authority", ErrReservationConflict, route.OwnerInstance)
		}
	}
	return nil
}

func ActivateRoutes(store Store, runID string, refs []RouteRef, processes []RouteProcess, now time.Time, leaseTTL time.Duration) ([]Route, error) {
	if leaseTTL <= 0 {
		return nil, errors.New("lease TTL must be positive")
	}
	var activated []Route
	err := UpdateStore(store, func(routes []Route) ([]Route, error) {
		indexes, err := completeRunIndexes(routes, runID, refs, RouteStatePending, now)
		if err != nil {
			return nil, err
		}
		byRef := make(map[RouteRef]RouteProcess, len(processes))
		for _, process := range processes {
			if process.PID <= 0 || strings.TrimSpace(process.ProcessIdentity) == "" {
				return nil, errors.New("activation requires a positive PID and process identity")
			}
			if _, duplicate := byRef[process.Ref]; duplicate {
				return nil, ErrRouteRefMismatch
			}
			found := false
			for _, index := range indexes {
				if routes[index].Ref() == process.Ref {
					found = true
					break
				}
			}
			if !found {
				return nil, ErrRouteRefMismatch
			}
			byRef[process.Ref] = process
		}
		targets, err := activationTargets(routes, indexes, byRef)
		if err != nil {
			return nil, err
		}
		activated = make([]Route, len(indexes))
		for i, index := range indexes {
			route := routes[index]
			if process, ok := byRef[route.Ref()]; ok {
				route.PID = process.PID
				route.ProcessIdentity = process.ProcessIdentity
			}
			if route.ListenTarget == route.PendingTarget {
				route.ListenTarget = targets[i]
			}
			route.State = RouteStateActive
			route.Target = targets[i]
			route.PendingTarget = ""
			route.ReservationExpiresAt = time.Time{}
			route.LeaseExpiresAt = now.Add(leaseTTL)
			routes[index] = route
			activated[i] = route
		}
		sortRoutes(routes)
		return routes, nil
	})
	return activated, err
}

func activationTargets(routes []Route, indexes []int, processes map[RouteRef]RouteProcess) ([]string, error) {
	targets := make([]string, len(indexes))
	retargeted := false
	for i, index := range indexes {
		targets[i] = routes[index].PendingTarget
		if process := processes[routes[index].Ref()]; process.Target != "" && process.Target != targets[i] {
			if err := validateLoopbackRetarget(targets[i], process.Target); err != nil {
				return nil, err
			}
			targets[i] = process.Target
			retargeted = true
		}
	}
	if !retargeted {
		return targets, nil
	}
	inSet := make(map[int]bool, len(indexes))
	for _, index := range indexes {
		inSet[index] = true
	}
	occupied := make(map[string]bool, len(routes))
	for i, route := range routes {
		if inSet[i] {
			continue
		}
		target := route.Target
		if route.EffectiveState() == RouteStatePending {
			target = route.PendingTarget
		}
		if key, err := reservationTargetKey(target); err == nil && key != "" {
			occupied[key] = true
		}
	}
	for _, target := range targets {
		key, err := reservationTargetKey(target)
		if err != nil {
			return nil, err
		}
		if occupied[key] {
			return nil, fmt.Errorf("%w: target %s is already reserved", ErrReservationConflict, target)
		}
		occupied[key] = true
	}
	return targets, nil
}

func validateLoopbackRetarget(reserved, target string) error {
	from, err := url.Parse(reserved)
	if err != nil {
		return err
	}
	other := map[string]string{"127.0.0.1": "::1", "::1": "127.0.0.1"}[from.Hostname()]
	expected := *from
	expected.Host = net.JoinHostPort(other, from.Port())
	if other == "" || from.Port() == "" || target != expected.String() {
		return fmt.Errorf("activation target %s must be the IPv4 or IPv6 loopback form of %s", target, reserved)
	}
	return nil
}

func ReleaseRoutes(store Store, runID string, refs []RouteRef) error {
	return UpdateStore(store, func(routes []Route) ([]Route, error) {
		indexes, err := completeRunIndexes(routes, runID, refs, "", time.Time{})
		if err != nil {
			return nil, err
		}
		remove := make(map[int]bool, len(indexes))
		for _, index := range indexes {
			remove[index] = true
		}
		next := make([]Route, 0, len(routes)-len(remove))
		for i, route := range routes {
			if !remove[i] {
				next = append(next, route)
			}
		}
		return next, nil
	})
}

func RenewRoutes(store Store, runID string, refs []RouteRef, now time.Time, ttl time.Duration) error {
	if ttl <= 0 {
		return errors.New("route TTL must be positive")
	}
	return UpdateStore(store, func(routes []Route) ([]Route, error) {
		if strings.TrimSpace(runID) == "" || len(refs) == 0 {
			return nil, ErrRouteRefMismatch
		}
		indexes := make([]int, 0, len(refs))
		seen := make(map[RouteRef]bool, len(refs))
		for _, ref := range refs {
			if seen[ref] {
				return nil, ErrRouteRefMismatch
			}
			seen[ref] = true
			index := routeRefIndex(routes, ref)
			if index < 0 || routes[index].RunID != runID {
				return nil, ErrRouteRefMismatch
			}
			if routes[index].EffectiveState() == RouteStatePending && RouteReservationExpired(routes[index], now) {
				return nil, ErrRouteRefMismatch
			}
			indexes = append(indexes, index)
		}
		for _, index := range indexes {
			if routes[index].EffectiveState() == RouteStatePending {
				routes[index].ReservationExpiresAt = now.Add(ttl)
			} else {
				if share := routes[index].LANShare; share != nil && share.State == LANShareActive && RouteLeaseExpired(routes[index], now) {
					routes[index].LANShare = suspendedLANShare(share, "route owner lease expired")
				}
				routes[index].LeaseExpiresAt = now.Add(ttl)
			}
		}
		return routes, nil
	})
}

func DeleteRouteRef(store Store, ref RouteRef) error {
	return UpdateStore(store, func(routes []Route) ([]Route, error) {
		index := routeRefIndex(routes, ref)
		if index < 0 {
			return nil, ErrRouteRefMismatch
		}
		return append(routes[:index], routes[index+1:]...), nil
	})
}

func RouteReservationExpired(route Route, now time.Time) bool {
	return route.EffectiveState() == RouteStatePending && !route.ReservationExpiresAt.IsZero() && !route.ReservationExpiresAt.After(now)
}

func removeExpiredRoutes(routes []Route, now time.Time) []Route {
	result := make([]Route, 0, len(routes))
	for _, route := range routes {
		expiredActiveLease := route.EffectiveState() == RouteStateActive && !route.LeaseExpiresAt.IsZero() && RouteLeaseExpired(route, now)
		if RouteReservationExpired(route, now) || expiredActiveLease {
			continue
		}
		result = append(result, route)
	}
	return result
}

func validateReservation(candidate RouteReservation) (RouteReservation, error) {
	host, err := normalizeRouteHost(candidate.DesiredHost)
	if err != nil {
		return RouteReservation{}, err
	}
	candidate.DesiredHost = host
	if strings.TrimSpace(candidate.CWD) == "" {
		return RouteReservation{}, errors.New("route CWD is required")
	}
	if _, err := reservationTargetKey(candidate.Target); err != nil {
		return RouteReservation{}, err
	}
	if !validPreferredScheme(candidate.PreferredScheme) {
		return RouteReservation{}, errors.New("preferred scheme must be http or https")
	}
	if candidate.ShareMode != "" && candidate.ShareMode != "lan" {
		return RouteReservation{}, fmt.Errorf("unsupported share mode %q", candidate.ShareMode)
	}
	return candidate, nil
}

func reservationTargetKey(target string) (string, error) {
	parsed, err := url.Parse(target)
	if err != nil {
		return "", err
	}
	if err := validateRouteTarget(parsed); err != nil {
		return "", err
	}
	host, port := parsed.Hostname(), parsed.Port()
	if ip := net.ParseIP(host); ip != nil {
		host = ip.String()
	}
	if number, err := strconv.Atoi(port); err == nil {
		port = strconv.Itoa(number)
	}
	return strings.ToLower(net.JoinHostPort(host, port)), nil
}

func reservationOwnerMatches(route Route, candidate RouteReservation) bool {
	if !sameOwnerCWD(route, Route{CWD: candidate.CWD, OwnerCWD: candidate.OwnerCWD}) {
		return false
	}
	if candidate.ProjectRoot != "" && route.ProjectRoot != candidate.ProjectRoot {
		return false
	}
	if candidate.ProjectName != "" && route.ProjectName != candidate.ProjectName {
		return false
	}
	return true
}

func routeByRef(routes []Route, ref RouteRef) (Route, bool) {
	index := routeRefIndex(routes, ref)
	if index < 0 {
		return Route{}, false
	}
	return routes[index], true
}

func routeRefIndex(routes []Route, ref RouteRef) int {
	if ref.ID == "" || ref.Generation == 0 {
		return -1
	}
	for i := range routes {
		if routes[i].ID == ref.ID && routes[i].Generation == ref.Generation {
			return i
		}
	}
	return -1
}

func completeRunIndexes(routes []Route, runID string, refs []RouteRef, requiredState RouteState, now time.Time) ([]int, error) {
	indexes, err := matchingRunIndexes(routes, runID, refs, requiredState, now)
	if err != nil {
		return nil, err
	}
	expected := 0
	for _, route := range routes {
		if route.RunID == runID && (requiredState == "" || route.EffectiveState() == requiredState) {
			expected++
		}
	}
	if expected != len(indexes) {
		return nil, ErrRouteRefMismatch
	}
	return indexes, nil
}

func matchingRunIndexes(routes []Route, runID string, refs []RouteRef, requiredState RouteState, now time.Time) ([]int, error) {
	if runID == "" || len(refs) == 0 {
		return nil, ErrRouteRefMismatch
	}
	indexes := make([]int, len(refs))
	seen := make(map[int]bool, len(refs))
	for i, ref := range refs {
		index := routeRefIndex(routes, ref)
		if index < 0 || seen[index] || routes[index].RunID != runID {
			return nil, ErrRouteRefMismatch
		}
		state := routes[index].EffectiveState()
		if requiredState != "" && state != requiredState {
			return nil, ErrRouteRefMismatch
		}
		if state == RouteStatePending && !now.IsZero() && !routes[index].ReservationExpiresAt.IsZero() && !routes[index].ReservationExpiresAt.After(now) {
			return nil, ErrRouteRefMismatch
		}
		seen[index] = true
		indexes[i] = index
	}
	return indexes, nil
}

func newRouteID() (string, error) {
	data := make([]byte, 16)
	if _, err := rand.Read(data); err != nil {
		return "", fmt.Errorf("generate route ID: %w", err)
	}
	return hex.EncodeToString(data), nil
}
