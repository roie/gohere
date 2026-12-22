package app

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/roie/gohere/internal/lifecycle"
	"github.com/roie/gohere/internal/router"
)

func TestLaunchDoesNotProbeUnrelatedRoutes(t *testing.T) {
	client := &recordingAdminClient{
		routes:    []router.Route{{Host: "other.localhost", Target: "http://127.0.0.1:49001"}},
		statusErr: errors.New("unexpected full status query"),
	}
	item := plannedProcessItem(t, t.TempDir(), 0)
	if _, ok, err := plannedReusableRoute(t.Context(), client, item.plan); err != nil || ok {
		t.Errorf("single: reuse=%t err=%v", ok, err)
	}
	item.plan.ManagedPort = false
	if err := runPlannedGroup(t.Context(), false, []multiRunItem{item}, client, io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "controllable port") {
		t.Errorf("group: %v", err)
	}
	if err := ensureSingleActiveWSLOwner(t.Context(), client, wslRunIdentity{OwnerInstance: "owner"}); err != nil {
		t.Errorf("WSL: %v", err)
	}
	if client.probeCalls != 0 {
		t.Errorf("probed unrelated routes %d times", client.probeCalls)
	}
}

type deadlineProbe struct{ routeStatusesUnsupportedClient }

func (deadlineProbe) ProbeTarget(ctx context.Context, target string) (bool, error) {
	deadline, ok := ctx.Deadline()
	if target == "" || !ok || time.Until(deadline) > time.Second {
		return false, errors.New("invalid probe")
	}
	return true, nil
}

func TestLegacyStatusFallbackSkipsPendingAndBoundsEachProbe(t *testing.T) {
	client := deadlineProbe{routeStatusesUnsupportedClient{routes: []router.Route{{State: router.RouteStatePending}, {Target: "http://127.0.0.1:3000"}}}}
	statuses, err := adminRouteStatuses(t.Context(), client)
	if err != nil || len(statuses) != 2 || statuses[0].Status != lifecycle.RouteStatusStarting || statuses[1].Status != lifecycle.RouteStatusReady {
		t.Fatalf("statuses=%v, err=%v", statuses, err)
	}
}

func TestAdminRouteStatusesHonorsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := adminRouteStatuses(ctx, &recordingAdminClient{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled status: %v", err)
	}
}
