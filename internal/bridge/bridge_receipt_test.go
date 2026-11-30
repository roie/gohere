package bridge

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

type requestProbeClient struct {
	destination string
	wrongToken  bool
}

func (c requestProbeClient) ProbeTarget(ctx context.Context, target string) (bool, error) {
	parsed, err := url.Parse(target)
	if err != nil {
		return false, err
	}
	if c.destination != "" {
		destination, err := url.Parse(c.destination)
		if err != nil {
			return false, err
		}
		parsed.Host = destination.Host
	}
	if c.wrongToken {
		parsed.RawQuery = "token=wrong"
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodHead, parsed.String(), nil)
	if err != nil {
		return false, err
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		return false, err
	}
	response.Body.Close()
	return true, nil
}

func TestProbeBridgeRequiresIntendedProbeReceipt(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusNotFound} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			unrelated := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(status) }))
			defer unrelated.Close()
			reachable, _, err := ProbeBridge(t.Context(), requestProbeClient{destination: unrelated.URL}, "127.0.0.1")
			if err != nil {
				t.Fatal(err)
			}
			if reachable {
				t.Fatalf("accepted unrelated responder status=%d", status)
			}
		})
	}
	for _, wrongToken := range []bool{false, true} {
		name := "genuine"
		if wrongToken {
			name = "wrong-token"
		}
		t.Run(name, func(t *testing.T) {
			reachable, _, err := ProbeBridge(t.Context(), requestProbeClient{wrongToken: wrongToken}, "127.0.0.1")
			if err != nil {
				t.Fatal(err)
			}
			if reachable == wrongToken {
				t.Fatalf("reachable=%v wrongToken=%v", reachable, wrongToken)
			}
		})
	}
}
