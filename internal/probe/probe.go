package probe

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sync/errgroup"
)

const (
	StatusReady   = "ready"
	StatusDead    = "dead"
	StatusUnknown = "unknown"

	DefaultTimeout = 500 * time.Millisecond
)

func Batch(ctx context.Context, count int, check func(context.Context, int) error) error {
	group, work := errgroup.WithContext(ctx)
	var next atomic.Int64
	for range min(count, 8) {
		group.Go(func() error {
			for work.Err() == nil {
				i := int(next.Add(1)) - 1
				if i >= count {
					break
				}
				if err := check(work, i); err != nil {
					return err
				}
			}
			return nil
		})
	}
	if err := group.Wait(); err != nil {
		return err
	}
	return ctx.Err()
}

func TargetStatus(target string) string {
	return Status(context.Background(), target)
}

func Status(ctx context.Context, target string) string {
	resp, err := head(ctx, target, DefaultTimeout)
	if err != nil {
		if IsDefinitiveConnectionFailure(err) {
			return StatusDead
		}
		return StatusUnknown
	}
	if resp != nil && resp.Body != nil {
		resp.Body.Close()
	}
	return StatusReady
}

func Head(target string, timeout time.Duration) (*http.Response, error) {
	return head(context.Background(), target, timeout)
}

func head(ctx context.Context, target string, timeout time.Duration) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, target, nil)
	if err != nil {
		return nil, err
	}
	transport := &http.Transport{
		DialContext: (&net.Dialer{Timeout: timeout}).DialContext,
	}
	client := http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		transport.CloseIdleConnections()
		return nil, err
	}
	if resp == nil || resp.Body == nil {
		transport.CloseIdleConnections()
		return resp, nil
	}
	resp.Body = transportClosingBody{ReadCloser: resp.Body, transport: transport}
	return resp, nil
}

type transportClosingBody struct {
	io.ReadCloser
	transport *http.Transport
}

func (b transportClosingBody) Close() error {
	err := b.ReadCloser.Close()
	b.transport.CloseIdleConnections()
	return err
}

func IsDefinitiveConnectionFailure(err error) bool {
	if errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.Errno(10061)) {
		return true
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "connection refused") ||
		strings.Contains(message, "actively refused")
}
