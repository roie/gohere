package runner

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"time"
)

var errNoListener = errors.New("no listener owner found")

var findListenerPIDs = listenerPIDs

func OwnsListener(ctx context.Context, target string, root int) bool {
	u, err := url.Parse(target)
	if err != nil {
		return false
	}
	endpoint, err := netip.ParseAddrPort(u.Host)
	if err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, listenerConfirmTimeout)
	defer cancel()
	owned, err := listenerOwned(ctx, endpoint.Addr().String(), int(endpoint.Port()), root)
	return err == nil && owned
}

func listenerOwned(ctx context.Context, host string, port, root int) (bool, error) {
	if root <= 0 || port <= 0 || net.ParseIP(host) == nil {
		return false, errors.New("listener ownership requires a process and an IP endpoint")
	}
	owners, err := findListenerPIDs(ctx, host, port)
	if err != nil {
		return false, err
	}
	if len(owners) == 0 {
		return false, errNoListener
	}
	parents, err := processParents(ctx)
	if err != nil {
		return false, err
	}
	return listenerDescendsFrom(owners, parents, root)
}

func listenerDescendsFrom(owners []int, parents map[int]int, root int) (bool, error) {
	for _, pid := range owners {
		seen := make(map[int]bool)
		for pid != root {
			if pid == 0 || pid == os.Getpid() {
				return false, nil
			}
			parent, ok := parents[pid]
			if !ok || seen[pid] {
				return false, fmt.Errorf("ancestry unavailable for PID %d", pid)
			}
			seen[pid] = true
			pid = parent
		}
	}
	return true, nil
}

func (r *Result) listenerHosts() []string {
	switch r.config.ListenHost {
	case "", "localhost", "127.0.0.1":
		return []string{"127.0.0.1", "::1"}
	}
	return []string{r.config.ListenHost}
}

var errForeignListener = errors.New("listener belongs to another process")

var listenerConfirmTimeout = 5 * time.Second

func (r *Result) ownedListenerHost(ctx context.Context, port int) (string, error) {
	var foreign error
	for _, host := range r.listenerHosts() {
		endpoint := net.JoinHostPort(host, strconv.Itoa(port))
		owned, err := listenerOwned(ctx, host, port, r.PID())
		switch {
		case err == nil && owned:
			if listenerAccepts(host, port) {
				return host, nil
			}
		case err == nil:
			if foreign == nil {
				foreign = fmt.Errorf("listener at %s belongs to another process; refusing to publish route: %w", endpoint, errForeignListener)
			}
		case !errors.Is(err, errNoListener):
			return "", fmt.Errorf("could not establish listener ownership at %s; refusing to publish route: %w", endpoint, err)
		}
	}
	if foreign != nil {
		return "", foreign
	}
	return "", errNoListener
}

func listenerAccepts(host string, port int) bool {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), 200*time.Millisecond)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

func (r *Result) reachable(port int) bool {
	for _, host := range r.listenerHosts() {
		if PortReachable(host, port) {
			return true
		}
	}
	return false
}

func (r *Result) confirmListener(port int) error {
	ctx, cancel := context.WithTimeout(r.ctx, listenerConfirmTimeout)
	defer cancel()
	var foreign error
	for {
		select {
		case <-r.done:
			return r.startupError()
		default:
		}
		host, err := r.ownedListenerHost(ctx, port)
		if err == nil {
			select {
			case <-r.done:
				return r.startupError()
			default:
			}
			r.Host = host
			r.Port = port
			return nil
		}
		if errors.Is(err, errForeignListener) {
			foreign = err
		} else if !errors.Is(err, errNoListener) {
			if foreign != nil && ctx.Err() != nil {
				return foreign
			}
			return err
		}
		select {
		case <-ctx.Done():
			if foreign != nil {
				return foreign
			}
			return fmt.Errorf("could not establish listener ownership on port %d; refusing to publish route: %w", port, ctx.Err())
		case <-r.done:
			return r.startupError()
		case <-time.After(100 * time.Millisecond):
		}
	}
}
