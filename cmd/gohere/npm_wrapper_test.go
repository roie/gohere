//go:build !windows

package main

import (
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"
	"testing"
	"time"
)

const wrapperHelperEnv = "GOHERE_NPM_WRAPPER_HELPER"

func init() {
	dir := os.Getenv(wrapperHelperEnv)
	if dir == "" {
		return
	}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGTERM, syscall.SIGHUP)
	if err := os.WriteFile(filepath.Join(dir, "pid"), []byte(strconv.Itoa(os.Getpid())), 0o600); err != nil {
		os.Exit(2)
	}
	select {
	case received := <-signals:
		_ = os.WriteFile(filepath.Join(dir, "signal"), []byte(received.String()), 0o600)
		os.Exit(7)
	case <-time.After(time.Minute):
		os.Exit(2)
	}
}

func TestNPMWrapperForwardsTerminationSignals(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGHUP} {
		t.Run(sig.String(), func(t *testing.T) {
			wrapper, dir := installNPMWrapper(t)
			cmd := exec.Command(node, wrapper)
			cmd.Env = append(os.Environ(), wrapperHelperEnv+"="+dir)
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = cmd.Process.Kill() })
			helper := waitForHelperPID(t, dir)
			helperExited := false
			t.Cleanup(func() {
				if !helperExited {
					_ = syscall.Kill(helper, syscall.SIGKILL)
				}
			})

			if err := cmd.Process.Signal(sig); err != nil {
				t.Fatal(err)
			}
			err := cmd.Wait()
			if exit, ok := errors.AsType[*exec.ExitError](err); !ok || exit.ExitCode() != 7 {
				t.Fatalf("wrapper exit = %v, want the binary's exit code 7", err)
			}
			helperExited = true
			got, err := os.ReadFile(filepath.Join(dir, "signal"))
			if err != nil || string(got) != sig.String() {
				t.Fatalf("binary received %q (%v), want %q", got, err, sig)
			}
		})
	}
}

func installNPMWrapper(t *testing.T) (string, string) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	source, err := os.ReadFile(filepath.Join("..", "..", "npm", "gohere.js"))
	if err != nil {
		t.Fatal(err)
	}
	arch := map[string]string{"amd64": "x64", "arm64": "arm64"}[runtime.GOARCH]
	if arch == "" {
		t.Skipf("npm package has no %s binary", runtime.GOARCH)
	}
	root := t.TempDir()
	vendor := filepath.Join(root, "vendor", runtime.GOOS+"-"+arch)
	for _, dir := range []string{filepath.Join(root, "bin"), vendor} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(self, filepath.Join(vendor, "gohere")); err != nil {
		t.Fatal(err)
	}
	wrapper := filepath.Join(root, "bin", "gohere.js")
	if err := os.WriteFile(wrapper, source, 0o755); err != nil {
		t.Fatal(err)
	}
	return wrapper, root
}

func waitForHelperPID(t *testing.T, dir string) int {
	t.Helper()
	for range 200 {
		if data, err := os.ReadFile(filepath.Join(dir, "pid")); err == nil {
			if pid, err := strconv.Atoi(string(data)); err == nil {
				return pid
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("wrapped binary did not start")
	return 0
}
