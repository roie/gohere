package app

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const nondumpableHelperEnv = "GOHERE_APP_NONDUMPABLE_HELPER"

func init() {
	if os.Getenv(nondumpableHelperEnv) != "1" {
		return
	}
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		os.Exit(3)
	}
	time.Sleep(time.Minute)
	os.Exit(0)
}

func TestRouterProcessInspectsNondumpableRouter(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	stable := filepath.Join(t.TempDir(), "bin", "gohere")
	if err := os.MkdirAll(filepath.Dir(stable), 0o700); err != nil {
		t.Fatal(err)
	}
	copyExecutable(t, self, stable)

	for _, tt := range []struct {
		name string
		args []string
		want processState
	}{
		{"router", []string{"service", "run"}, processMatched},
		{"other command", []string{"service", "stop"}, processMismatched},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cmd := exec.Command(stable, tt.args...)
			cmd.Env = append(os.Environ(), nondumpableHelperEnv+"=1")
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
			})
			waitForUnreadableExecutable(t, cmd.Process.Pid)

			process := openRouterProcess(cmd.Process.Pid)
			defer process.Close()
			if state, err := process.Inspect(stable); state != tt.want {
				t.Fatalf("Inspect = %v, %v; want %v", state, err, tt.want)
			}
		})
	}
}

func TestNondumpableRouterState(t *testing.T) {
	const stable = "/home/a/.gohere/bin/gohere"
	const router = stable + "\x00service\x00run\x00"
	const owned = "Name:\tgohere\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n"
	for _, tt := range []struct {
		name    string
		status  string
		cmdline string
		want    processState
	}{
		{"router", owned, router, processMatched},
		{"other command", owned, stable + "\x00service\x00stop\x00", processMismatched},
		{"extra argument", owned, router + "--verbose\x00", processMismatched},
		{"path prefix", owned, stable + "-old\x00service\x00run\x00", processMismatched},
		{"missing terminator", owned, stable + "\x00service\x00run", processMismatched},
		{"empty cmdline", owned, "", processMismatched},
		{"foreign real uid", "Uid:\t0\t1000\t1000\t1000\n", router, processUnknown},
		{"foreign effective uid", "Uid:\t1000\t0\t1000\t1000\n", router, processUnknown},
		{"missing uid", "Name:\tgohere\n", router, processUnknown},
		{"truncated uid", "Uid:\t1000\t1000\n", router, processUnknown},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := nondumpableRouterState(tt.status, tt.cmdline, stable, 1000); got != tt.want {
				t.Fatalf("state = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestInspectUnreadableExecutableKeepsPermissionError(t *testing.T) {
	notPermission := errors.New("readlink failed")
	if state, err := inspectUnreadableExecutable(os.Getpid(), "/nonexistent", notPermission); state != processUnknown || err != notPermission {
		t.Fatalf("non-permission error = %v, %v; want unknown with original error", state, err)
	}
	if state, err := inspectUnreadableExecutable(0, "/nonexistent", os.ErrPermission); state != processUnknown || !errors.Is(err, os.ErrPermission) {
		t.Fatalf("unreadable status = %v, %v; want unknown keeping permission error", state, err)
	}
}

func waitForUnreadableExecutable(t *testing.T, pid int) {
	t.Helper()
	link := filepath.Join("/proc", strconv.Itoa(pid), "exe")
	for range 100 {
		if _, err := os.Readlink(link); errors.Is(err, os.ErrPermission) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Skip("process executable stays readable; kernel does not restrict non-dumpable processes")
}
