package runner

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestLazyWaitReadyLetsTasksFinishWithoutAServer(t *testing.T) {
	for _, test := range []struct {
		name string
		hint bool
		code int
	}{
		{name: "no-hint"},
		{name: "foreign-hint", hint: true},
		{name: "exit-code", hint: true, code: 37},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			var hint string
			if test.hint {
				foreign, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer foreign.Close()
				hint = "http://" + foreign.Addr().String() + "/"
			}
			var stdout bytes.Buffer
			cfg := Config{
				Command: []string{os.Args[0], "-test.run=^TestHelperProcess$", "--", "delayed-exit", hint, strconv.Itoa(test.code)},
				Env:     []string{"GOHERE_HELPER_PROCESS=1"}, Lazy: true, Stdout: &stdout,
				StartupTimeout: 20 * time.Millisecond, ReachabilityTimeout: 20 * time.Millisecond,
			}
			result, err := Start(ctx, cfg)
			if result != nil {
				result.Stop()
				t.Fatal("task became ready even though it did not own a listener")
			}
			if test.code == 0 {
				if !errors.Is(err, ErrProcessFinished) {
					t.Fatalf("err = %v, want natural completion", err)
				}
			} else {
				exit, ok := errors.AsType[*ProcessExitError](err)
				if !ok || exit.ExitCode() != test.code || !errors.Is(err, ErrProcessFailed) {
					t.Fatalf("err = %v, want failed task with exit code %d", err, test.code)
				}
			}
			if !strings.Contains(stdout.String(), "task finished") {
				t.Fatalf("output = %q, task should run to completion", stdout.String())
			}
		})
	}
}

func TestLazyWaitReadyCanVerifyALaterHint(t *testing.T) {
	foreign, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer foreign.Close()
	port, err := ChooseFreePort()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	result, err := Start(ctx, Config{
		Command: []string{os.Args[0], "-test.run=^TestHelperProcess$", "--", "delayed-listen", strconv.Itoa(port), "350ms"},
		Env: []string{
			"GOHERE_HELPER_PROCESS=1", "GOHERE_HELPER_ANNOUNCE=localhost",
			"GOHERE_HELPER_EARLY_URL=http://" + foreign.Addr().String() + "/",
		},
		Lazy: true, RequireDetectedPort: true, StartupTimeout: 50 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer result.Stop()
	if result.Host != "127.0.0.1" || result.Port != port {
		t.Fatalf("ready at %s:%d, want the owned listener on 127.0.0.1:%d", result.Host, result.Port, port)
	}
}

func TestLazyWaitReadyRejectsWrongFixedPort(t *testing.T) {
	other, err := ChooseFreePort()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 1200*time.Millisecond)
	defer cancel()
	result, err := Start(ctx, Config{
		Command: []string{os.Args[0], "-test.run=^TestHelperProcess$", "--", "delayed-listen", strconv.Itoa(other), "0s"},
		Env:     []string{"GOHERE_HELPER_PROCESS=1", "GOHERE_HELPER_ANNOUNCE=localhost"},
		Lazy:    true, ChosenPort: other - 1,
	})
	if result != nil {
		result.Stop()
		t.Fatalf("accepted wrong port: %d", result.Port)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
}

func TestLazyWaitReadyCleansUpChildren(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires Unix process groups and sh")
	}
	for _, cancelRun := range []bool{false, true} {
		t.Run(map[bool]string{false: "parent-exits", true: "cancel"}[cancelRun], func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			pidPath := filepath.Join(t.TempDir(), "child.pid")
			script := `sleep 30 & echo $! > "$1"`
			if cancelRun {
				script += `; wait`
			}
			result, err := Launch(ctx, Config{Command: []string{"sh", "-c", script, "sh", pidPath}, Lazy: true})
			if err != nil {
				t.Fatal(err)
			}
			defer result.Stop()
			var child int
			for child == 0 && ctx.Err() == nil {
				data, _ := os.ReadFile(pidPath)
				child, _ = strconv.Atoi(strings.TrimSpace(string(data)))
				time.Sleep(10 * time.Millisecond)
			}
			if child == 0 {
				t.Fatal("child PID not written")
			}
			want := ErrProcessFinished
			if cancelRun {
				cancel()
				want = context.Canceled
			}
			if err := result.WaitReady(); !errors.Is(err, want) {
				t.Fatalf("err = %v, want %v", err, want)
			}
			deadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) && processAliveForTest(child) {
				time.Sleep(20 * time.Millisecond)
			}
			if processAliveForTest(child) {
				t.Fatalf("child %d still alive after task finished", child)
			}
		})
	}
}
