package runner

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/roie/gohere/internal/project"
)

func TestChooseFreePortReturnsFreePort(t *testing.T) {
	port, err := ChooseFreePort()
	if err != nil {
		t.Fatal(err)
	}
	if port <= 0 || port > 65535 {
		t.Fatalf("port = %d", port)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		t.Fatalf("chosen port should be available: %v", err)
	}
	ln.Close()
}

func TestChooseFreePortForHostReturnsFreePortOnRequestedHost(t *testing.T) {
	port, err := ChooseFreePortForHost("0.0.0.0")
	if err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp", "0.0.0.0:"+strconv.Itoa(port))
	if err != nil {
		t.Fatalf("port %d should be free on 0.0.0.0: %v", port, err)
	}
	ln.Close()
}

func TestListenerPortRejectsNonTCPListener(t *testing.T) {
	_, err := listenerPort(nonTCPListener{})
	if err == nil {
		t.Fatal("expected non-TCP listener error")
	}
	if !strings.Contains(err.Error(), "not TCP") {
		t.Fatalf("error = %q, want not TCP", err.Error())
	}
}

func TestChildEnvSetsHiddenPortAndHost(t *testing.T) {
	env := ChildEnv([]string{"PATH=/bin", "PORT=3000"}, 49231)

	assertEnv(t, env, "PATH", "/bin")
	assertEnv(t, env, "PORT", "49231")
	assertEnv(t, env, "HOST", "127.0.0.1")
	assertEnv(t, env, "NUXT_PORT", "49231")
	assertEnv(t, env, "NUXT_HOST", "127.0.0.1")
}

func TestChildEnvForHostSetsCustomHost(t *testing.T) {
	env := ChildEnvForHost([]string{"PATH=/bin", "HOST=127.0.0.1"}, 49231, "0.0.0.0")

	assertEnv(t, env, "PATH", "/bin")
	assertEnv(t, env, "PORT", "49231")
	assertEnv(t, env, "HOST", "0.0.0.0")
	assertEnv(t, env, "NUXT_PORT", "49231")
	assertEnv(t, env, "NUXT_HOST", "0.0.0.0")
}

func TestChildEnvKeepsAstroServersInForegroundUnlessUserChose(t *testing.T) {
	env := ChildEnv([]string{"PATH=/bin"}, 49231)
	assertEnv(t, env, "ASTRO_DEV_BACKGROUND", "0")
	assertEnv(t, env, "ASTRO_PREVIEW_BACKGROUND", "0")

	env = ChildEnv([]string{"ASTRO_DEV_BACKGROUND=1", "ASTRO_PREVIEW_BACKGROUND=1"}, 49231)
	assertEnv(t, env, "ASTRO_DEV_BACKGROUND", "1")
	assertEnv(t, env, "ASTRO_PREVIEW_BACKGROUND", "1")
}

func TestPortFlagConflictDetection(t *testing.T) {
	tests := []struct {
		command string
		want    bool
	}{
		{"vite --port 5173", true},
		{"vite --port=5173", true},
		{"next dev -p 3001", true},
		{"next dev -p3002", true},
		{"custom -profile dev", false},
		{"vite --host 0.0.0.0", true},
		{"astro dev --hostname 127.0.0.1", true},
		{"vite", false},
	}

	for _, tt := range tests {
		t.Run(tt.command, func(t *testing.T) {
			if got := HasExplicitPortOrHostFlag(tt.command); got != tt.want {
				t.Fatalf("HasExplicitPortOrHostFlag(%q) = %v, want %v", tt.command, got, tt.want)
			}
		})
	}
}

func TestExplicitPort(t *testing.T) {
	for _, test := range []struct {
		command string
		port    int
		ok      bool
	}{
		{"vite --port 5173", 5173, true},
		{"vite --port=4173", 4173, true},
		{"next dev -p 3001", 3001, true},
		{"next dev -p3002", 3002, true},
		{"vite", 0, false},
		{"vite --port nope", 0, false},
		{"pnpm generate --port 1234 && astro dev", 0, false},
		{"pnpm generate --port 1234 && astro dev --port 4321", 4321, true},
	} {
		port, ok := ExplicitPort(test.command)
		if port != test.port || ok != test.ok {
			t.Fatalf("ExplicitPort(%q) = %d/%v, want %d/%v", test.command, port, ok, test.port, test.ok)
		}
	}
}

func TestInjectPortArgs(t *testing.T) {
	tests := []struct {
		name     string
		command  string
		portFlag string
		want     []string
	}{
		{"vite", "vite --clearScreen false", "", []string{"--", "--host", "127.0.0.1", "--port", "49231", "--strictPort"}},
		{"vite project root", "vite ./web", "", []string{"--", "--host", "127.0.0.1", "--port", "49231", "--strictPort"}},
		{"next start", "next start", "", []string{"--", "-p", "49231"}},
		{"wrangler pages", "wrangler pages dev dist", "", []string{"--", "--port", "49231"}},
		{"svelte kit", "svelte-kit dev", "", []string{"--", "--host", "127.0.0.1", "--port", "49231", "--strictPort"}},
		{"svelte sync then vite", "svelte-kit sync && vite dev", "", []string{"--", "--host", "127.0.0.1", "--port", "49231", "--strictPort"}},
		{"multiple preparation steps", "pnpm lint && pnpm generate && env NODE_ENV=development astro dev", "", []string{"--", "--host", "127.0.0.1", "--port", "49231", "--strictPort"}},
		{"direct quoted argument", `astro dev --root "my site"`, "", []string{"--", "--host", "127.0.0.1", "--port", "49231", "--strictPort"}},
		{"variable port", "vite --port $PORT", "", []string{"--", "--host", "127.0.0.1"}},
		{"vp prefix is not vp", "vproxy dev", "", nil},
		{"svelte mention is not executable", "echo svelte-kit", "", nil},
		{"astro", "astro dev", "", []string{"--", "--host", "127.0.0.1", "--port", "49231", "--strictPort"}},
		{"astro explicit host", "astro dev --host 127.0.0.1", "", []string{"--", "--port", "49231", "--strictPort"}},
		{"astro after generation", "pnpm generate && astro dev", "", []string{"--", "--host", "127.0.0.1", "--port", "49231", "--strictPort"}},
		{"preparation flags", "pnpm generate --host localhost --port 1234 && astro dev", "", []string{"--", "--host", "127.0.0.1", "--port", "49231", "--strictPort"}},
		{"chained explicit port", "pnpm generate && astro dev --port 4321", "", []string{"--", "--host", "127.0.0.1"}},
		{"quoted separator", `echo "setup && astro dev"`, "", nil},
		{"vite explicit hostname", "vite --hostname=localhost", "", []string{"--", "--port", "49231", "--strictPort"}},
		{"vp like", "vp dev", "", []string{"--", "--host", "127.0.0.1", "--port", "49231", "--strictPort"}},
		{"next", "next dev", "", []string{"--", "-p", "49231"}},
		{"nuxt", "nuxt dev", "", []string{"--", "--host", "127.0.0.1", "--port", "49231"}},
		{"wrangler", "wrangler dev", "", []string{"--", "--port", "49231"}},
		{"angular", "ng serve", "", []string{"--", "--host", "127.0.0.1", "--port", "49231"}},
		{"webpack", "webpack serve", "", []string{"--", "--host", "127.0.0.1", "--port", "49231"}},
		{"webpack cli", "webpack-cli serve", "", []string{"--", "--host", "127.0.0.1", "--port", "49231"}},
		{"webpack dev server", "webpack-dev-server", "", []string{"--", "--host", "127.0.0.1", "--port", "49231"}},
		{"parcel", "parcel src/index.html", "", []string{"--", "--host", "127.0.0.1", "--port", "49231"}},
		{"parcel serve", "parcel serve src/index.html", "", []string{"--", "--host", "127.0.0.1", "--port", "49231"}},
		{"vue cli", "vue-cli-service serve", "", []string{"--", "--host", "127.0.0.1", "--port", "49231"}},
		{"rsbuild", "rsbuild", "", []string{"--", "--host", "127.0.0.1", "--port", "49231", "--strict-port"}},
		{"rsbuild options", "rsbuild --config rsbuild.dev.ts", "", []string{"--", "--host", "127.0.0.1", "--port", "49231", "--strict-port"}},
		{"rsbuild dev", "rsbuild dev", "", []string{"--", "--host", "127.0.0.1", "--port", "49231", "--strict-port"}},
		{"rsbuild preview", "rsbuild preview", "", []string{"--", "--host", "127.0.0.1", "--port", "49231", "--strict-port"}},
		{"rspack", "rspack dev", "", []string{"--", "--host", "127.0.0.1", "--port", "49231"}},
		{"rspack serve", "rspack serve", "", []string{"--", "--host", "127.0.0.1", "--port", "49231"}},
		{"rspack alias", "rspack s", "", []string{"--", "--host", "127.0.0.1", "--port", "49231"}},
		{"rspack preview", "rspack preview", "", []string{"--", "--host", "127.0.0.1", "--port", "49231"}},
		{"env and binary path", "env NODE_ENV=development ./node_modules/.bin/ng serve", "", []string{"--", "--host", "127.0.0.1", "--port", "49231"}},
		{"angular build", "ng build", "", nil},
		{"webpack build", "webpack --mode production", "", nil},
		{"parcel build", "parcel build src/index.html", "", nil},
		{"parcel watch", "parcel watch src/index.html", "", nil},
		{"vue build", "vue-cli-service build", "", nil},
		{"rsbuild build", "rsbuild build", "", nil},
		{"rsbuild inspect", "rsbuild inspect", "", nil},
		{"rspack build", "rspack build", "", nil},
		{"explicit flag wins", "vite --port 3000", "", []string{"--", "--host", "127.0.0.1"}},
		{"both explicit", "astro dev --host=localhost --port=4321", "", nil},
		{"next explicit port", "next dev -p 3000", "", nil},
		{"escape hatch", "custom dev", "--listen", []string{"--", "--listen", "49231"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := InjectPortArgs(tt.command, 49231, tt.portFlag)
			if !sameStrings(got, tt.want) {
				t.Fatalf("InjectPortArgs() = %#v, want %#v", got, tt.want)
			}
		})
	}
}

func TestNonServerCommandsDoNotReceiveServerFlags(t *testing.T) {
	for _, command := range []string{
		"vite build", "tsc -b && vite build", "vite build --port 5000", "vite optimize",
		"svelte-kit sync", "astro build", "astro check", "vp build", "vp test",
		"next build", "nuxt generate", "wrangler deploy",
	} {
		if got := InjectPortArgs(command, 49231, ""); len(got) != 0 {
			t.Errorf("%q received %q", command, got)
		}
		if got := InjectBrowserArgs(command, nil); len(got) != 0 {
			t.Errorf("%q received %q", command, got)
		}
	}
}

func TestUnsupportedShellScripts(t *testing.T) {
	for _, command := range []string{
		"echo hi | svelte-kit dev", "echo hi | svelte-kit dev --port 4321",
		"astro dev | tee log", "pnpm generate && astro dev | tee log",
		"pnpm generate || astro dev", "pnpm generate; astro dev", "pnpm generate & astro dev",
		"astro dev > log", "astro dev < input", "astro dev # comment",
		"(pnpm generate && astro dev)", "astro dev $(echo --port 4321)", "astro dev `echo --port 4321`",
		"pnpm generate\nastro dev", "pnpm generate\rastro dev", "astro dev \\\n--port 4321",
		`astro dev && echo "done"`, `echo "setup && astro dev"`, `echo 'setup' && astro dev`,
		"&& astro dev", "pnpm generate && && astro dev", "astro dev &&",
	} {
		t.Run(command, func(t *testing.T) {
			if got := InjectPortArgs(command, 49231, ""); got != nil {
				t.Fatalf("unsupported shell script received flags: %#v", got)
			}
			args := []string{"--", "--port", "49231"}
			if got := InjectBrowserArgs(command, args); !sameStrings(got, args) {
				t.Fatalf("unsupported shell script received browser flags: %#v", got)
			}
			if port, ok := ExplicitPort(command); ok {
				t.Fatalf("unsupported shell script inferred port %d", port)
			}
		})
	}
}

func TestInjectPortArgsForHostAddsHostWhenOnlyPortIsExplicit(t *testing.T) {
	got := InjectPortArgsForHost("vite --port 3000", 49231, "", "0.0.0.0")
	want := []string{"--", "--host", "0.0.0.0"}
	if !sameStrings(got, want) {
		t.Fatalf("InjectPortArgsForHost() = %#v, want %#v", got, want)
	}

	got = InjectPortArgsForHost("vite --port 3000 --host 127.0.0.1", 49231, "", "0.0.0.0")
	if got != nil {
		t.Fatalf("explicit host should still win, got %#v", got)
	}
}

func TestAdaptersRespectExplicitFlags(t *testing.T) {
	for _, command := range []string{"vite", "svelte-kit dev", "astro dev", "vp dev", "nuxt dev", "ng serve", "webpack serve", "webpack-cli serve", "webpack-dev-server", "parcel src/index.html", "vue-cli-service serve", "rsbuild dev", "rspack dev"} {
		t.Run(command, func(t *testing.T) {
			for _, flag := range []string{" --port 3000", " --port=3000"} {
				want := []string{"--", "--host", "127.0.0.1"}
				if got := InjectPortArgs(command+flag, 49231, ""); !sameStrings(got, want) {
					t.Fatalf("explicit port should preserve host injection, got %#v, want %#v", got, want)
				}
				if got := InjectPortArgs(command+flag+" --host=localhost", 49231, ""); got != nil {
					t.Fatalf("both explicit flags should be preserved, got %#v", got)
				}
			}
			wantPort := []string{"--", "--port", "49231"}
			if command == "vite" || command == "svelte-kit dev" || command == "astro dev" || command == "vp dev" {
				wantPort = append(wantPort, "--strictPort")
			} else if strings.HasPrefix(command, "rsbuild") {
				wantPort = append(wantPort, "--strict-port")
			}
			for _, flag := range []string{" --host localhost", " --host=localhost"} {
				if got := InjectPortArgs(command+flag, 49231, ""); !sameStrings(got, wantPort) {
					t.Fatalf("explicit host should preserve port injection, got %#v, want %#v", got, wantPort)
				}
			}
			got := InjectPortArgsForHost(command+" --port 3000", 49231, "", "0.0.0.0")
			want := []string{"--", "--host", "0.0.0.0"}
			if !sameStrings(got, want) {
				t.Fatalf("custom host with explicit port = %#v, want %#v", got, want)
			}
		})
	}
}

func TestInjectPortArgsForHost(t *testing.T) {
	got := InjectPortArgsForHost("vite --clearScreen false", 49231, "", "0.0.0.0")
	want := []string{"--", "--host", "0.0.0.0", "--port", "49231", "--strictPort"}
	if !sameStrings(got, want) {
		t.Fatalf("InjectPortArgsForHost() = %#v, want %#v", got, want)
	}
}

func TestInjectPortArgsDetectsEnvPrefixedTool(t *testing.T) {
	got := InjectPortArgsForHost("NODE_ENV=production vite --clearScreen false", 49231, "", "127.0.0.1")
	want := []string{"--", "--host", "127.0.0.1", "--port", "49231", "--strictPort"}
	if !sameStrings(got, want) {
		t.Fatalf("InjectPortArgsForHost() = %#v, want %#v", got, want)
	}
}

func TestBuildScriptCommand(t *testing.T) {
	tests := []struct {
		pm   project.PackageManager
		want []string
	}{
		{project.PackageManagerNPM, []string{"npm", "run", "dev", "--", "--port", "49231"}},
		{project.PackageManagerPNPM, []string{"pnpm", "run", "dev", "--port", "49231"}},
		{project.PackageManagerYarn, []string{"yarn", "dev", "--port", "49231"}},
		{project.PackageManagerBun, []string{"bun", "run", "dev", "--port", "49231"}},
	}

	for _, tt := range tests {
		t.Run(string(tt.pm), func(t *testing.T) {
			got := BuildScriptCommand(tt.pm, "dev", []string{"--", "--port", "49231"})
			if !sameStrings(got, tt.want) {
				t.Fatalf("BuildScriptCommand() = %#v, want %#v", got, tt.want)
			}
		})
	}
}

func TestDetectPortFromOutput(t *testing.T) {
	tests := []struct {
		line string
		want int
		ok   bool
	}{
		{"Local: http://localhost:5173/", 5173, true},
		{"ready on http://127.0.0.1:49231", 49231, true},
		{"listening at http://0.0.0.0:8080", 8080, true},
		{"Serving HTTP on ::1 port 8000 (http://[::1]:8000/) ...", 8000, true},
		{"Serving HTTP on :: port 8001 (http://[::]:8001/) ...", 8001, true},
		{"listening at http://[::2]:8080", 0, false},
		{"listening at http://[fe80::1]:8080", 0, false},
		{"no url here", 0, false},
	}

	for _, tt := range tests {
		t.Run(tt.line, func(t *testing.T) {
			got, ok := DetectPortFromOutput(tt.line)
			if got != tt.want || ok != tt.ok {
				t.Fatalf("DetectPortFromOutput() = %d, %v; want %d, %v", got, ok, tt.want, tt.ok)
			}
		})
	}
}

func TestLaunchSeparatesProcessStartFromReadiness(t *testing.T) {
	result, err := Launch(context.Background(), Config{
		Command: []string{os.Args[0], "-test.run=TestHelperProcess", "--", "print-port-sleep"},
		Env:     []string{"GOHERE_HELPER_PROCESS=1"}, StartupTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer result.Stop()
	if result.Port != 0 {
		t.Fatalf("port before readiness = %d, want 0", result.Port)
	}
	if err := result.WaitReady(); err != nil {
		t.Fatal(err)
	}
	if result.Port <= 0 {
		t.Fatalf("ready port = %d, want a bound port", result.Port)
	}
}

func TestRunStreamsOutputAndDetectsPort(t *testing.T) {
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	cfg := Config{
		Command:        []string{os.Args[0], "-test.run=TestHelperProcess", "--", "print-port"},
		Env:            []string{"GOHERE_HELPER_PROCESS=1"},
		Stdout:         &stdout,
		Stderr:         &stderr,
		StartupTimeout: 2 * time.Second,
	}

	result, err := Start(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}

	if result.Port <= 0 {
		t.Fatalf("detected port = %d, want a bound port", result.Port)
	}
	if err := result.Wait(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout.String(), "http://127.0.0.1:"+strconv.Itoa(result.Port)) {
		t.Fatalf("stdout was not streamed: %q", stdout.String())
	}
	if !strings.Contains(stderr.String(), "diagnostic line") {
		t.Fatalf("stderr was not streamed: %q", stderr.String())
	}
}

func TestStartDoesNotDuplicateFullEnvironment(t *testing.T) {
	t.Setenv("GOHERE_DUP_ENV", "parent")
	env := ChildEnv(os.Environ(), 49231)
	env = append(env, "GOHERE_HELPER_PROCESS=1")
	port, err := ChooseFreePort()
	if err != nil {
		t.Fatal(err)
	}
	env = append(env, "GOHERE_HELPER_LISTEN_PORT="+strconv.Itoa(port))
	var stdout bytes.Buffer

	result, err := Start(context.Background(), Config{
		Command:        []string{os.Args[0], "-test.run=TestHelperProcess", "--", "print-env-count", "GOHERE_DUP_ENV"},
		Env:            env,
		ChosenPort:     port,
		Stdout:         &stdout,
		Stderr:         &bytes.Buffer{},
		StartupTimeout: 50 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := result.Stop(); err != nil {
		t.Fatal(err)
	}

	if firstNonEmptyLine(stdout.String()) != "1" {
		t.Fatalf("GOHERE_DUP_ENV count = %q, want 1", stdout.String())
	}
}

func TestWaitTreatsContextCancelAsCleanShutdown(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	result, err := Start(ctx, Config{
		Command:        []string{os.Args[0], "-test.run=TestHelperProcess", "--", "print-port-sleep"},
		Env:            []string{"GOHERE_HELPER_PROCESS=1"},
		Stdout:         &bytes.Buffer{},
		Stderr:         &bytes.Buffer{},
		StartupTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}

	cancel()
	if err := result.Wait(); err != nil {
		t.Fatalf("Wait after context cancel = %v, want nil", err)
	}
}

func TestStopTerminatesChildProcessTree(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("covered by process tree command selection on Windows")
	}
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh is required for process tree test")
	}
	dir := t.TempDir()
	childPIDPath := filepath.Join(dir, "child.pid")
	script := `sleep 30 & echo $! > "$1"; exec "$2" -test.run=TestHelperProcess -- print-port-sleep`
	result, err := Start(context.Background(), Config{
		Command:        []string{"sh", "-c", script, "sh", childPIDPath, os.Args[0]},
		Env:            append(os.Environ(), "GOHERE_HELPER_PROCESS=1"),
		Stdout:         &bytes.Buffer{},
		Stderr:         &bytes.Buffer{},
		StartupTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(childPIDPath)
	if err != nil {
		result.Stop()
		t.Fatal(err)
	}
	childPID, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		result.Stop()
		t.Fatal(err)
	}

	if err := result.Stop(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if !processAliveForTest(childPID) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("child process %d is still alive after Stop", childPID)
}

func TestRunFallsBackToChosenPortWhenReachable(t *testing.T) {
	port, err := ChooseFreePort()
	if err != nil {
		t.Fatal(err)
	}

	cfg := Config{
		Command:        []string{os.Args[0], "-test.run=TestHelperProcess", "--", "delayed-listen", strconv.Itoa(port), "0s"},
		Env:            []string{"GOHERE_HELPER_PROCESS=1"},
		ChosenPort:     port,
		Stdout:         &bytes.Buffer{},
		Stderr:         &bytes.Buffer{},
		StartupTimeout: 10 * time.Millisecond,
	}

	result, err := Start(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer result.Stop()

	if result.Port != port {
		t.Fatalf("fallback port = %d, want %d", result.Port, port)
	}
}

func TestRunWaitsForSlowChosenPortWhenNoURLIsPrinted(t *testing.T) {
	port, err := ChooseFreePort()
	if err != nil {
		t.Fatal(err)
	}

	cfg := Config{
		Command:        []string{os.Args[0], "-test.run=TestHelperProcess", "--", "delayed-listen", strconv.Itoa(port), "150ms"},
		Env:            []string{"GOHERE_HELPER_PROCESS=1"},
		ChosenPort:     port,
		Stdout:         &bytes.Buffer{},
		Stderr:         &bytes.Buffer{},
		StartupTimeout: 10 * time.Millisecond,
	}

	result, err := Start(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer result.Stop()

	if result.Port != port {
		t.Fatalf("fallback port = %d, want %d", result.Port, port)
	}
}

func TestRunPublishesSilentChosenPortBeforeStartupTimeout(t *testing.T) {
	port, err := ChooseFreePort()
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		Command:        []string{os.Args[0], "-test.run=TestHelperProcess", "--", "delayed-listen", strconv.Itoa(port), "0s"},
		Env:            []string{"GOHERE_HELPER_PROCESS=1"},
		ChosenPort:     port,
		Stdout:         &bytes.Buffer{},
		Stderr:         &bytes.Buffer{},
		StartupTimeout: 10 * time.Second,
	}
	started := time.Now()
	result, err := Start(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer result.Stop()
	if result.Port != port || time.Since(started) > 5*time.Second {
		t.Fatalf("port = %d after %v, want %d well before the startup timeout", result.Port, time.Since(started), port)
	}
}

func TestStartRunsCommandInConfiguredDir(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{
		Command:        []string{os.Args[0], "-test.run=TestHelperProcess", "--", "print-cwd-port"},
		Dir:            dir,
		Env:            []string{"GOHERE_HELPER_PROCESS=1"},
		Stdout:         &bytes.Buffer{},
		Stderr:         &bytes.Buffer{},
		StartupTimeout: 2 * time.Second,
	}

	result, err := Start(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := result.Stop(); err != nil {
		t.Fatal(err)
	}

	got := firstNonEmptyLine(cfg.Stdout.(*bytes.Buffer).String())
	canonicalGot, err := filepath.EvalSymlinks(got)
	if err != nil {
		t.Fatal(err)
	}
	canonicalWant, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	if canonicalGot != canonicalWant {
		t.Fatalf("child cwd = %q, want %q", got, dir)
	}
}

func TestPortReachableUsesHEADWithoutGET(t *testing.T) {
	methods := make(chan string, 1)
	server := &http.Server{Addr: "127.0.0.1:0", Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		methods <- r.Method
		if r.Method == http.MethodGet {
			t.Fatal("PortReachable should not use GET")
		}
		w.WriteHeader(http.StatusNoContent)
	})}
	ln, err := net.Listen("tcp", server.Addr)
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	go server.Serve(ln)
	defer server.Close()

	if !PortReachable("127.0.0.1", port) {
		t.Fatal("expected port to be reachable")
	}
	select {
	case method := <-methods:
		if method != http.MethodHead {
			t.Fatalf("method = %q, want HEAD", method)
		}
	case <-time.After(time.Second):
		t.Fatal("server did not receive probe")
	}
}

func TestPortReachableClosesIdleProbeConnection(t *testing.T) {
	closed := make(chan struct{}, 1)
	server := &http.Server{
		Addr: "127.0.0.1:0",
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		}),
		ConnState: func(conn net.Conn, state http.ConnState) {
			if state == http.StateClosed {
				select {
				case closed <- struct{}{}:
				default:
				}
			}
		},
	}
	ln, err := net.Listen("tcp", server.Addr)
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	go server.Serve(ln)
	defer server.Close()

	if !PortReachable("127.0.0.1", port) {
		t.Fatal("expected port to be reachable")
	}
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("probe connection was not closed")
	}
}

func TestRunCanRequireDetectedPort(t *testing.T) {
	server := &http.Server{Addr: "127.0.0.1:0"}
	ln, err := net.Listen("tcp", server.Addr)
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	go server.Serve(ln)
	defer server.Close()

	cfg := Config{
		Command:             []string{os.Args[0], "-test.run=TestHelperProcess", "--", "sleep"},
		Env:                 []string{"GOHERE_HELPER_PROCESS=1"},
		ChosenPort:          port,
		RequireDetectedPort: true,
		Stdout:              &bytes.Buffer{},
		Stderr:              &bytes.Buffer{},
		StartupTimeout:      10 * time.Millisecond,
	}

	if _, err := Start(context.Background(), cfg); err == nil {
		t.Fatal("expected no detected port error")
	}
}

func TestStreamAndScanHandlesLongLines(t *testing.T) {
	line := strings.Repeat("x", 70*1024) + " http://localhost:5173"
	detected := make(chan int, 1)
	var out bytes.Buffer
	streamAndScan(strings.NewReader(line+"\n"), &out, func(port int) { detected <- port })

	if !strings.Contains(out.String(), "http://localhost:5173") {
		t.Fatal("long line was not copied to output")
	}
	select {
	case port := <-detected:
		if port != 5173 {
			t.Fatalf("port = %d, want 5173", port)
		}
	default:
		t.Fatal("port was not detected from long line")
	}
}

func TestDetectPortFromOutputDoesNotMatchPortInsideWord(t *testing.T) {
	if port, ok := DetectPortFromOutput("http://localhost:3000abc"); ok {
		t.Fatalf("detected port = %d, want no match", port)
	}
}

func TestStartReturnsFinishedWhenProcessExitsZeroBeforeURL(t *testing.T) {
	var stdout bytes.Buffer
	cfg := Config{
		Command:        []string{os.Args[0], "-test.run=TestHelperProcess", "--", "finish-zero"},
		Env:            []string{"GOHERE_HELPER_PROCESS=1"},
		Stdout:         &stdout,
		Stderr:         &bytes.Buffer{},
		StartupTimeout: 5 * time.Second,
	}

	_, err := Start(context.Background(), cfg)
	if !errors.Is(err, ErrProcessFinished) {
		t.Fatalf("error = %v, want ErrProcessFinished", err)
	}
	if !strings.Contains(stdout.String(), "finished ok") {
		t.Fatalf("stdout was not streamed: %q", stdout.String())
	}
}

func TestStartReturnsFailedWhenProcessExitsNonZeroBeforeURL(t *testing.T) {
	cfg := Config{
		Command:        []string{os.Args[0], "-test.run=TestHelperProcess", "--", "finish-one"},
		Env:            []string{"GOHERE_HELPER_PROCESS=1"},
		Stdout:         &bytes.Buffer{},
		Stderr:         &bytes.Buffer{},
		StartupTimeout: 5 * time.Second,
	}

	_, err := Start(context.Background(), cfg)
	if !errors.Is(err, ErrProcessFailed) {
		t.Fatalf("error = %v, want ErrProcessFailed", err)
	}
}

func TestHelperProcess(t *testing.T) {
	if os.Getenv("GOHERE_HELPER_PROCESS") != "1" {
		return
	}

	args := os.Args
	for len(args) > 0 && args[0] != "--" {
		args = args[1:]
	}
	if len(args) < 2 {
		os.Exit(2)
	}

	switch args[1] {
	case "print-port":
		os.Stderr.WriteString("diagnostic line\n")
		serveRunnerHelper(true)
	case "print-port-sleep":
		serveRunnerHelper(true)
	case "print-cwd-port":
		cwd, err := os.Getwd()
		if err != nil {
			os.Exit(2)
		}
		os.Stdout.WriteString(cwd + "\n")
		serveRunnerHelper(true)
	case "advertise":
		os.Stdout.WriteString("Local: http://127.0.0.1:" + args[2] + "\n")
		time.Sleep(2 * time.Second)
	case "advertise-ipv6":
		os.Stdout.WriteString("Serving HTTP on ::1 port " + args[2] + " (http://[::1]:" + args[2] + "/)\n")
		time.Sleep(2 * time.Second)
	case "sleep":
		time.Sleep(2 * time.Second)
	case "delayed-exit":
		if args[2] != "" {
			os.Stdout.WriteString(args[2] + "\n")
		}
		time.Sleep(350 * time.Millisecond)
		os.Stdout.WriteString("task finished\n")
		code, err := strconv.Atoi(args[3])
		if err != nil {
			os.Exit(2)
		}
		os.Exit(code)
	case "delayed-listen":
		if len(args) < 4 {
			os.Exit(2)
		}
		port, err := strconv.Atoi(args[2])
		if err != nil {
			os.Exit(2)
		}
		delay, err := time.ParseDuration(args[3])
		if err != nil {
			os.Exit(2)
		}
		if earlyURL := os.Getenv("GOHERE_HELPER_EARLY_URL"); earlyURL != "" {
			os.Stdout.WriteString(earlyURL + "\n")
		}
		if announce := os.Getenv("GOHERE_HELPER_ANNOUNCE"); announce != "" {
			os.Stdout.WriteString("Local: http://" + announce + ":" + strconv.Itoa(port) + "/\n")
		}
		if os.Getenv("GOHERE_HELPER_ANNOUNCE_EXTRA") != "" {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				os.Exit(2)
			}
			if listener.Addr().(*net.TCPAddr).Port == port {
				replacement, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					os.Exit(2)
				}
				listener.Close()
				listener = replacement
			}
			go http.Serve(listener, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
			os.Stdout.WriteString("Other: http://" + listener.Addr().String() + "/\n")
		}
		time.Sleep(delay)
		hosts := "127.0.0.1"
		if len(args) > 4 {
			hosts = args[4]
		}
		server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		})}
		for host := range strings.SplitSeq(hosts, ",") {
			network := "tcp"
			if host == "v6only" {
				network, host = "tcp6", "::"
			}
			listener, err := net.Listen(network, net.JoinHostPort(host, strconv.Itoa(port)))
			if err != nil {
				os.Exit(1)
			}
			go server.Serve(listener)
		}
		select {}
	case "print-env-count":
		key := args[len(args)-1]
		count := 0
		for _, item := range os.Environ() {
			if strings.HasPrefix(item, key+"=") {
				count++
			}
		}
		os.Stdout.WriteString(strconv.Itoa(count) + "\n")
		serveRunnerHelper(false)
	case "finish-zero":
		os.Stdout.WriteString("finished ok\n")
	case "finish-one":
		os.Exit(1)
	default:
		os.Exit(2)
	}
	os.Exit(0)
}

func serveRunnerHelper(announce bool) {
	port := os.Getenv("GOHERE_HELPER_LISTEN_PORT")
	if port == "" {
		port = "0"
	}
	listener, err := net.Listen("tcp", "127.0.0.1:"+port)
	if err != nil {
		os.Exit(2)
	}
	if announce {
		os.Stdout.WriteString("Local: http://" + listener.Addr().String() + "\n")
	}
	server := &http.Server{}
	time.AfterFunc(2*time.Second, func() { server.Close() })
	server.Serve(listener)
}

func firstNonEmptyLine(text string) string {
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			return line
		}
	}
	return ""
}

func assertEnv(t *testing.T, env []string, key, want string) {
	t.Helper()
	prefix := key + "="
	for _, item := range env {
		if strings.HasPrefix(item, prefix) {
			if got := strings.TrimPrefix(item, prefix); got != want {
				t.Fatalf("%s = %q, want %q", key, got, want)
			}
			return
		}
	}
	t.Fatalf("missing env %s", key)
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

type nonTCPListener struct{}

func (nonTCPListener) Accept() (net.Conn, error) { return nil, errors.New("unused") }
func (nonTCPListener) Close() error              { return nil }
func (nonTCPListener) Addr() net.Addr            { return nonTCPAddr("pipe") }

type nonTCPAddr string

func (a nonTCPAddr) Network() string { return string(a) }
func (a nonTCPAddr) String() string  { return string(a) }
