package app

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	localcert "github.com/roie/gohere/internal/cert"
	"github.com/roie/gohere/internal/certtrust"
	appconfig "github.com/roie/gohere/internal/config"
)

func TestServiceStopUsesWindowsAuthorityFromWSL(t *testing.T) {
	restore := stubBridgeDetection(t, bridgeStub{isWSL: true})
	defer restore()
	var output strings.Builder

	if err := ServiceStop(t.Context(), &output); err != nil {
		t.Fatal(err)
	}
	if output.String() != "gohere service stopped.\n" {
		t.Fatalf("output = %q", output.String())
	}
}

func TestUninstallRemovesRouterInstallButKeepsStateByDefault(t *testing.T) {
	stateDir := t.TempDir()
	configDir := t.TempDir()
	writeFile(t, filepath.Join(stateDir, "bin", "gohere"), "binary")
	writeFile(t, filepath.Join(stateDir, "bin", "gohere.exe"), "binary")
	writeFile(t, filepath.Join(stateDir, "router.pid"), "12345\n")
	writeFile(t, filepath.Join(stateDir, "token"), "token\n")
	writeFile(t, filepath.Join(stateDir, "routes.json"), "[]")
	writeFile(t, filepath.Join(configDir, "systemd", "user", "gohere-router.service"), "service")
	runner := &uninstallRecordingRunner{}
	process := &fakeRouterProcess{after: []processState{processAbsent}}
	oldPromptInput := promptInput
	oldAdminShutdown := adminShutdown
	defer func() {
		promptInput = oldPromptInput
		adminShutdown = oldAdminShutdown
	}()
	adminShutdown = func(context.Context, string) error { return errors.New("service unavailable") }
	promptInput = strings.NewReader("\n")

	var out strings.Builder
	if err := UninstallWithConfig(context.Background(), &out, UninstallConfig{
		StateDir:      stateDir,
		ConfigDir:     configDir,
		CommandRunner: runner,
		OpenProcess: func(pid int) routerProcess {
			if pid != 12345 {
				t.Fatalf("opened PID %d, want 12345", pid)
			}
			return process
		},
		Sleep: func(ctx context.Context, _ time.Duration) error { return ctx.Err() },
	}); err != nil {
		t.Fatal(err)
	}

	if exists(filepath.Join(stateDir, "bin", "gohere")) {
		t.Fatal("stable binary still exists")
	}
	if exists(filepath.Join(stateDir, "router.pid")) {
		t.Fatal("router pid still exists")
	}
	if !exists(filepath.Join(stateDir, "token")) {
		t.Fatal("token should be kept by default")
	}
	if !exists(filepath.Join(stateDir, "routes.json")) {
		t.Fatal("routes should be kept by default")
	}
	if exists(filepath.Join(configDir, "systemd", "user", "gohere-router.service")) {
		t.Fatal("systemd service file still exists")
	}
	if !runner.saw("systemctl", "--user", "stop", "gohere-router") {
		t.Fatalf("missing systemctl stop: %#v", runner.commands)
	}
	if !runner.saw("systemctl", "--user", "disable", "gohere-router") {
		t.Fatalf("missing systemctl disable: %#v", runner.commands)
	}
	if process.terminated != 1 {
		t.Fatalf("terminated = %d, want 1", process.terminated)
	}
	if !strings.Contains(out.String(), "gohere service removed") {
		t.Fatalf("output = %q", out.String())
	}
	if !strings.Contains(out.String(), "gohere service removed.\n\nRemove gohere local state too?") {
		t.Fatalf("state prompt should be separated from removal output: %q", out.String())
	}
}

func TestServiceStopReportsSystemdStopFailure(t *testing.T) {
	stateDir := t.TempDir()
	configDir := t.TempDir()
	writeFile(t, filepath.Join(configDir, "systemd", "user", "gohere-router.service"), "service")
	runner := &uninstallRecordingRunner{err: errors.New("systemctl failed")}
	oldAdminShutdown := adminShutdown
	defer func() {
		adminShutdown = oldAdminShutdown
	}()
	adminShutdown = func(context.Context, string) error { return errors.New("service unavailable") }

	var out strings.Builder
	err := ServiceStopWithConfig(context.Background(), &out, ServiceStopConfig{
		StateDir:      stateDir,
		ConfigDir:     configDir,
		CommandRunner: runner,
	})
	if err == nil || !strings.Contains(err.Error(), "systemctl failed") {
		t.Fatalf("error = %v, want systemctl failure", err)
	}
	if strings.Contains(out.String(), "gohere service stopped") {
		t.Fatalf("output claimed success: %q", out.String())
	}
}

func TestUninstallDeletesAllStateAfterConfirmation(t *testing.T) {
	stateDir := t.TempDir()
	configDir := t.TempDir()
	writeFile(t, filepath.Join(stateDir, "bin", "gohere"), "binary")
	writeFile(t, filepath.Join(stateDir, "token"), "token\n")
	oldPromptInput := promptInput
	defer func() {
		promptInput = oldPromptInput
	}()
	promptInput = strings.NewReader("y\n")

	var out strings.Builder
	if err := UninstallWithConfig(context.Background(), &out, UninstallConfig{
		StateDir:  stateDir,
		ConfigDir: configDir,
	}); err != nil {
		t.Fatal(err)
	}

	if exists(stateDir) {
		t.Fatal("state dir should be removed after confirmation")
	}
}

func TestUninstallUntrustsHTTPSCAWhenEnabled(t *testing.T) {
	stateDir := t.TempDir()
	configDir := t.TempDir()
	if err := appconfig.Save(stateDir, appconfig.Config{HTTPS: true}); err != nil {
		t.Fatal(err)
	}
	store := localcert.Store{StateDir: stateDir}
	if _, err := store.EnsureCA(); err != nil {
		t.Fatal(err)
	}
	current, err := store.CurrentCertDER()
	if err != nil {
		t.Fatal(err)
	}
	wantFingerprint := trustFingerprint(current)
	oldPromptInput := promptInput
	defer func() {
		promptInput = oldPromptInput
	}()
	promptInput = strings.NewReader("\n")
	var fingerprints []string

	var out strings.Builder
	if err := UninstallWithConfig(context.Background(), &out, UninstallConfig{
		StateDir:  stateDir,
		ConfigDir: configDir,
		UntrustCA: func(ctx context.Context, got []string) error {
			fingerprints = append(fingerprints, got...)
			return nil
		},
	}); err != nil {
		t.Fatal(err)
	}

	if len(fingerprints) != 1 || fingerprints[0] != wantFingerprint {
		t.Fatalf("untrusted fingerprints = %#v, want %q", fingerprints, wantFingerprint)
	}
	if cfg, err := appconfig.Load(stateDir); err != nil || cfg.HTTPS {
		t.Fatalf("HTTPS config = %#v, %v; want disabled so a retry does not untrust again", cfg, err)
	}
}

func TestUninstallKeepsInstallWhenCARemovalFails(t *testing.T) {
	otherCA, _ := testCA(t)
	tests := []struct {
		name         string
		installedCA  func(ours string) string
		failCommand  string
		wantCommands [][]string
		wantErr      string
	}{
		{
			name:         "fingerprint mismatch",
			installedCA:  func(string) string { return otherCA },
			wantCommands: nil,
			wantErr:      "is not the certificate authority this gohere installation trusted",
		},
		{
			name:        "trust refresh fails",
			installedCA: func(ours string) string { return ours },
			failCommand: "update-ca-certificates",
			wantCommands: [][]string{
				{"sudo", "rm", "-f", "/usr/local/share/ca-certificates/gohere-local-ca.crt"},
				{"sudo", "update-ca-certificates"},
			},
			wantErr: "refresh failed",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stateDir := t.TempDir()
			configDir := t.TempDir()
			servicePath := filepath.Join(configDir, "systemd", "user", "gohere-router.service")
			writeFile(t, servicePath, "service")
			writeFile(t, filepath.Join(stateDir, "bin", "gohere"), "binary")
			if err := appconfig.Save(stateDir, appconfig.Config{HTTPS: true}); err != nil {
				t.Fatal(err)
			}
			store := localcert.Store{StateDir: stateDir}
			if _, err := store.EnsureCA(); err != nil {
				t.Fatal(err)
			}
			ours, err := os.ReadFile(store.CACertPath())
			if err != nil {
				t.Fatal(err)
			}
			installed := tt.installedCA(string(ours))
			oldHost := certtrust.LinuxHost
			defer func() { certtrust.LinuxHost = oldHost }()
			certtrust.LinuxHost.FileExists = func(path string) (bool, error) {
				return path == "/usr/local/share/ca-certificates/gohere-local-ca.crt", nil
			}
			certtrust.LinuxHost.ReadFile = func(string) ([]byte, error) { return []byte(installed), nil }
			trustRunner := &failingCommandRunner{fail: tt.failCommand, err: errors.New("refresh failed")}
			removeState := true
			var pathRemoved, firewallRun bool

			err = UninstallWithConfig(t.Context(), io.Discard, UninstallConfig{
				StateDir:      stateDir,
				ConfigDir:     configDir,
				CommandRunner: &uninstallRecordingRunner{},
				UntrustCA: func(ctx context.Context, fingerprints []string) error {
					return certtrust.UntrustCA(ctx, "linux", trustRunner, fingerprints...)
				},
				RemoveUserPath:      func(context.Context, string) error { pathRemoved = true; return nil },
				RemoveFirewallRules: func(context.Context, string) error { firewallRun = true; return nil },
				RemoveState:         &removeState,
			})

			if err == nil || !strings.Contains(err.Error(), "could not be removed from system trust") || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("err = %v", err)
			}
			if !reflect.DeepEqual(trustRunner.commands, tt.wantCommands) {
				t.Fatalf("trust commands = %#v, want %#v", trustRunner.commands, tt.wantCommands)
			}
			if !exists(filepath.Join(stateDir, "bin", "gohere")) || !exists(servicePath) || pathRemoved || firewallRun {
				t.Fatalf("install changed: binary %v, service %v, PATH removed %v, firewall %v",
					exists(filepath.Join(stateDir, "bin", "gohere")), exists(servicePath), pathRemoved, firewallRun)
			}
			if cfg, err := appconfig.Load(stateDir); err != nil || !cfg.HTTPS {
				t.Fatalf("HTTPS config = %#v, %v; want it kept so a retry untrusts again", cfg, err)
			}
		})
	}
}

type failingCommandRunner struct {
	commands [][]string
	fail     string
	err      error
}

func (r *failingCommandRunner) Run(_ context.Context, command string, args ...string) error {
	r.commands = append(r.commands, append([]string{command}, args...))
	if len(args) > 0 && args[0] == r.fail {
		return r.err
	}
	return nil
}

func TestUninstallKeepsInstallWhenTrustedCertificateIsMissing(t *testing.T) {
	for _, tc := range []struct {
		name    string
		https   bool
		partial bool
	}{
		{"missing CA directory", true, false},
		{"interrupted repair", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stateDir := t.TempDir()
			binary := filepath.Join(stateDir, "bin", "gohere")
			writeFile(t, binary, "binary")
			if err := appconfig.Save(stateDir, appconfig.Config{HTTPS: tc.https}); err != nil {
				t.Fatal(err)
			}
			if tc.partial {
				interruptedRotation(t, stateDir)
				if err := os.Remove((localcert.Store{StateDir: stateDir}).CACertPath()); err != nil {
					t.Fatal(err)
				}
			}
			err := UninstallWithConfig(t.Context(), io.Discard, UninstallConfig{
				StateDir:            stateDir,
				ConfigDir:           t.TempDir(),
				RemoveState:         new(true),
				CommandRunner:       &uninstallRecordingRunner{},
				RemoveUserPath:      func(context.Context, string) error { return nil },
				RemoveFirewallRules: func(context.Context, string) error { return nil },
				UntrustCA: func(context.Context, []string) error {
					t.Fatal("cannot verify the current CA")
					return nil
				},
			})
			if !errors.Is(err, localcert.ErrUnidentifiableCA) || !strings.Contains(err.Error(), "ca.pem") {
				t.Fatalf("uninstall error = %v, want missing certificate guidance", err)
			}
			if !exists(binary) || httpsConfigEnabled(stateDir) != tc.https {
				t.Fatal("uninstall changed the installation before verifying trust removal")
			}
		})
	}
}

func TestUninstallDoesNotUntrustWithoutCertificateAuthority(t *testing.T) {
	stateDir := t.TempDir()
	configDir := t.TempDir()
	if err := appconfig.Save(stateDir, appconfig.Config{HTTPS: false}); err != nil {
		t.Fatal(err)
	}
	oldPromptInput := promptInput
	defer func() {
		promptInput = oldPromptInput
	}()
	promptInput = strings.NewReader("\n")

	var out strings.Builder
	if err := UninstallWithConfig(context.Background(), &out, UninstallConfig{
		StateDir:  stateDir,
		ConfigDir: configDir,
		UntrustCA: func(ctx context.Context, fingerprints []string) error {
			t.Fatal("untrust should not run without a certificate authority")
			return nil
		},
	}); err != nil {
		t.Fatal(err)
	}
}

func TestUninstallRemovesWindowsStableBinary(t *testing.T) {
	stateDir := t.TempDir()
	configDir := t.TempDir()
	writeFile(t, filepath.Join(stateDir, "bin", "gohere.exe"), "binary")
	oldPromptInput := promptInput
	defer func() {
		promptInput = oldPromptInput
	}()
	promptInput = strings.NewReader("\n")

	var removedPath string
	var out strings.Builder
	if err := UninstallWithConfig(context.Background(), &out, UninstallConfig{
		StateDir:  stateDir,
		ConfigDir: configDir,
		RemoveUserPath: func(_ context.Context, binDir string) error {
			removedPath = binDir
			return nil
		},
	}); err != nil {
		t.Fatal(err)
	}

	if exists(filepath.Join(stateDir, "bin", "gohere.exe")) {
		t.Fatal("windows stable binary still exists")
	}
	if removedPath != filepath.Join(stateDir, "bin") {
		t.Fatalf("removed PATH entry = %q, want %q", removedPath, filepath.Join(stateDir, "bin"))
	}
}

func TestUninstallRemovesFirewallRulesAndContinuesWhenThatFails(t *testing.T) {
	stateDir := t.TempDir()
	writeFile(t, filepath.Join(stateDir, "bin", "gohere.exe"), "binary")
	removeState := false
	var program string
	var out strings.Builder
	if err := UninstallWithConfig(t.Context(), &out, UninstallConfig{
		StateDir:       stateDir,
		ConfigDir:      t.TempDir(),
		RemoveUserPath: func(context.Context, string) error { return nil },
		RemoveFirewallRules: func(_ context.Context, path string) error {
			program = path
			return errors.New("elevation declined")
		},
		RemoveState: &removeState,
	}); err != nil {
		t.Fatal(err)
	}

	if want := filepath.Join(stateDir, "bin", "gohere.exe"); program != want {
		t.Fatalf("firewall program = %q, want %q", program, want)
	}
	if !strings.Contains(out.String(), "elevation declined") || !strings.Contains(out.String(), "gohere service removed.") {
		t.Fatalf("output = %q", out.String())
	}
	if exists(filepath.Join(stateDir, "bin", "gohere.exe")) {
		t.Fatal("binary still exists after firewall removal failed")
	}
}

func TestRemovePathWithRetryRetriesTemporaryFailure(t *testing.T) {
	attempts := 0
	errBusy := errors.New("busy")

	err := removePathWithRetry("binary", func(path string) error {
		if path != "binary" {
			t.Fatalf("path = %q", path)
		}
		attempts++
		if attempts < 3 {
			return errBusy
		}
		return nil
	}, 3, 0)
	if err != nil {
		t.Fatal(err)
	}
	if attempts != 3 {
		t.Fatalf("attempts = %d, want 3", attempts)
	}
}

func TestRemovePathWithRetryIgnoresMissingPath(t *testing.T) {
	err := removePathWithRetry("missing", func(string) error {
		return os.ErrNotExist
	}, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
}

type uninstallRecordingRunner struct {
	commands [][]string
	err      error
}

func (r *uninstallRecordingRunner) Run(ctx context.Context, command string, args ...string) error {
	r.commands = append(r.commands, append([]string{command}, args...))
	return r.err
}

func (r *uninstallRecordingRunner) saw(items ...string) bool {
	for _, cmd := range r.commands {
		if sameStrings(cmd, items) {
			return true
		}
	}
	return false
}

func writeFile(t *testing.T, path, contents string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestMoveAsideRunningExecutable(t *testing.T) {
	binDir := t.TempDir()
	tempDir := t.TempDir()
	installed := filepath.Join(binDir, "gohere.exe")
	other := filepath.Join(binDir, "other.exe")
	writeFile(t, installed, "binary")
	writeFile(t, other, "other")

	if moved, err := moveAsideRunningExecutable("windows", installed, other, tempDir); moved || err != nil {
		t.Fatalf("different executable: moved %v, err %v", moved, err)
	}
	if moved, err := moveAsideRunningExecutable("linux", installed, installed, tempDir); moved || err != nil {
		t.Fatalf("non-Windows: moved %v, err %v", moved, err)
	}
	moved, err := moveAsideRunningExecutable("windows", installed, installed, tempDir)
	if !moved || err != nil {
		t.Fatalf("running executable: moved %v, err %v", moved, err)
	}
	if exists(installed) {
		t.Fatal("installed binary still in bin dir")
	}
	entries, err := os.ReadDir(tempDir)
	if err != nil || len(entries) != 1 || !strings.HasPrefix(entries[0].Name(), "gohere-uninstalled-") || filepath.Ext(entries[0].Name()) != ".exe" {
		t.Fatalf("temp dir entries = %v, err %v", entries, err)
	}
}
