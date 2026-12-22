package app

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"

	localcert "github.com/roie/gohere/internal/cert"
	"github.com/roie/gohere/internal/certtrust"
	"github.com/roie/gohere/internal/cli"
	appconfig "github.com/roie/gohere/internal/config"
)

func interruptedRotation(t *testing.T, stateDir string) []byte {
	t.Helper()
	store := localcert.Store{StateDir: stateDir}
	if _, err := store.EnsureCA(); err != nil {
		t.Fatal(err)
	}
	old, err := os.ReadFile(store.CACertPath())
	if err != nil {
		t.Fatal(err)
	}
	if err := appconfig.Save(stateDir, appconfig.Config{HTTPS: false}); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(stateDir, "ca", "ca.key")); err != nil {
		t.Fatal(err)
	}
	if _, err := store.EnsureCA(); err != nil {
		t.Fatal(err)
	}
	return old
}

func TestLinuxUninstallRemovesOldAnchorLeftByInterruptedRotation(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("native Linux trust anchors")
	}
	stateDir := t.TempDir()
	oldAnchor := interruptedRotation(t, stateDir)
	const anchor = "/usr/local/share/ca-certificates/gohere-local-ca.crt"
	oldHost := certtrust.LinuxHost
	defer func() { certtrust.LinuxHost = oldHost }()
	certtrust.LinuxHost.FileExists = func(path string) (bool, error) { return path == anchor, nil }
	certtrust.LinuxHost.ReadFile = func(string) ([]byte, error) { return oldAnchor, nil }
	trustRunner := &failingCommandRunner{}
	removeState := false

	err := UninstallWithConfig(t.Context(), io.Discard, UninstallConfig{
		StateDir:      stateDir,
		ConfigDir:     t.TempDir(),
		CommandRunner: &uninstallRecordingRunner{},
		UntrustCA: func(ctx context.Context, fingerprints []string) error {
			return certtrust.UntrustCA(ctx, "linux", trustRunner, fingerprints...)
		},
		RemoveUserPath:      func(context.Context, string) error { return nil },
		RemoveFirewallRules: func(context.Context, string) error { return nil },
		RemoveState:         &removeState,
	})
	if err != nil {
		t.Fatal(err)
	}
	want := [][]string{{"sudo", "rm", "-f", anchor}, {"sudo", "update-ca-certificates"}}
	if !reflect.DeepEqual(trustRunner.commands, want) {
		t.Fatalf("trust commands = %#v, want %#v", trustRunner.commands, want)
	}
	if retired, err := (localcert.Store{StateDir: stateDir}).RetiredCAs(); err != nil || len(retired) != 0 {
		t.Fatalf("retired = %v, %v; want cleared after removal", retired, err)
	}
}

func TestUninstallUntrustsCurrentAndRetiredCAWhileRepairIsPending(t *testing.T) {
	stateDir := t.TempDir()
	interruptedRotation(t, stateDir)
	store := localcert.Store{StateDir: stateDir}
	current, err := store.CurrentCertDER()
	if err != nil {
		t.Fatal(err)
	}
	retired, err := store.RetiredCAs()
	if err != nil || len(retired) != 1 {
		t.Fatalf("retired = %v, %v", retired, err)
	}
	var got []string
	removeState := false
	err = UninstallWithConfig(t.Context(), io.Discard, UninstallConfig{
		StateDir:            stateDir,
		ConfigDir:           t.TempDir(),
		CommandRunner:       &uninstallRecordingRunner{},
		UntrustCA:           func(_ context.Context, fingerprints []string) error { got = fingerprints; return nil },
		RemoveUserPath:      func(context.Context, string) error { return nil },
		RemoveFirewallRules: func(context.Context, string) error { return nil },
		RemoveState:         &removeState,
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{trustFingerprint(current), trustFingerprint(retired[0].DER)}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("untrusted %q, want current then retired %q", got, want)
	}
}

func TestRunRequiresSetupWhileRetiredCATrustIsPending(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	stateDir := filepath.Join(home, ".gohere")
	cmd := cli.Command{Kind: cli.CommandRun, URLScheme: AutoURLScheme}
	store := localcert.Store{StateDir: stateDir}
	if _, err := store.EnsureCA(); err != nil {
		t.Fatal(err)
	}
	if err := appconfig.Save(stateDir, appconfig.Config{HTTPS: true}); err != nil {
		t.Fatal(err)
	}
	if requiresHTTPSSetup(cmd) {
		t.Fatal("healthy HTTPS state required setup")
	}
	interruptedRotation(t, stateDir)
	if err := appconfig.Save(stateDir, appconfig.Config{HTTPS: true}); err != nil {
		t.Fatal(err)
	}
	if !requiresHTTPSSetup(cmd) {
		t.Fatal("pending retired CA trust did not require setup")
	}
}

func TestLinuxUninstallKeepsEverythingWhenTrustRefreshIsUnavailable(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("native Linux trust anchors")
	}
	stateDir := t.TempDir()
	interruptedRotation(t, stateDir)
	writeFile(t, filepath.Join(stateDir, "bin", "gohere"), "binary")
	oldHost := certtrust.LinuxHost
	defer func() { certtrust.LinuxHost = oldHost }()
	certtrust.LinuxHost.FileExists = func(string) (bool, error) { return false, nil }
	certtrust.LinuxHost.DirExists = func(string) bool { return false }
	certtrust.LinuxHost.CommandExists = func(string) bool { return false }
	removeState := true

	err := UninstallWithConfig(t.Context(), io.Discard, UninstallConfig{
		StateDir:      stateDir,
		ConfigDir:     t.TempDir(),
		CommandRunner: &uninstallRecordingRunner{},
		UntrustCA: func(ctx context.Context, fingerprints []string) error {
			return certtrust.UntrustCA(ctx, "linux", &failingCommandRunner{}, fingerprints...)
		},
		RemoveUserPath:      func(context.Context, string) error { return nil },
		RemoveFirewallRules: func(context.Context, string) error { return nil },
		RemoveState:         &removeState,
	})
	if err == nil {
		t.Fatal("uninstall finished without refreshing system trust")
	}
	retired, retiredErr := localcert.Store{StateDir: stateDir}.RetiredCAs()
	if retiredErr != nil || len(retired) != 1 || !exists(filepath.Join(stateDir, "bin", "gohere")) {
		t.Fatalf("retired = %v, %v; binary kept = %v", retired, retiredErr, exists(filepath.Join(stateDir, "bin", "gohere")))
	}
}

func TestSetupRestartsHTTPOnlyService(t *testing.T) {
	for _, tc := range []struct {
		name         string
		hasCA, https bool
		want         []string
	}{
		{"without CA", false, false, []string{"stop", "setup"}},
		{"with valid CA", true, false, []string{"stop", "setup"}},
		{"HTTPS already enabled", true, true, []string{"setup"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			t.Setenv("USERPROFILE", home)
			stateDir := filepath.Join(home, ".gohere")
			if tc.hasCA {
				if _, err := (localcert.Store{StateDir: stateDir}).EnsureCA(); err != nil {
					t.Fatal(err)
				}
			} else {
				writeFile(t, filepath.Join(stateDir, "token"), "installed")
			}
			if err := appconfig.Save(stateDir, appconfig.Config{HTTPS: tc.https}); err != nil {
				t.Fatal(err)
			}
			var calls []string
			stubServiceUpdate(t, false, &calls)
			if err := Setup(t.Context()); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(calls, tc.want) {
				t.Fatalf("setup calls = %v, want %v", calls, tc.want)
			}
		})
	}
}

func TestMissingCAStorageWithHTTPSEnabledNeedsRepair(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	stateDir := filepath.Join(home, ".gohere")
	var calls []string
	stubServiceUpdate(t, false, &calls)

	if err := Setup(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(calls, []string{"setup"}) {
		t.Fatalf("fresh setup calls = %v, want setup without stopping", calls)
	}

	if err := appconfig.Save(stateDir, appconfig.Config{HTTPS: true}); err != nil {
		t.Fatal(err)
	}
	if !requiresHTTPSSetup(cli.Command{Kind: cli.CommandRun, URLScheme: AutoURLScheme}) {
		t.Fatal("HTTPS enabled without any CA storage did not require setup")
	}
	calls = nil
	if err := Setup(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(calls, []string{"stop", "setup"}) {
		t.Fatalf("repair setup calls = %v, want stop before setup", calls)
	}
}

func TestAbandonedRetiredStagingFileDoesNotBlockCleanup(t *testing.T) {
	stateDir := t.TempDir()
	interruptedRotation(t, stateDir)
	store := localcert.Store{StateDir: stateDir}
	retired, err := store.RetiredCAs()
	if err != nil || len(retired) != 1 {
		t.Fatalf("retired = %v, %v", retired, err)
	}
	staging := retired[0].Path + ".123456.tmp"
	if err := os.WriteFile(staging, nil, 0644); err != nil {
		t.Fatal(err)
	}
	if after, err := store.RetiredCAs(); err != nil || len(after) != 1 {
		t.Fatalf("retired with staging file = %v, %v; want only the committed archive", after, err)
	}
	removeState := false
	err = UninstallWithConfig(t.Context(), io.Discard, UninstallConfig{
		StateDir:            stateDir,
		ConfigDir:           t.TempDir(),
		CommandRunner:       &uninstallRecordingRunner{},
		UntrustCA:           func(context.Context, []string) error { return nil },
		RemoveUserPath:      func(context.Context, string) error { return nil },
		RemoveFirewallRules: func(context.Context, string) error { return nil },
		RemoveState:         &removeState,
	})
	if err != nil {
		t.Fatal(err)
	}
	if after, err := store.RetiredCAs(); err != nil || len(after) != 0 {
		t.Fatalf("retired after uninstall = %v, %v", after, err)
	}
}
