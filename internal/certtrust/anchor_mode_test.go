//go:build !windows

package certtrust

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
)

type unprivilegedRunner struct{}

func (unprivilegedRunner) Run(ctx context.Context, command string, args ...string) error {
	if command == "sudo" {
		command, args = args[0], args[1:]
	}
	return exec.CommandContext(ctx, command, args...).Run()
}

func TestTrustLinuxCAInstallsReadableAnchorUnderRestrictiveUmask(t *testing.T) {
	dir := t.TempDir()
	oldStores, oldHost := linuxTrustStores, LinuxHost
	t.Cleanup(func() { linuxTrustStores, LinuxHost = oldStores, oldHost })
	linuxTrustStores = []linuxTrustStore{{dir: dir, command: []string{"true"}}}
	LinuxHost.DirExists = func(path string) bool { return path == dir }
	LinuxHost.CommandExists = func(string) bool { return true }
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caPath, []byte("certificate"), 0644); err != nil {
		t.Fatal(err)
	}
	oldUmask := syscall.Umask(0o077)
	t.Cleanup(func() { syscall.Umask(oldUmask) })
	anchor := filepath.Join(dir, linuxCAFilename)

	for _, name := range []string{"new anchor", "existing 0600 anchor"} {
		if err := TrustCA(t.Context(), "linux", unprivilegedRunner{}, caPath); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(anchor)
		if err != nil {
			t.Fatal(err)
		}
		if mode := info.Mode().Perm(); mode != 0o644 {
			t.Fatalf("%s mode = %o, want 644 so uninstall can verify it without sudo", name, mode)
		}
		if err := os.Chmod(anchor, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}
