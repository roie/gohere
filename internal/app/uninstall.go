package app

import (
	"bufio"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/roie/gohere/internal/admin"
	localcert "github.com/roie/gohere/internal/cert"
	"github.com/roie/gohere/internal/certtrust"
	appconfig "github.com/roie/gohere/internal/config"
	"github.com/roie/gohere/internal/lanfirewall"
	"github.com/roie/gohere/internal/router"
	"github.com/roie/gohere/internal/setup"
	"github.com/roie/gohere/internal/userpath"
)

type UninstallConfig struct {
	StateDir            string
	ConfigDir           string
	CommandRunner       setup.CommandRunner
	OpenProcess         func(int) routerProcess
	Sleep               func(context.Context, time.Duration) error
	UntrustCA           func(context.Context, []string) error
	RemoveUserPath      func(context.Context, string) error
	RemoveFirewallRules func(context.Context, string) error
	RemoveState         *bool
}

type ServiceStopConfig struct {
	StateDir      string
	ConfigDir     string
	CommandRunner setup.CommandRunner
	OpenProcess   func(int) routerProcess
	Sleep         func(context.Context, time.Duration) error
}

func Uninstall(ctx context.Context, stdout io.Writer) error {
	if detectWSLFunc() {
		return uninstallWSLIntegration(ctx, stdout)
	}
	return UninstallWithConfig(ctx, stdout, UninstallConfig{})
}

func ServiceStop(ctx context.Context, stdout io.Writer) error {
	if detectWSLFunc() {
		resolved, err := resolveWindowsCompanion(ctx, "control.stop-router")
		if err != nil {
			return err
		}
		output, err := resolved.Control.StopRouter(ctx)
		if err != nil {
			return windowsCompanionUnavailableError(err)
		}
		fmt.Fprint(stdout, output)
		return nil
	}
	return ServiceStopWithConfig(ctx, stdout, ServiceStopConfig{})
}

func ServiceStopWithConfig(ctx context.Context, stdout io.Writer, cfg ServiceStopConfig) error {
	if ctx == nil {
		ctx = context.Background()
	}
	stopped, err := stopInstalledRouter(ctx, newRouterStopConfig(cfg.StateDir, cfg.ConfigDir, cfg.CommandRunner, cfg.OpenProcess, cfg.Sleep))
	if err != nil {
		return fmt.Errorf("gohere error: could not stop gohere service: %w", err)
	}
	if stopped {
		fmt.Fprintln(stdout, "gohere service stopped.")
		return nil
	}
	fmt.Fprintln(stdout, "No gohere service is running.")
	return nil
}

func newRouterStopConfig(stateDir, configDir string, runner setup.CommandRunner, openProcess func(int) routerProcess, sleep func(context.Context, time.Duration) error) routerStopConfig {
	cfg := routerStopConfig{stateDir: stateDir, configDir: configDir, commandRunner: runner, openProcess: openProcess, sleep: sleep}
	if cfg.stateDir == "" {
		cfg.stateDir = router.DefaultStateDir()
	}
	if cfg.configDir == "" {
		cfg.configDir = filepath.Join(userpath.HomeDir(), ".config")
	}
	if cfg.commandRunner == nil {
		cfg.commandRunner = uninstallRealRunner{}
	}
	if cfg.openProcess == nil {
		cfg.openProcess = openRouterProcess
	}
	if cfg.sleep == nil {
		cfg.sleep = sleepContext
	}
	return cfg
}

func UninstallWithConfig(ctx context.Context, stdout io.Writer, cfg UninstallConfig) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if cfg.StateDir == "" {
		cfg.StateDir = router.DefaultStateDir()
	}
	if cfg.ConfigDir == "" {
		cfg.ConfigDir = filepath.Join(userpath.HomeDir(), ".config")
	}
	if cfg.CommandRunner == nil {
		cfg.CommandRunner = uninstallRealRunner{}
	}
	if cfg.UntrustCA == nil {
		cfg.UntrustCA = func(ctx context.Context, fingerprints []string) error {
			if runtime.GOOS == "linux" && detectWSLFunc() {
				return untrustCAForWSL(ctx, fingerprints[0])
			}
			return certtrust.UntrustCA(ctx, runtime.GOOS, cfg.CommandRunner, fingerprints...)
		}
	}
	if cfg.RemoveUserPath == nil {
		cfg.RemoveUserPath = func(ctx context.Context, binDir string) error {
			if runtime.GOOS != "windows" {
				return nil
			}
			return setup.RemoveWindowsUserPath(ctx, binDir)
		}
	}

	if cfg.RemoveFirewallRules == nil {
		cfg.RemoveFirewallRules = lanfirewall.Remove
	}

	if _, err := stopInstalledRouter(ctx, newRouterStopConfig(cfg.StateDir, cfg.ConfigDir, cfg.CommandRunner, cfg.OpenProcess, cfg.Sleep)); err != nil {
		return fmt.Errorf("gohere error: uninstall stopped before removing anything because the gohere service could not be confirmed stopped: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// The CA goes first: until it is verified and removed from system trust,
	// the binary and state stay so a normal uninstall can retry.
	if err := untrustHTTPSCA(ctx, cfg.StateDir, cfg.UntrustCA); err != nil {
		return fmt.Errorf("gohere error: uninstall stopped before removing the gohere binary or state because the certificate authority could not be removed from system trust: %w", err)
	}

	servicePath := filepath.Join(cfg.ConfigDir, "systemd", "user", "gohere-router.service")
	if exists(servicePath) {
		if err := ctx.Err(); err != nil {
			return err
		}
		_ = cfg.CommandRunner.Run(ctx, "systemctl", "--user", "disable", "gohere-router")
		if err := os.Remove(servicePath); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	binDir := filepath.Join(cfg.StateDir, "bin")
	if err := cfg.RemoveUserPath(ctx, binDir); err != nil {
		return err
	}
	if err := cfg.RemoveFirewallRules(ctx, filepath.Join(binDir, "gohere.exe")); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		fmt.Fprintf(stdout, "Could not remove the \"gohere LAN\" Windows firewall rules; remove them in Windows Defender Firewall: %v\n", err)
	}
	for _, binary := range []string{"gohere", "gohere.exe"} {
		if err := removeInstalledFile(filepath.Join(binDir, binary)); err != nil {
			return err
		}
	}
	fmt.Fprintln(stdout, "gohere service removed.")

	removeState := false
	if cfg.RemoveState != nil {
		removeState = *cfg.RemoveState
	} else {
		fmt.Fprint(stdout, "\nRemove gohere local state too? This deletes routes, token, and logs. [y/N] ")
		answer, _ := bufio.NewReader(promptInput).ReadString('\n')
		removeState = shouldRemoveStateFromAnswer(answer)
	}
	if removeState {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := os.RemoveAll(cfg.StateDir); err != nil {
			return err
		}
		fmt.Fprintln(stdout, "gohere local state removed.")
		return nil
	}
	fmt.Fprintln(stdout, "gohere local state kept.")
	return nil
}

func untrustHTTPSCA(ctx context.Context, stateDir string, untrustCA func(context.Context, []string) error) error {
	if detectWSLFunc() {
		return untrustWSLHTTPSCAIfEnabled(ctx, stateDir, untrustCA)
	}
	store := localcert.Store{StateDir: stateDir}
	var certs [][]byte
	current, err := store.CurrentCertDER()
	switch {
	case err == nil:
		certs = append(certs, current)
	case errors.Is(err, localcert.ErrUnidentifiableCA):
		return fmt.Errorf("%w\nRemove the gohere CA you confirm is trusted from system trust, then delete %s and run gohere uninstall again", err, store.CACertPath())
	case !errors.Is(err, os.ErrNotExist):
		return err
	}
	retired, err := store.RetiredCAs()
	if err != nil {
		return err
	}
	for _, ca := range retired {
		certs = append(certs, ca.DER)
	}
	if len(certs) > 0 {
		fingerprints := make([]string, len(certs))
		for i, der := range certs {
			fingerprints[i] = trustFingerprint(der)
		}
		if err := untrustCA(ctx, fingerprints); err != nil {
			return err
		}
	}
	for _, ca := range retired {
		if err := store.RemoveRetiredCA(ca); err != nil {
			return err
		}
	}
	if !exists(filepath.Join(stateDir, appconfig.Filename)) {
		return nil
	}
	return appconfig.Save(stateDir, appconfig.Config{HTTPS: false})
}

func trustFingerprint(der []byte) string {
	if runtime.GOOS == "linux" {
		sum := sha256.Sum256(der)
		return hex.EncodeToString(sum[:])
	}
	sum := sha1.Sum(der)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

func untrustWSLHTTPSCAIfEnabled(ctx context.Context, stateDir string, untrustCA func(context.Context, []string) error) error {
	cfg, err := appconfig.Load(stateDir)
	if err != nil {
		return err
	}
	if !cfg.HTTPS {
		return nil
	}
	fingerprint, err := localcert.Store{StateDir: stateDir}.TrustFingerprint()
	if err != nil {
		return err
	}
	if err := untrustCA(ctx, []string{fingerprint}); err != nil {
		return err
	}
	// A retry after a later failure must not untrust again: deleting an
	// already removed certificate fails on Windows.
	return appconfig.Save(stateDir, appconfig.Config{HTTPS: false})
}

func shouldRemoveStateFromAnswer(answer string) bool {
	answer = strings.TrimSpace(strings.ToLower(answer))
	return answer == "y" || answer == "yes"
}

func shutdownInstalledService(ctx context.Context, stateDir string) error {
	token, err := router.ReadToken(stateDir)
	if err != nil {
		return err
	}
	return adminShutdown(ctx, token)
}

var adminShutdown = func(ctx context.Context, token string) error {
	return admin.NewClient("http://127.0.0.1:39399", token).Shutdown(ctx)
}

func removeInstalledFile(path string) error {
	exe, _ := os.Executable()
	if moved, err := moveAsideRunningExecutable(runtime.GOOS, path, exe, os.TempDir()); moved || err != nil {
		return err
	}
	return removePathWithRetry(path, os.Remove, 30, 100*time.Millisecond)
}

// moveAsideRunningExecutable handles uninstall run from the installed binary
// itself: Windows cannot delete a running executable but can rename it, so it
// is moved into the temp directory instead.
func moveAsideRunningExecutable(goos, path, executable, tempDir string) (bool, error) {
	if goos != "windows" || executable == "" {
		return false, nil
	}
	pathInfo, err := os.Stat(path)
	if err != nil {
		return false, nil
	}
	exeInfo, err := os.Stat(executable)
	if err != nil || !os.SameFile(pathInfo, exeInfo) {
		return false, nil
	}
	target := filepath.Join(tempDir, fmt.Sprintf("gohere-uninstalled-%d%s", time.Now().UnixNano(), filepath.Ext(path)))
	if err := os.Rename(path, target); err != nil {
		return true, fmt.Errorf("could not move the running gohere binary %s out of the install directory; run uninstall from another gohere copy: %w", path, err)
	}
	return true, nil
}

func removePathWithRetry(path string, remove func(string) error, attempts int, delay time.Duration) error {
	if attempts < 1 {
		attempts = 1
	}
	var lastErr error
	for i := 0; i < attempts; i++ {
		err := remove(path)
		if err == nil || os.IsNotExist(err) {
			return nil
		}
		lastErr = err
		if delay > 0 && i < attempts-1 {
			time.Sleep(delay)
		}
	}
	return lastErr
}

type uninstallRealRunner struct{}

func (uninstallRealRunner) Run(ctx context.Context, command string, args ...string) error {
	cmd := exec.CommandContext(ctx, command, args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = os.Stdin
	return cmd.Run()
}
