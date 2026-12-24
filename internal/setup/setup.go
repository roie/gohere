package setup

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	localcert "github.com/roie/gohere/internal/cert"
	"github.com/roie/gohere/internal/certtrust"
	appconfig "github.com/roie/gohere/internal/config"
	"github.com/roie/gohere/internal/router"
	"github.com/roie/gohere/internal/userpath"
)

type CommandRunner interface {
	Run(ctx context.Context, command string, args ...string) error
}

type DetachedRunner interface {
	StartDetached(ctx context.Context, command string, args ...string) (int, error)
}

type Config struct {
	StateDir         string
	ConfigDir        string
	CurrentBinary    string
	CommandRunner    CommandRunner
	CommandStdout    io.Writer
	CommandStderr    io.Writer
	CommandStdin     io.Reader
	RouterHealth     func(context.Context) error
	BeforeReplace    func() error
	Stderr           io.Writer
	Progress         io.Writer
	SystemdAvailable bool
	HTTPS            bool
	TrustCA          func(context.Context, string) error
	UntrustCA        func(context.Context, string) error
	EnsureUserPath   func(context.Context, string) error
}

var writePIDRecord = router.WritePIDRecord

var stopDetachedProcess = func(pid int) {
	if pid <= 0 {
		return
	}
	process, err := os.FindProcess(pid)
	if err != nil {
		return
	}
	_ = process.Kill()
}

func Linux(ctx context.Context, cfg Config) error {
	if cfg.RouterHealth != nil && cfg.RouterHealth(ctx) == nil {
		return nil
	}
	if cfg.StateDir == "" {
		cfg.StateDir = router.DefaultStateDir()
	}
	if cfg.ConfigDir == "" {
		cfg.ConfigDir = filepath.Join(userpath.HomeDir(), ".config")
	}
	if cfg.CurrentBinary == "" {
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		cfg.CurrentBinary = exe
	}
	if cfg.CommandRunner == nil {
		cfg.CommandRunner = newRealRunner(cfg)
	}
	if cfg.Stderr == nil {
		cfg.Stderr = io.Discard
	}
	progressf(cfg.Progress, "Installing local service...\n")
	binDir := filepath.Join(cfg.StateDir, "bin")
	if err := os.MkdirAll(binDir, 0700); err != nil {
		return err
	}
	stableBinary := filepath.Join(binDir, "gohere")
	if err := cfg.installBinary(ctx, stableBinary, "linux"); err != nil {
		return err
	}
	if _, err := router.EnsureToken(cfg.StateDir); err != nil {
		return err
	}

	progressf(cfg.Progress, "Starting gohere service...\n")
	if cfg.SystemdAvailable {
		if err := writeSystemdService(cfg.ConfigDir, stableBinary); err != nil {
			return err
		}
		if err := cfg.CommandRunner.Run(ctx, "systemctl", "--user", "enable", "--now", "gohere-router"); err == nil {
			return nil
		} else {
			fmt.Fprintf(cfg.Stderr, "gohere systemd start failed; falling back to detached service: %v\n", err)
		}
	}
	pid, err := startDetached(ctx, cfg.CommandRunner, stableBinary, "service", "run")
	if err != nil {
		return err
	}
	if err := writeDetachedRouterPID(cfg.StateDir, pid); err != nil {
		return err
	}
	return nil
}

func Windows(ctx context.Context, cfg Config) error {
	if cfg.RouterHealth != nil && cfg.RouterHealth(ctx) == nil {
		return nil
	}
	if cfg.StateDir == "" {
		cfg.StateDir = router.DefaultStateDir()
	}
	if cfg.CurrentBinary == "" {
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		cfg.CurrentBinary = exe
	}
	if cfg.CommandRunner == nil {
		cfg.CommandRunner = newRealRunner(cfg)
	}
	progressf(cfg.Progress, "Installing local service...\n")
	binDir := filepath.Join(cfg.StateDir, "bin")
	if err := os.MkdirAll(binDir, 0700); err != nil {
		return err
	}
	stableBinary := filepath.Join(binDir, "gohere.exe")
	if err := cfg.installBinary(ctx, stableBinary, "windows"); err != nil {
		return err
	}
	ensureUserPath := cfg.EnsureUserPath
	if ensureUserPath == nil {
		ensureUserPath = ensureWindowsUserPath
	}
	if err := ensureUserPath(ctx, binDir); err != nil {
		return err
	}
	if _, err := router.EnsureToken(cfg.StateDir); err != nil {
		return err
	}
	progressf(cfg.Progress, "Starting gohere service...\n")
	pid, err := startDetached(ctx, cfg.CommandRunner, stableBinary, "service", "run")
	if err != nil {
		return err
	}
	if err := writeDetachedRouterPID(cfg.StateDir, pid); err != nil {
		return err
	}
	return nil
}

func Darwin(ctx context.Context, cfg Config) error {
	if cfg.RouterHealth != nil && cfg.RouterHealth(ctx) == nil {
		return nil
	}
	if cfg.StateDir == "" {
		cfg.StateDir = router.DefaultStateDir()
	}
	if cfg.CurrentBinary == "" {
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		cfg.CurrentBinary = exe
	}
	if cfg.CommandRunner == nil {
		cfg.CommandRunner = newRealRunner(cfg)
	}
	progressf(cfg.Progress, "Installing local service...\n")
	binDir := filepath.Join(cfg.StateDir, "bin")
	if err := os.MkdirAll(binDir, 0700); err != nil {
		return err
	}
	stableBinary := filepath.Join(binDir, "gohere")
	if err := cfg.installBinary(ctx, stableBinary, "darwin"); err != nil {
		return err
	}
	if _, err := router.EnsureToken(cfg.StateDir); err != nil {
		return err
	}
	progressf(cfg.Progress, "Starting gohere service...\n")
	pid, err := startDetached(ctx, cfg.CommandRunner, stableBinary, "service", "run")
	if err != nil {
		return err
	}
	if err := writeDetachedRouterPID(cfg.StateDir, pid); err != nil {
		return err
	}
	return nil
}

func prepareHTTPS(ctx context.Context, cfg Config, goos string) error {
	progressf(cfg.Progress, "Setting up HTTPS certificates...\n")
	store := localcert.Store{StateDir: cfg.StateDir}
	if _, err := os.Stat(store.CACertPath()); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		previous, err := appconfig.Load(cfg.StateDir)
		if err != nil {
			return err
		}
		if previous.HTTPS {
			return unidentifiableCAError(goos, store, localcert.ErrUnidentifiableCA)
		}
	}
	if err := appconfig.Save(cfg.StateDir, appconfig.Config{HTTPS: false}); err != nil {
		return err
	}
	if _, err := store.EnsureCA(); err != nil {
		if errors.Is(err, localcert.ErrUnidentifiableCA) {
			return unidentifiableCAError(goos, store, err)
		}
		return err
	}
	trustCA := cfg.TrustCA
	if trustCA == nil {
		trustCA = func(ctx context.Context, caPath string) error {
			return certtrust.TrustCA(ctx, goos, cfg.CommandRunner, caPath)
		}
	}
	progress(cfg.Progress, trustProgressMessage(goos))
	if err := trustCA(ctx, store.CACertPath()); err != nil {
		return err
	}
	return removeRetiredTrust(ctx, cfg, goos, store)
}

func removeRetiredTrust(ctx context.Context, cfg Config, goos string, store localcert.Store) error {
	retired, err := store.RetiredCAs()
	if err != nil {
		return err
	}
	untrustCA := cfg.UntrustCA
	if untrustCA == nil {
		untrustCA = func(ctx context.Context, fingerprint string) error {
			return certtrust.UntrustCA(ctx, goos, cfg.CommandRunner, fingerprint)
		}
	}
	for _, ca := range retired {
		if goos != "linux" {
			sum := sha1.Sum(ca.DER)
			if err := untrustCA(ctx, strings.ToUpper(hex.EncodeToString(sum[:]))); err != nil {
				return fmt.Errorf("gohere error: the previous gohere certificate authority is still trusted and could not be removed: %w\nRun gohere setup again to retry.", err)
			}
		}
		if err := store.RemoveRetiredCA(ca); err != nil {
			return err
		}
	}
	return nil
}

func unidentifiableCAError(goos string, store localcert.Store, cause error) error {
	var steps string
	switch goos {
	case "linux":
		steps = "Check " + certtrust.InstalledLinuxCAPath() + ": if it is the gohere CA you trusted, remove that file and refresh system trust.\n"
	case "darwin":
		steps = "In Keychain Access, System keychain, find \"gohere local development CA\" entries and remove only the ones you confirm gohere installed.\n"
	default:
		steps = "In certmgr.msc, Current User > Trusted Root Certification Authorities, find \"gohere local development CA\" entries and remove only the ones you confirm gohere installed.\n"
	}
	return fmt.Errorf("gohere error: %w. The previous CA may still be trusted.\n"+
		"Restore the original certificate to %s from a backup or the system trust store and run gohere setup again.\n"+
		"If you cannot restore it, remove the old trust first. %s"+
		"After you verify removal, move %s aside and set https to false in %s. Then run gohere setup again.",
		cause, store.CACertPath(), steps, filepath.Dir(store.CACertPath()), filepath.Join(store.StateDir, appconfig.Filename))
}

func progressf(w io.Writer, format string, args ...any) {
	if w == nil {
		return
	}
	fmt.Fprintf(w, format, args...)
}

func progress(w io.Writer, message string) {
	if w == nil {
		return
	}
	fmt.Fprint(w, message)
}

func trustProgressMessage(goos string) string {
	switch goos {
	case "linux":
		return "Trusting certificate authority in Linux...\n"
	case "windows":
		return "Trusting certificate authority in Windows...\n"
	case "darwin":
		return "Trusting certificate authority in macOS...\n"
	default:
		return "Trusting certificate authority...\n"
	}
}

func StartInstalledRouter(ctx context.Context, cfg Config, binaryName string) error {
	if cfg.StateDir == "" {
		cfg.StateDir = router.DefaultStateDir()
	}
	if cfg.CommandRunner == nil {
		cfg.CommandRunner = realRunner{}
	}
	stableBinary := filepath.Join(cfg.StateDir, "bin", binaryName)
	if _, err := os.Stat(stableBinary); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(cfg.StateDir, "token")); err != nil {
		return err
	}
	pid, err := startDetached(ctx, cfg.CommandRunner, stableBinary, "service", "run")
	if err != nil {
		return err
	}
	if err := writeDetachedRouterPID(cfg.StateDir, pid); err != nil {
		return err
	}
	return nil
}

func startDetached(ctx context.Context, runner CommandRunner, command string, args ...string) (int, error) {
	if detached, ok := runner.(DetachedRunner); ok {
		return detached.StartDetached(ctx, command, args...)
	}
	if err := runner.Run(ctx, command, args...); err != nil {
		return 0, err
	}
	return 0, nil
}

func writeDetachedRouterPID(stateDir string, pid int) error {
	if pid <= 0 {
		return nil
	}
	if err := writePIDRecord(stateDir, pid); err != nil {
		stopDetachedProcess(pid)
		return err
	}
	return nil
}

func writeSystemdService(configDir, stableBinary string) error {
	serviceDir := filepath.Join(configDir, "systemd", "user")
	if err := os.MkdirAll(serviceDir, 0700); err != nil {
		return err
	}
	service := fmt.Sprintf(`[Unit]
Description=gohere local hostname service

[Service]
ExecStart=%s service run
Restart=on-failure

[Install]
WantedBy=default.target
`, systemdQuote(stableBinary))
	return os.WriteFile(filepath.Join(serviceDir, "gohere-router.service"), []byte(service), 0644)
}

func systemdQuote(value string) string {
	return strconv.Quote(value)
}

var ErrPortPermission = errors.New("could not allow gohere to use local HTTP/HTTPS ports")

func (cfg Config) installBinary(ctx context.Context, dst, goos string) error {
	const mode = 0755
	in, err := os.Open(cfg.CurrentBinary)
	if err != nil {
		return err
	}
	defer in.Close()

	tmp, err := os.CreateTemp(filepath.Dir(dst), filepath.Base(dst)+".*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			os.Remove(tmpPath)
		}
	}()
	if _, err := io.Copy(tmp, in); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if goos == "linux" {
		progressf(cfg.Progress, "Allowing local HTTP/HTTPS ports...\n")
		args := []string{"setcap", "cap_net_bind_service=+ep", tmpPath}
		if cfg.BeforeReplace != nil {
			if info, err := os.Stdin.Stat(); err != nil || info.Mode()&os.ModeCharDevice == 0 {
				args = append([]string{"-n"}, args...)
			}
		}
		if err := cfg.CommandRunner.Run(ctx, "sudo", args...); err != nil {
			return fmt.Errorf("%w: %w", ErrPortPermission, err)
		}
	}
	if cfg.HTTPS {
		if err := prepareHTTPS(ctx, cfg, goos); err != nil {
			return err
		}
	}
	if cfg.BeforeReplace != nil {
		if err := cfg.BeforeReplace(); err != nil {
			return err
		}
	}
	if err := replaceInstalledFile(tmpPath, dst); err != nil {
		return err
	}
	cleanup = false
	if cfg.HTTPS {
		return appconfig.Save(cfg.StateDir, appconfig.Config{HTTPS: true})
	}
	return nil
}

func replaceInstalledFile(tmpPath, dst string) error {
	return replaceInstalledFileForGOOS(runtime.GOOS, tmpPath, dst, os.Rename)
}

func replaceInstalledFileForGOOS(goos, tmpPath, dst string, rename func(string, string) error) error {
	if goos == "windows" {
		backup, err := os.CreateTemp(filepath.Dir(dst), filepath.Base(dst)+".*.bak")
		if err != nil {
			return err
		}
		backupPath := backup.Name()
		if err := backup.Close(); err != nil {
			os.Remove(backupPath)
			return err
		}
		if err := os.Remove(backupPath); err != nil && !os.IsNotExist(err) {
			return err
		}

		hasExisting := true
		if err := rename(dst, backupPath); err != nil {
			if !os.IsNotExist(err) {
				return err
			}
			hasExisting = false
		}
		if err := rename(tmpPath, dst); err != nil {
			if hasExisting {
				_ = rename(backupPath, dst)
			}
			return err
		}
		if hasExisting {
			_ = os.Remove(backupPath)
		}
		return nil
	}
	return rename(tmpPath, dst)
}

type realRunner struct {
	stdout io.Writer
	stderr io.Writer
	stdin  io.Reader
}

func newRealRunner(cfg Config) realRunner {
	stdout := cfg.CommandStdout
	if stdout == nil {
		stdout = os.Stdout
	}
	stderr := cfg.CommandStderr
	if stderr == nil {
		stderr = os.Stderr
	}
	stdin := cfg.CommandStdin
	if stdin == nil {
		stdin = os.Stdin
	}
	return realRunner{stdout: stdout, stderr: stderr, stdin: stdin}
}

func (r realRunner) Run(ctx context.Context, command string, args ...string) error {
	cmd := exec.CommandContext(ctx, command, args...)
	cmd.Stdout = r.stdout
	cmd.Stderr = r.stderr
	cmd.Stdin = r.stdin
	return cmd.Run()
}
