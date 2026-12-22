package certtrust

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"slices"
	"strings"
)

const linuxCAFilename = "gohere-local-ca.crt"

type linuxTrustStore struct {
	dir       string
	command   []string
	createDir bool
}

var linuxTrustStores = []linuxTrustStore{
	{dir: "/usr/local/share/ca-certificates", command: []string{"update-ca-certificates"}},
	{dir: "/etc/pki/ca-trust/source/anchors", command: []string{"update-ca-trust", "extract"}},
	{dir: "/etc/ca-certificates/trust-source/anchors", command: []string{"update-ca-trust", "extract"}},
	{dir: "/etc/pki/trust/anchors", command: []string{"update-ca-certificates"}},
	{dir: "/usr/local/share/ca-certificates", command: []string{"update-ca-certificates"}, createDir: true},
}

var errNoLinuxTrustStore = errors.New("no supported system trust store found; gohere needs either update-ca-certificates (Debian, Ubuntu, Alpine, openSUSE) or update-ca-trust (Fedora, RHEL, CentOS, Arch). Install your distribution's ca-certificates package, then run gohere again")

// LinuxHost inspects the machine for trust stores; tests replace it to simulate a distribution.
var LinuxHost = struct {
	DirExists     func(string) bool
	FileExists    func(string) (bool, error)
	ReadFile      func(string) ([]byte, error)
	CommandExists func(string) bool
}{
	DirExists: func(path string) bool {
		info, err := os.Stat(path)
		return err == nil && info.IsDir()
	},
	FileExists: func(path string) (bool, error) {
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if !info.Mode().IsRegular() {
			return false, fmt.Errorf("%s is not a regular file", path)
		}
		return true, nil
	},
	ReadFile: os.ReadFile,
	CommandExists: func(name string) bool {
		if _, err := exec.LookPath(name); err == nil {
			return true
		}
		// sudo's secure_path may include sbin directories absent from the user's PATH: https://www.sudo.ws/docs/man/sudoers.man/#secure_path
		for _, dir := range []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin"} {
			if info, err := os.Stat(path.Join(dir, name)); err == nil && info.Mode().IsRegular() {
				return true
			}
		}
		return false
	},
}

func detectLinuxTrustStore() (linuxTrustStore, error) {
	for _, store := range linuxTrustStores {
		if LinuxHost.CommandExists(store.command[0]) && (store.createDir || LinuxHost.DirExists(store.dir)) {
			return store, nil
		}
	}
	return linuxTrustStore{}, errNoLinuxTrustStore
}

// InstalledLinuxCAPath returns the gohere CA file in a known Linux trust
// store, or "" when none is installed.
func InstalledLinuxCAPath() string {
	for _, path := range linuxCAPaths() {
		if exists, _ := LinuxHost.FileExists(path); exists {
			return path
		}
	}
	return ""
}

// CheckLinuxCAAbsent checks for an anchor when there is no ownership evidence.
func CheckLinuxCAAbsent() error {
	for _, path := range linuxCAPaths() {
		exists, err := LinuxHost.FileExists(path)
		if err != nil {
			return fmt.Errorf("could not inspect Linux CA anchor %s: %w", path, err)
		}
		if exists {
			return fmt.Errorf("no ownership evidence for the Linux CA anchor %s; verify its origin before removing it manually", path)
		}
	}
	return nil
}

func linuxCAPaths() []string {
	var paths []string
	for _, store := range linuxTrustStores {
		candidate := path.Join(store.dir, linuxCAFilename)
		if !slices.Contains(paths, candidate) {
			paths = append(paths, candidate)
		}
	}
	return paths
}

func verifyLinuxCA(path string, fingerprints []string) error {
	data, err := LinuxHost.ReadFile(path)
	if err != nil {
		return fmt.Errorf("could not verify %s, so it was left in place: %w", path, err)
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return fmt.Errorf("%s is not a PEM certificate, so it was left in place; remove it manually if gohere installed it", path)
	}
	if len(bytes.TrimSpace(rest)) > 0 {
		return fmt.Errorf("%s contains unexpected data after the certificate, so it was left in place", path)
	}
	sha256Sum := sha256.Sum256(block.Bytes)
	sha1Sum := sha1.Sum(block.Bytes)
	sha256Hex, sha1Hex := hex.EncodeToString(sha256Sum[:]), hex.EncodeToString(sha1Sum[:])
	for _, fingerprint := range fingerprints {
		if strings.EqualFold(fingerprint, sha256Hex) || strings.EqualFold(fingerprint, sha1Hex) {
			return nil
		}
	}
	return fmt.Errorf("%s is not the certificate authority this gohere installation trusted, so it was left in place; remove it manually if it is no longer needed", path)
}

func refreshLinuxTrust(ctx context.Context, runner CommandRunner, store linuxTrustStore) error {
	return runner.Run(ctx, "sudo", store.command...)
}

func trustLinuxCA(ctx context.Context, runner CommandRunner, caPath string) error {
	store, err := detectLinuxTrustStore()
	if err != nil {
		return err
	}
	target := path.Join(store.dir, linuxCAFilename)
	if store.createDir {
		if err := runner.Run(ctx, "sudo", "mkdir", "-p", store.dir); err != nil {
			return err
		}
	}
	if err := runner.Run(ctx, "sudo", "install", "-m", "0644", caPath, target); err != nil {
		return errors.Join(err, rollbackLinuxCA(ctx, runner, store, target))
	}
	if err := refreshLinuxTrust(ctx, runner, store); err != nil {
		return errors.Join(err, rollbackLinuxCA(ctx, runner, store, target))
	}
	return nil
}

func rollbackLinuxCA(ctx context.Context, runner CommandRunner, store linuxTrustStore, target string) error {
	if err := runner.Run(ctx, "sudo", "rm", "-f", target); err != nil {
		return fmt.Errorf("could not roll back %s; remove it and run sudo %s: %w", target, strings.Join(store.command, " "), err)
	}
	if err := refreshLinuxTrust(ctx, runner, store); err != nil {
		return fmt.Errorf("removed %s but could not refresh the system trust store; run sudo %s: %w", target, strings.Join(store.command, " "), err)
	}
	return nil
}

func untrustLinuxCA(ctx context.Context, runner CommandRunner, fingerprints []string) error {
	if len(fingerprints) == 0 || slices.Contains(fingerprints, "") {
		return fmt.Errorf("certificate fingerprint is required")
	}
	var installed []string
	for _, path := range linuxCAPaths() {
		exists, err := LinuxHost.FileExists(path)
		if err != nil {
			return fmt.Errorf("could not inspect Linux CA anchor %s: %w", path, err)
		}
		if !exists {
			continue
		}
		if err := verifyLinuxCA(path, fingerprints); err != nil {
			return err
		}
		installed = append(installed, path)
	}
	removed := false
	for _, path := range installed {
		if err := runner.Run(ctx, "sudo", "rm", "-f", path); err != nil {
			return err
		}
		removed = true
	}
	store, err := detectLinuxTrustStore()
	if err != nil {
		if removed {
			return fmt.Errorf("removed the gohere CA file, but %w", err)
		}
		return fmt.Errorf("could not refresh system trust after removing the gohere CA: %w", err)
	}
	return refreshLinuxTrust(ctx, runner, store)
}

type CommandRunner interface {
	Run(ctx context.Context, command string, args ...string) error
}

func UntrustCA(ctx context.Context, goos string, runner CommandRunner, fingerprints ...string) error {
	if runner == nil {
		return fmt.Errorf("certificate trust command runner is required")
	}
	for i := range fingerprints {
		fingerprints[i] = strings.TrimSpace(fingerprints[i])
	}
	switch goos {
	case "linux":
		return untrustLinuxCA(ctx, runner, fingerprints)
	case "darwin", "windows":
		if len(fingerprints) == 0 || slices.Contains(fingerprints, "") {
			return fmt.Errorf("certificate fingerprint is required")
		}
		for _, fingerprint := range fingerprints {
			present, err := trustEntryPresent(ctx, goos, fingerprint)
			if err != nil {
				return err
			}
			if !present {
				continue
			}
			if goos == "darwin" {
				err = runner.Run(ctx, "sudo", "security", "delete-certificate", "-Z", fingerprint, "/Library/Keychains/System.keychain")
			} else {
				err = runner.Run(ctx, "certutil", "-f", "-user", "-delstore", "Root", fingerprint)
			}
			if err != nil {
				return err
			}
		}
		return nil
	default:
		return fmt.Errorf("gohere HTTPS uninstall is not supported on %s yet", goos)
	}
}

var queryCommand = func(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

func trustEntryPresent(ctx context.Context, goos, sha1Hex string) (bool, error) {
	var output []byte
	var err error
	if goos == "darwin" {
		output, err = queryCommand(ctx, "security", "find-certificate", "-a", "-Z", "/Library/Keychains/System.keychain")
	} else {
		output, err = queryCommand(ctx, "certutil", "-user", "-store", "Root", sha1Hex)
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return false, ctxErr
	}
	if err == nil {
		if goos == "windows" {
			return true, nil
		}
		for line := range strings.Lines(string(output)) {
			if hash, ok := strings.CutPrefix(strings.TrimSpace(line), "SHA-1 hash:"); ok && strings.EqualFold(strings.TrimSpace(hash), sha1Hex) {
				return true, nil
			}
		}
		return false, nil
	}
	if exit, ok := errors.AsType[*exec.ExitError](err); ok && nativeNotFound(goos, exit.ExitCode(), string(output)) {
		return false, nil
	}
	return false, fmt.Errorf("could not check certificate trust for %s: %w: %s", sha1Hex, err, strings.TrimSpace(string(output)))
}

// errSecItemNotFound: https://developer.apple.com/documentation/security/errsecitemnotfound
// CRYPT_E_NOT_FOUND: https://learn.microsoft.com/en-us/windows/win32/seccrypto/common-hresult-values
func nativeNotFound(goos string, exitCode int, output string) bool {
	if goos == "darwin" {
		return exitCode == 44 && strings.Contains(output, "The specified item could not be found in the keychain.")
	}
	return strings.Contains(output, "CRYPT_E_NOT_FOUND") || strings.Contains(strings.ToLower(output), "0x80092004")
}

func TrustCA(ctx context.Context, goos string, runner CommandRunner, caPath string) error {
	if runner == nil {
		return fmt.Errorf("certificate trust command runner is required")
	}
	switch goos {
	case "linux":
		return trustLinuxCA(ctx, runner, caPath)
	case "darwin":
		return runner.Run(ctx, "sudo", "security", "add-trusted-cert", "-d", "-r", "trustRoot", "-k", "/Library/Keychains/System.keychain", caPath)
	case "windows":
		data, err := os.ReadFile(caPath)
		if err != nil {
			return err
		}
		block, _ := pem.Decode(data)
		if block == nil || block.Type != "CERTIFICATE" {
			return fmt.Errorf("%s is not a PEM certificate", caPath)
		}
		// certutil accepts SHA-1 certificate hashes: https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/certutil#-store
		fingerprint := sha1.Sum(block.Bytes)
		if err := runner.Run(ctx, "certutil", "-user", "-store", "Root", hex.EncodeToString(fingerprint[:])); err == nil {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		return runner.Run(ctx, "certutil", "-f", "-user", "-addstore", "Root", caPath)
	default:
		return fmt.Errorf("gohere HTTPS setup is not supported on %s yet", goos)
	}
}
