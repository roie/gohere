package certtrust

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

type linuxHostSpec struct {
	dirs     []string
	files    map[string]string
	commands []string
}

func simulateLinuxHost(t *testing.T, spec linuxHostSpec) {
	t.Helper()
	old := LinuxHost
	t.Cleanup(func() { LinuxHost = old })
	LinuxHost.DirExists = func(path string) bool { return slices.Contains(spec.dirs, path) }
	LinuxHost.FileExists = func(path string) (bool, error) { _, ok := spec.files[path]; return ok, nil }
	LinuxHost.ReadFile = func(path string) ([]byte, error) {
		content, ok := spec.files[path]
		if !ok {
			return nil, os.ErrNotExist
		}
		return []byte(content), nil
	}
	LinuxHost.CommandExists = func(name string) bool { return slices.Contains(spec.commands, name) }
}

var (
	debianHost = linuxHostSpec{dirs: []string{"/usr/local/share/ca-certificates"}, commands: []string{"update-ca-certificates"}}
	fedoraHost = linuxHostSpec{dirs: []string{"/etc/pki/ca-trust/source/anchors"}, commands: []string{"update-ca-trust"}}
)

func TestTrustCALinuxUsesDetectedTrustStore(t *testing.T) {
	tests := []struct {
		name string
		host linuxHostSpec
		want [][]string
	}{
		{"debian", debianHost, [][]string{
			{"sudo", "install", "-m", "0644", "/tmp/ca.pem", "/usr/local/share/ca-certificates/gohere-local-ca.crt"},
			{"sudo", "update-ca-certificates"},
		}},
		{"debian without ca-certificates directory", linuxHostSpec{commands: []string{"update-ca-certificates"}}, [][]string{
			{"sudo", "mkdir", "-p", "/usr/local/share/ca-certificates"},
			{"sudo", "install", "-m", "0644", "/tmp/ca.pem", "/usr/local/share/ca-certificates/gohere-local-ca.crt"},
			{"sudo", "update-ca-certificates"},
		}},
		{"fedora", fedoraHost, [][]string{
			{"sudo", "install", "-m", "0644", "/tmp/ca.pem", "/etc/pki/ca-trust/source/anchors/gohere-local-ca.crt"},
			{"sudo", "update-ca-trust", "extract"},
		}},
		{"arch", linuxHostSpec{dirs: []string{"/etc/ca-certificates/trust-source/anchors"}, commands: []string{"update-ca-trust"}}, [][]string{
			{"sudo", "install", "-m", "0644", "/tmp/ca.pem", "/etc/ca-certificates/trust-source/anchors/gohere-local-ca.crt"},
			{"sudo", "update-ca-trust", "extract"},
		}},
		{"opensuse", linuxHostSpec{dirs: []string{"/etc/pki/trust/anchors"}, commands: []string{"update-ca-certificates"}}, [][]string{
			{"sudo", "install", "-m", "0644", "/tmp/ca.pem", "/etc/pki/trust/anchors/gohere-local-ca.crt"},
			{"sudo", "update-ca-certificates"},
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			simulateLinuxHost(t, tt.host)
			runner := &recordingRunner{}
			if err := TrustCA(t.Context(), "linux", runner, "/tmp/ca.pem"); err != nil {
				t.Fatal(err)
			}
			runner.want(t, tt.want...)
		})
	}
}

func TestTrustCALinuxWithoutTrustStoreFailsBeforeChangingAnything(t *testing.T) {
	simulateLinuxHost(t, linuxHostSpec{})
	runner := &recordingRunner{}

	err := TrustCA(t.Context(), "linux", runner, "/tmp/ca.pem")
	if !errors.Is(err, errNoLinuxTrustStore) || !strings.Contains(err.Error(), "update-ca-trust") {
		t.Fatalf("err = %v", err)
	}
	runner.want(t)
}

func TestTrustCALinuxRollsBackWhenRefreshFails(t *testing.T) {
	simulateLinuxHost(t, fedoraHost)
	refreshErr := errors.New("update-ca-trust failed")
	runner := &recordingRunner{fail: map[string]error{"update-ca-trust": refreshErr}, failOnce: true}

	err := TrustCA(t.Context(), "linux", runner, "/tmp/ca.pem")
	if !errors.Is(err, refreshErr) {
		t.Fatalf("err = %v", err)
	}
	runner.want(t,
		[]string{"sudo", "install", "-m", "0644", "/tmp/ca.pem", "/etc/pki/ca-trust/source/anchors/gohere-local-ca.crt"},
		[]string{"sudo", "update-ca-trust", "extract"},
		[]string{"sudo", "rm", "-f", "/etc/pki/ca-trust/source/anchors/gohere-local-ca.crt"},
		[]string{"sudo", "update-ca-trust", "extract"},
	)
}

func TestTrustCALinuxRollsBackWhenCopyFails(t *testing.T) {
	simulateLinuxHost(t, debianHost)
	copyErr := errors.New("disk full")
	runner := &recordingRunner{fail: map[string]error{"install": copyErr}}

	err := TrustCA(t.Context(), "linux", runner, "/tmp/ca.pem")
	if !errors.Is(err, copyErr) {
		t.Fatalf("err = %v", err)
	}
	runner.want(t,
		[]string{"sudo", "install", "-m", "0644", "/tmp/ca.pem", "/usr/local/share/ca-certificates/gohere-local-ca.crt"},
		[]string{"sudo", "rm", "-f", "/usr/local/share/ca-certificates/gohere-local-ca.crt"},
		[]string{"sudo", "update-ca-certificates"},
	)
}

const (
	debianCAPath = "/usr/local/share/ca-certificates/gohere-local-ca.crt"
	fedoraCAPath = "/etc/pki/ca-trust/source/anchors/gohere-local-ca.crt"
)

func TestUntrustCALinuxRemovesMatchingCA(t *testing.T) {
	ca, sha256Hex, sha1Hex := testCertificate(t)
	tests := []struct {
		name        string
		host        linuxHostSpec
		fingerprint string
		want        [][]string
	}{
		{"debian with sha256", linuxHostSpec{dirs: debianHost.dirs, commands: debianHost.commands, files: map[string]string{debianCAPath: ca}}, sha256Hex, [][]string{
			{"sudo", "rm", "-f", debianCAPath},
			{"sudo", "update-ca-certificates"},
		}},
		{"fedora with sha1 thumbprint", linuxHostSpec{dirs: fedoraHost.dirs, commands: fedoraHost.commands, files: map[string]string{fedoraCAPath: ca}}, strings.ToUpper(sha1Hex), [][]string{
			{"sudo", "rm", "-f", fedoraCAPath},
			{"sudo", "update-ca-trust", "extract"},
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			simulateLinuxHost(t, tt.host)
			runner := &recordingRunner{}
			if err := UntrustCA(t.Context(), "linux", runner, tt.fingerprint); err != nil {
				t.Fatal(err)
			}
			runner.want(t, tt.want...)
		})
	}
}

func TestUntrustCALinuxPreservesUnverifiedCA(t *testing.T) {
	ours, oursSHA256, _ := testCertificate(t)
	other, _, _ := testCertificate(t)
	tests := []struct {
		name  string
		files map[string]string
		want  string
	}{
		{"mismatched", map[string]string{fedoraCAPath: other}, "is not the certificate authority this gohere installation trusted"},
		{"not a certificate", map[string]string{fedoraCAPath: "garbage"}, "is not a PEM certificate"},
		{"mixed certificates", map[string]string{fedoraCAPath: ours + other}, "unexpected data"},
		{"mismatch in a second store", map[string]string{debianCAPath: ours, fedoraCAPath: other}, fedoraCAPath},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			simulateLinuxHost(t, linuxHostSpec{dirs: fedoraHost.dirs, commands: fedoraHost.commands, files: tt.files})
			runner := &recordingRunner{}

			err := UntrustCA(t.Context(), "linux", runner, oursSHA256)
			if err == nil || !strings.Contains(err.Error(), tt.want) || !strings.Contains(err.Error(), "left in place") {
				t.Fatalf("err = %v", err)
			}
			runner.want(t)
		})
	}
}

func TestUntrustCALinuxFailsClosedOnAnchorInspectionErrors(t *testing.T) {
	ca, fingerprint, _ := testCertificate(t)
	for _, operation := range []string{"stat", "read"} {
		t.Run(operation, func(t *testing.T) {
			simulateLinuxHost(t, linuxHostSpec{dirs: debianHost.dirs, commands: debianHost.commands, files: map[string]string{debianCAPath: ca}})
			if operation == "stat" {
				LinuxHost.FileExists = func(string) (bool, error) { return false, os.ErrPermission }
				if err := CheckLinuxCAAbsent(); !errors.Is(err, os.ErrPermission) {
					t.Fatalf("absence check = %v, want permission error", err)
				}
			} else {
				LinuxHost.ReadFile = func(string) ([]byte, error) { return nil, os.ErrPermission }
			}
			runner := &recordingRunner{}
			if err := UntrustCA(t.Context(), "linux", runner, fingerprint); !errors.Is(err, os.ErrPermission) {
				t.Fatalf("untrust = %v, want permission error", err)
			}
			runner.want(t)
		})
	}
}

func TestUntrustCALinuxWithMissingCAOnlyRefreshes(t *testing.T) {
	_, sha256Hex, _ := testCertificate(t)
	simulateLinuxHost(t, fedoraHost)
	runner := &recordingRunner{}

	if err := UntrustCA(t.Context(), "linux", runner, sha256Hex); err != nil {
		t.Fatal(err)
	}
	runner.want(t, []string{"sudo", "update-ca-trust", "extract"})
}

func TestUntrustCALinuxRequiresFingerprint(t *testing.T) {
	simulateLinuxHost(t, debianHost)
	runner := &recordingRunner{}

	if err := UntrustCA(t.Context(), "linux", runner, " "); err == nil {
		t.Fatal("expected fingerprint error")
	}
	runner.want(t)
}

func testCertificate(t *testing.T) (string, string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	sha256Sum := sha256.Sum256(der)
	sha1Sum := sha1.Sum(der)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), hex.EncodeToString(sha256Sum[:]), hex.EncodeToString(sha1Sum[:])
}

func TestInstalledLinuxCAPathFindsFedoraAnchor(t *testing.T) {
	simulateLinuxHost(t, linuxHostSpec{files: map[string]string{fedoraCAPath: ""}})
	if got := InstalledLinuxCAPath(); got != "/etc/pki/ca-trust/source/anchors/gohere-local-ca.crt" {
		t.Fatalf("path = %q", got)
	}
	simulateLinuxHost(t, linuxHostSpec{})
	if got := InstalledLinuxCAPath(); got != "" {
		t.Fatalf("path = %q, want none", got)
	}
}

func TestTrustCADarwinCommand(t *testing.T) {
	runner := &recordingRunner{}

	if err := TrustCA(context.Background(), "darwin", runner, "/tmp/ca.pem"); err != nil {
		t.Fatal(err)
	}

	runner.want(t, []string{"sudo", "security", "add-trusted-cert", "-d", "-r", "trustRoot", "-k", "/Library/Keychains/System.keychain", "/tmp/ca.pem"})
}

func TestTrustCAWindowsCommand(t *testing.T) {
	for _, installed := range []bool{false, true} {
		t.Run(fmt.Sprint(installed), func(t *testing.T) {
			certificate, _, fingerprint := testCertificate(t)
			caPath := filepath.Join(t.TempDir(), "ca.pem")
			if err := os.WriteFile(caPath, []byte(certificate), 0600); err != nil {
				t.Fatal(err)
			}
			runner := &recordingRunner{}
			if !installed {
				runner.fail = map[string]error{"-user": errors.New("certificate not found")}
			}
			if err := TrustCA(t.Context(), "windows", runner, caPath); err != nil {
				t.Fatal(err)
			}
			commands := [][]string{{"certutil", "-user", "-store", "Root", fingerprint}}
			if !installed {
				commands = append(commands, []string{"certutil", "-f", "-user", "-addstore", "Root", caPath})
			}
			runner.want(t, commands...)
		})
	}
}

func TestUntrustCARemovesOnlyConfirmedPresentEntries(t *testing.T) {
	const darwinDelete = "sudo security delete-certificate -Z ABC123 /Library/Keychains/System.keychain"
	const windowsDelete = "certutil -f -user -delstore Root ABC123"
	tests := []struct {
		name, goos, output string
		exit               int
		missingTool        bool
		canceled           bool
		wantDelete         string
		wantErr            bool
	}{
		{name: "darwin present", goos: "darwin", output: "SHA-1 hash: abc123\n", wantDelete: darwinDelete},
		{name: "darwin other certificates", goos: "darwin", output: "SHA-1 hash: FFFF\n"},
		{name: "darwin empty keychain", goos: "darwin", exit: 44, output: "security: SecKeychainSearchCopyNext: The specified item could not be found in the keychain.\n"},
		{name: "darwin missing keychain", goos: "darwin", exit: 50, output: "security: SecKeychainCopySearchList: The specified keychain could not be found.\n", wantErr: true},
		{name: "darwin unexpected exit", goos: "darwin", exit: 1, output: "The specified item could not be found in the keychain.\n", wantErr: true},
		{name: "windows present", goos: "windows", wantDelete: windowsDelete},
		{name: "windows absent", goos: "windows", exit: 1, output: "CertUtil: -store command FAILED: 0x80092004 (-2146885628 CRYPT_E_NOT_FOUND)\n"},
		{name: "windows access denied", goos: "windows", exit: 1, output: "CertUtil: -store command FAILED: 0x80070005 (WIN32: 5 ERROR_ACCESS_DENIED)\n", wantErr: true},
		{name: "canceled query", goos: "windows", exit: 1, output: "CRYPT_E_NOT_FOUND\n", canceled: true, wantErr: true},
		{name: "missing tool", goos: "darwin", missingTool: true, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			original := queryCommand
			defer func() { queryCommand = original }()
			queryCommand = func(context.Context, string, ...string) ([]byte, error) {
				if tt.missingTool {
					return nil, exec.ErrNotFound
				}
				if tt.canceled {
					cancel()
				}
				cmd := exec.Command(os.Args[0], "-test.run=^TestTrustQueryHelper$")
				cmd.Env = append(os.Environ(), "GOHERE_TRUST_QUERY_OUTPUT="+tt.output, "GOHERE_TRUST_QUERY_EXIT="+strconv.Itoa(tt.exit))
				return cmd.CombinedOutput()
			}
			runner := &recordingRunner{}
			err := UntrustCA(ctx, tt.goos, runner, "ABC123")
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			var deleted []string
			for _, command := range runner.commands {
				deleted = append(deleted, strings.Join(command, " "))
			}
			if tt.wantDelete == "" && len(deleted) != 0 || tt.wantDelete != "" && !slices.Equal(deleted, []string{tt.wantDelete}) {
				t.Fatalf("commands = %q, want delete %q", deleted, tt.wantDelete)
			}
		})
	}
}

func TestTrustQueryHelper(t *testing.T) {
	exit, ok := os.LookupEnv("GOHERE_TRUST_QUERY_EXIT")
	if !ok {
		return
	}
	fmt.Print(os.Getenv("GOHERE_TRUST_QUERY_OUTPUT"))
	code, _ := strconv.Atoi(exit)
	os.Exit(code)
}

type recordingRunner struct {
	commands [][]string
	fail     map[string]error
	failOnce bool
}

func (r *recordingRunner) Run(ctx context.Context, command string, args ...string) error {
	r.commands = append(r.commands, append([]string{command}, args...))
	if len(args) > 0 {
		if err, ok := r.fail[args[0]]; ok {
			if r.failOnce {
				delete(r.fail, args[0])
			}
			return err
		}
	}
	return nil
}

func (r *recordingRunner) want(t *testing.T, commands ...[]string) {
	t.Helper()
	if len(r.commands) != len(commands) {
		t.Fatalf("commands = %#v, want %#v", r.commands, commands)
	}
	for i := range commands {
		if len(r.commands[i]) != len(commands[i]) {
			t.Fatalf("command %d = %#v, want %#v", i, r.commands[i], commands[i])
		}
		for j := range commands[i] {
			if r.commands[i][j] != commands[i][j] {
				t.Fatalf("command %d = %#v, want %#v", i, r.commands[i], commands[i])
			}
		}
	}
}

func TestUntrustLinuxCAWithoutAnchorStillRefreshesOrFails(t *testing.T) {
	simulateLinuxHost(t, fedoraHost)
	runner := &recordingRunner{}
	if err := UntrustCA(t.Context(), "linux", runner, "abc", "def"); err != nil {
		t.Fatal(err)
	}
	runner.want(t, []string{"sudo", "update-ca-trust", "extract"})

	simulateLinuxHost(t, linuxHostSpec{})
	runner = &recordingRunner{}
	if err := UntrustCA(t.Context(), "linux", runner, "abc"); err == nil {
		t.Fatal("finished without confirming system trust was refreshed")
	}
	runner.want(t)
}
