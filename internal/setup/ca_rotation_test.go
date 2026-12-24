package setup

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	localcert "github.com/roie/gohere/internal/cert"
	appconfig "github.com/roie/gohere/internal/config"
)

func enableHTTPSIfRequested(ctx context.Context, cfg Config, goos string) error {
	cfg.CurrentBinary = filepath.Join(cfg.StateDir, "cli")
	if err := os.WriteFile(cfg.CurrentBinary, []byte("test"), 0755); err != nil {
		return err
	}
	cfg.CommandRunner = &recordingRunner{}
	return cfg.installBinary(ctx, filepath.Join(cfg.StateDir, "service"), goos)
}

func rotatedCAState(t *testing.T) (string, string) {
	t.Helper()
	stateDir := t.TempDir()
	store := localcert.Store{StateDir: stateDir}
	if _, err := store.EnsureCA(); err != nil {
		t.Fatal(err)
	}
	if err := appconfig.Save(stateDir, appconfig.Config{HTTPS: true}); err != nil {
		t.Fatal(err)
	}
	der, err := store.CurrentCertDER()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(stateDir, "ca", "ca.key")); err != nil {
		t.Fatal(err)
	}
	sum := sha1.Sum(der)
	return stateDir, strings.ToUpper(hex.EncodeToString(sum[:]))
}

func httpsState(t *testing.T, stateDir string) (bool, int) {
	t.Helper()
	cfg, err := appconfig.Load(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	retired, err := localcert.Store{StateDir: stateDir}.RetiredCAs()
	if err != nil {
		t.Fatal(err)
	}
	return cfg.HTTPS, len(retired)
}

func TestHTTPSRepairUntrustsReplacedCAAndRetriesFailures(t *testing.T) {
	stateDir, oldThumbprint := rotatedCAState(t)
	untrustErr := errors.New("certutil failed")
	var untrusted []string
	cfg := Config{
		StateDir: stateDir,
		HTTPS:    true,
		TrustCA:  func(context.Context, string) error { return nil },
		UntrustCA: func(_ context.Context, fingerprint string) error {
			untrusted = append(untrusted, fingerprint)
			return untrustErr
		},
	}
	err := enableHTTPSIfRequested(t.Context(), cfg, "windows")
	if !errors.Is(err, untrustErr) || !strings.Contains(err.Error(), "Run gohere setup again") {
		t.Fatalf("err = %v, want actionable cleanup failure", err)
	}
	if https, retired := httpsState(t, stateDir); https || retired != 1 {
		t.Fatalf("after cleanup failure HTTPS=%v retired=%d; want false and kept", https, retired)
	}

	untrustErr = nil
	if err := enableHTTPSIfRequested(t.Context(), cfg, "windows"); err != nil {
		t.Fatal(err)
	}
	if len(untrusted) != 2 || untrusted[0] != oldThumbprint || untrusted[1] != oldThumbprint {
		t.Fatalf("untrusted = %q, want old thumbprint %s twice", untrusted, oldThumbprint)
	}
	if https, retired := httpsState(t, stateDir); !https || retired != 0 {
		t.Fatalf("after retry HTTPS=%v retired=%d; want true and cleared", https, retired)
	}
}

func TestHTTPSRepairStaysPendingWhenReplacementTrustFails(t *testing.T) {
	stateDir, oldThumbprint := rotatedCAState(t)
	trustErr := errors.New("trust failed")
	cfg := Config{
		StateDir: stateDir,
		HTTPS:    true,
		TrustCA:  func(context.Context, string) error { return trustErr },
		UntrustCA: func(context.Context, string) error {
			t.Fatal("old CA untrusted before the replacement was trusted")
			return nil
		},
	}
	if err := enableHTTPSIfRequested(t.Context(), cfg, "darwin"); !errors.Is(err, trustErr) {
		t.Fatalf("err = %v, want trust failure", err)
	}
	if https, retired := httpsState(t, stateDir); https || retired != 1 {
		t.Fatalf("HTTPS=%v retired=%d; want repair pending", https, retired)
	}
	store := localcert.Store{StateDir: stateDir}
	if needed, err := store.RepairNeeded(); err != nil || !needed {
		t.Fatalf("repair needed = %v, %v; want true", needed, err)
	}
	replacement, err := store.CurrentCertDER()
	if err != nil {
		t.Fatal(err)
	}
	trusted := false
	cfg.TrustCA = func(context.Context, string) error { trusted = true; return nil }
	var untrusted []string
	cfg.UntrustCA = func(_ context.Context, fingerprint string) error {
		if !trusted {
			t.Fatal("old CA untrusted before replacement trust succeeded")
		}
		untrusted = append(untrusted, fingerprint)
		return nil
	}
	if err := enableHTTPSIfRequested(t.Context(), cfg, "darwin"); err != nil {
		t.Fatal(err)
	}
	if https, retired := httpsState(t, stateDir); !trusted || !https || retired != 0 {
		t.Fatalf("after retry trusted=%v HTTPS=%v retired=%d", trusted, https, retired)
	}
	if len(untrusted) != 1 || untrusted[0] != oldThumbprint {
		t.Fatalf("untrusted = %q, want only old thumbprint %s", untrusted, oldThumbprint)
	}
	current, err := store.CurrentCertDER()
	if err != nil || !bytes.Equal(current, replacement) {
		t.Fatalf("retry replaced the pending CA: %v", err)
	}
	if needed, err := store.RepairNeeded(); err != nil || needed {
		t.Fatalf("repair needed = %v, %v; want false", needed, err)
	}
}

func TestLinuxHTTPSRepairReplacesFixedAnchorWithoutUntrust(t *testing.T) {
	stateDir, _ := rotatedCAState(t)
	trusted := false
	cfg := Config{
		StateDir:  stateDir,
		HTTPS:     true,
		TrustCA:   func(context.Context, string) error { trusted = true; return nil },
		UntrustCA: func(context.Context, string) error { t.Fatal("Linux untrusted a retired CA"); return nil },
	}
	if err := enableHTTPSIfRequested(t.Context(), cfg, "linux"); err != nil {
		t.Fatal(err)
	}
	if https, retired := httpsState(t, stateDir); !trusted || !https || retired != 0 {
		t.Fatalf("trusted=%v HTTPS=%v retired=%d", trusted, https, retired)
	}
}

func TestHTTPSRepairRefusesToReplaceMissingCertificate(t *testing.T) {
	for _, tc := range []struct {
		name      string
		https     bool
		remaining string
	}{
		{"missing CA directory", true, ""},
		{"key remains", false, "ca.key"},
		{"fingerprint remains", false, "fingerprint"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := appconfig.Save(dir, appconfig.Config{HTTPS: tc.https}); err != nil {
				t.Fatal(err)
			}
			if tc.remaining != "" {
				if err := os.Mkdir(filepath.Join(dir, "ca"), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, "ca", tc.remaining), []byte("original"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			cfg := Config{StateDir: dir, HTTPS: true, TrustCA: func(context.Context, string) error {
				t.Fatal("trusted a replacement without identifying the old CA")
				return nil
			}}
			for range 2 {
				err := enableHTTPSIfRequested(t.Context(), cfg, "windows")
				if !errors.Is(err, localcert.ErrUnidentifiableCA) || !strings.Contains(err.Error(), "ca.pem") {
					t.Fatalf("repair error = %v, want missing certificate guidance", err)
				}
			}
			if _, err := os.Stat(filepath.Join(dir, "ca", "ca.pem")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("unexpected replacement certificate: %v", err)
			}
		})
	}
}

func TestHTTPSRepairStopsAtUnidentifiableCertificate(t *testing.T) {
	stateDir := t.TempDir()
	caPath := filepath.Join(stateDir, "ca", "ca.pem")
	if err := os.MkdirAll(filepath.Dir(caPath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(caPath, []byte("corrupt"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := appconfig.Save(stateDir, appconfig.Config{HTTPS: true}); err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		StateDir: stateDir,
		HTTPS:    true,
		TrustCA:  func(context.Context, string) error { t.Fatal("trusted after an unidentifiable CA"); return nil },
	}
	err := enableHTTPSIfRequested(t.Context(), cfg, "windows")
	if !errors.Is(err, localcert.ErrUnidentifiableCA) || !strings.Contains(err.Error(), "remove only the ones you confirm") || !strings.Contains(err.Error(), caPath) {
		t.Fatalf("err = %v, want manual cleanup guidance", err)
	}
	if data, _ := os.ReadFile(caPath); string(data) != "corrupt" {
		t.Fatal("unidentifiable certificate was overwritten")
	}
	if https, _ := httpsState(t, stateDir); https {
		t.Fatal("HTTPS left enabled for an unrepaired CA")
	}
}

func TestHTTPSRepairIgnoresAbandonedArchiveStagingFile(t *testing.T) {
	stateDir, _ := rotatedCAState(t)
	staging := filepath.Join(stateDir, "ca", "retired", strings.Repeat("a", 64)+".pem.42.tmp")
	if err := os.MkdirAll(filepath.Dir(staging), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(staging, []byte("partial"), 0644); err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		StateDir:  stateDir,
		HTTPS:     true,
		TrustCA:   func(context.Context, string) error { return nil },
		UntrustCA: func(context.Context, string) error { return nil },
	}
	if err := enableHTTPSIfRequested(t.Context(), cfg, "windows"); err != nil {
		t.Fatal(err)
	}
	if https, retired := httpsState(t, stateDir); !https || retired != 0 {
		t.Fatalf("HTTPS=%v retired=%d; want repaired", https, retired)
	}
}
