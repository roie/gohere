package setup

import (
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
	stateDir, _ := rotatedCAState(t)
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
	if needed, err := (localcert.Store{StateDir: stateDir}).RepairNeeded(); err != nil || !needed {
		t.Fatalf("repair needed = %v, %v; want true", needed, err)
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
