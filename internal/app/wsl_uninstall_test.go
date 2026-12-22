package app

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/roie/gohere/internal/certtrust"
	"github.com/roie/gohere/internal/companion"
	"github.com/roie/gohere/internal/router"
)

func TestUninstallWSLIntegrationRemovesOnlyLocalEdgeWhenCompanionUnavailable(t *testing.T) {
	isolateHome(t)
	certificate, fingerprint := testCA(t)
	stateDir := router.DefaultStateDir()
	integrationDir := filepath.Join(stateDir, wslIntegrationDirname)
	if err := os.MkdirAll(integrationDir, 0700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(integrationDir, "metadata.json"), wslUninstallMetadata(t, fingerprint))
	trustedPath := filepath.Join(t.TempDir(), "gohere-local-ca.crt")
	writeFile(t, trustedPath, certificate)
	fakeWSLUninstallAnchor(t, trustedPath)

	oldFactory := newWindowsCompanionControlFunc
	oldDetectWSL2 := detectWSL2Func
	oldStopEdge := wslStopEdgeFunc
	oldRunner := wslUntrustCARunner
	oldPromptInput := promptInput
	defer func() {
		newWindowsCompanionControlFunc = oldFactory
		detectWSL2Func = oldDetectWSL2
		wslStopEdgeFunc = oldStopEdge
		wslUntrustCARunner = oldRunner
		promptInput = oldPromptInput
	}()
	detectWSL2Func = func() bool { return true }
	newWindowsCompanionControlFunc = func(context.Context) (windowsCompanionControl, error) {
		return nil, errors.New("interop disabled")
	}
	stopped := false
	wslStopEdgeFunc = func(path string) error {
		stopped = path == integrationDir
		return nil
	}
	runner := &wslSetupRecordingRunner{}
	wslUntrustCARunner = runner
	promptInput = strings.NewReader("")
	var output strings.Builder

	if err := uninstallWSLIntegration(t.Context(), &output); err != nil {
		t.Fatal(err)
	}
	if !stopped {
		t.Fatal("WSL edge was not stopped")
	}
	if _, err := os.Stat(integrationDir); !os.IsNotExist(err) {
		t.Fatalf("integration dir remains: %v", err)
	}
	if !strings.Contains(output.String(), "Windows gohere authority kept") ||
		!strings.Contains(output.String(), "interop disabled") {
		t.Fatalf("output = %q", output.String())
	}
	wantCommands := [][]string{
		{"sudo", "rm", "-f", "/usr/local/share/ca-certificates/gohere-local-ca.crt"},
		{"sudo", "update-ca-certificates"},
	}
	if !reflect.DeepEqual(runner.commands, wantCommands) {
		t.Fatalf("commands = %#v, want %#v", runner.commands, wantCommands)
	}
}

func TestUninstallWSLIntegrationSkipsWindowsRemovalWhenRouterNotInstalled(t *testing.T) {
	isolateHome(t)
	integrationDir := filepath.Join(router.DefaultStateDir(), wslIntegrationDirname)
	if err := os.MkdirAll(integrationDir, 0700); err != nil {
		t.Fatal(err)
	}

	oldFactory := newWindowsCompanionControlFunc
	oldDetectWSL2 := detectWSL2Func
	oldStopEdge := wslStopEdgeFunc
	oldPromptInput := promptInput
	defer func() {
		newWindowsCompanionControlFunc = oldFactory
		detectWSL2Func = oldDetectWSL2
		wslStopEdgeFunc = oldStopEdge
		promptInput = oldPromptInput
	}()
	detectWSL2Func = func() bool { return true }
	newWindowsCompanionControlFunc = func(context.Context) (windowsCompanionControl, error) {
		return &testWindowsCompanionControl{installed: false}, nil
	}
	wslStopEdgeFunc = func(string) error { return nil }
	promptInput = strings.NewReader("y\ny\n")
	var output strings.Builder

	if err := uninstallWSLIntegration(t.Context(), &output); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(output.String(), "Remove the shared Windows gohere router too?") {
		t.Fatalf("offered to remove a Windows router that is not installed: %q", output.String())
	}
	if !strings.Contains(output.String(), "No complete Windows gohere router installation was found.") {
		t.Fatalf("output = %q", output.String())
	}
	if _, err := os.Stat(integrationDir); !os.IsNotExist(err) {
		t.Fatalf("integration dir remains: %v", err)
	}
}

type routesFailingAdminClient struct{ fakeAdminClient }

func (routesFailingAdminClient) Routes(context.Context) ([]router.Route, error) {
	return nil, errors.New("connection refused")
}

func TestUninstallWSLIntegrationFinishesLocalCleanupWhenWindowsRoutesUnavailable(t *testing.T) {
	isolateHome(t)
	integrationDir := filepath.Join(router.DefaultStateDir(), wslIntegrationDirname)
	if err := os.MkdirAll(integrationDir, 0700); err != nil {
		t.Fatal(err)
	}

	oldFactory := newWindowsCompanionControlFunc
	oldDetectWSL2 := detectWSL2Func
	oldStopEdge := wslStopEdgeFunc
	oldPromptInput := promptInput
	defer func() {
		newWindowsCompanionControlFunc = oldFactory
		detectWSL2Func = oldDetectWSL2
		wslStopEdgeFunc = oldStopEdge
		promptInput = oldPromptInput
	}()
	detectWSL2Func = func() bool { return true }
	newWindowsCompanionControlFunc = func(context.Context) (windowsCompanionControl, error) {
		return &testWindowsCompanionControl{installed: true, admin: routesFailingAdminClient{}}, nil
	}
	stopped := false
	wslStopEdgeFunc = func(string) error { stopped = true; return nil }
	promptInput = strings.NewReader("y\n")
	var output strings.Builder

	err := uninstallWSLIntegration(t.Context(), &output)

	if err == nil || !strings.Contains(err.Error(), "connection refused") {
		t.Fatalf("err = %v, want Windows route listing failure", err)
	}
	if !stopped {
		t.Fatal("WSL edge was not stopped")
	}
	if _, statErr := os.Stat(integrationDir); !os.IsNotExist(statErr) {
		t.Fatalf("integration dir remains: %v", statErr)
	}
	if !strings.Contains(output.String(), "Windows authority removal failed; WSL cleanup completed.") {
		t.Fatalf("output = %q", output.String())
	}
}

const wslTestCAAnchor = "/usr/local/share/ca-certificates/gohere-local-ca.crt"

func TestUninstallWSLIntegrationRetriesTrustRefreshAfterAnchorRemoval(t *testing.T) {
	certificate, fingerprint := testCA(t)
	integrationDir := fakeWSLUninstall(t)
	metadataPath := filepath.Join(integrationDir, "metadata.json")
	metadata := wslUninstallMetadata(t, fingerprint)
	writeFile(t, metadataPath, metadata)
	writeFile(t, filepath.Join(integrationDir, "windows-ca.pem"), certificate)
	anchorPath := filepath.Join(t.TempDir(), "anchor.crt")
	writeFile(t, anchorPath, certificate)
	fakeWSLUninstallAnchor(t, anchorPath)

	refreshErr := errors.New("interrupted refresh")
	var commands [][]string
	wslUntrustCARunner = wslUninstallRunner(func(_ context.Context, command string, args ...string) error {
		commands = append(commands, append([]string{command}, args...))
		if slices.Equal(args, []string{"rm", "-f", wslTestCAAnchor}) {
			return os.Remove(anchorPath)
		}
		if len(commands) == 2 {
			return refreshErr
		}
		return nil
	})
	var output strings.Builder
	if err := uninstallWSLIntegration(t.Context(), &output); !errors.Is(err, refreshErr) {
		t.Fatalf("first uninstall = %v, want refresh error", err)
	}
	if got, err := os.ReadFile(metadataPath); err != nil || string(got) != metadata {
		t.Fatalf("ownership metadata changed: %q, %v", got, err)
	}
	if got, err := os.ReadFile(filepath.Join(integrationDir, "windows-ca.pem")); err != nil || string(got) != certificate {
		t.Fatalf("ownership certificate changed: %q, %v", got, err)
	}
	if strings.Contains(output.String(), "certificate trust removed") {
		t.Fatalf("reported success after failed refresh: %q", output.String())
	}
	if err := uninstallWSLIntegration(t.Context(), &output); err != nil {
		t.Fatalf("retry = %v", err)
	}
	want := [][]string{{"sudo", "rm", "-f", wslTestCAAnchor}, {"sudo", "update-ca-certificates"}, {"sudo", "update-ca-certificates"}}
	if !slices.EqualFunc(commands, want, slices.Equal) {
		t.Fatalf("commands = %v, want %v", commands, want)
	}
	if _, err := os.Stat(integrationDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("integration dir remains: %v", err)
	}
}

func TestUninstallWSLIntegrationChecksTrustOwnershipEvidence(t *testing.T) {
	certificate, fingerprint := testCA(t)
	newCA, _ := testCA(t)
	unrelatedCA, _ := testCA(t)
	metadata := wslUninstallMetadata(t, fingerprint)
	blankFingerprint := wslUninstallMetadata(t, "")
	remove := []string{"sudo", "rm", "-f", wslTestCAAnchor}
	refresh := []string{"sudo", "update-ca-certificates"}
	tests := []struct {
		name, metadata, savedCA, anchor string
		evidenceDir                     string
		ownerInstance                   bool
		want                            [][]string
		wantErr                         string
	}{
		{name: "metadata only, anchor missing", metadata: metadata, want: [][]string{refresh}},
		{name: "initial setup interrupted", savedCA: certificate, anchor: certificate, want: [][]string{remove, refresh}},
		{name: "initial setup refresh interrupted, anchor missing", savedCA: certificate, want: [][]string{refresh}},
		{name: "missing metadata fingerprint", metadata: blankFingerprint, savedCA: certificate, anchor: certificate, want: [][]string{remove, refresh}},
		{name: "replacement installed before metadata", metadata: metadata, savedCA: newCA, anchor: newCA, want: [][]string{remove, refresh}},
		{name: "replacement staged but not installed", metadata: metadata, savedCA: newCA, anchor: certificate, want: [][]string{remove, refresh}},
		{name: "unknown anchor", anchor: unrelatedCA, wantErr: "ownership"},
		{name: "unrelated anchor", metadata: metadata, savedCA: newCA, anchor: unrelatedCA, wantErr: "left in place"},
		{name: "missing fingerprint and saved CA", metadata: blankFingerprint, wantErr: "ownership"},
		{name: "owner instance without CA evidence", ownerInstance: true, wantErr: "ownership"},
		{name: "malformed fingerprint", metadata: wslUninstallMetadata(t, "broken"), wantErr: "fingerprint"},
		{name: "malformed metadata", metadata: "{", savedCA: certificate, anchor: certificate, wantErr: "metadata.json"},
		{name: "unreadable metadata", evidenceDir: "metadata.json", savedCA: certificate, anchor: certificate, wantErr: "metadata.json"},
		{name: "unreadable saved CA", evidenceDir: "windows-ca.pem", metadata: metadata, anchor: certificate, wantErr: "windows-ca.pem"},
		{name: "invalid saved CA", metadata: metadata, savedCA: "not a certificate", anchor: certificate, wantErr: "windows-ca.pem"},
		{name: "legacy or no installation"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			integrationDir := fakeWSLUninstall(t)
			if tt.metadata != "" {
				writeFile(t, filepath.Join(integrationDir, "metadata.json"), tt.metadata)
			}
			if tt.savedCA != "" {
				writeFile(t, filepath.Join(integrationDir, "windows-ca.pem"), tt.savedCA)
			}
			if tt.evidenceDir != "" {
				if err := os.MkdirAll(filepath.Join(integrationDir, tt.evidenceDir), 0700); err != nil {
					t.Fatal(err)
				}
			}
			if tt.ownerInstance {
				writeFile(t, filepath.Join(integrationDir, "owner-instance"), "owner-1")
			}
			anchorPath := filepath.Join(t.TempDir(), "anchor.crt")
			if tt.anchor != "" {
				writeFile(t, anchorPath, tt.anchor)
			}
			fakeWSLUninstallAnchor(t, anchorPath)
			runner := &wslSetupRecordingRunner{}
			wslUntrustCARunner = runner
			var output strings.Builder

			err := uninstallWSLIntegration(t.Context(), &output)

			if !slices.EqualFunc(runner.commands, tt.want, slices.Equal) {
				t.Errorf("commands = %v, want %v", runner.commands, tt.want)
			}
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want %q", err, tt.wantErr)
				}
				if _, err := os.Stat(integrationDir); err != nil {
					t.Fatalf("integration evidence removed: %v", err)
				}
				if strings.Contains(output.String(), "certificate trust removed") {
					t.Fatalf("reported success after failed cleanup: %q", output.String())
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(integrationDir); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("integration dir remains: %v", err)
			}
			if len(tt.want) == 0 && strings.Contains(output.String(), "certificate trust removed") {
				t.Fatalf("reported removal without ownership evidence: %q", output.String())
			}
		})
	}
}

func fakeWSLUninstall(t *testing.T) string {
	t.Helper()
	isolateHome(t)
	oldFactory, oldDetectWSL2 := newWindowsCompanionControlFunc, detectWSL2Func
	oldStopEdge, oldRunner := wslStopEdgeFunc, wslUntrustCARunner
	t.Cleanup(func() {
		newWindowsCompanionControlFunc, detectWSL2Func = oldFactory, oldDetectWSL2
		wslStopEdgeFunc, wslUntrustCARunner = oldStopEdge, oldRunner
	})
	detectWSL2Func = func() bool { return true }
	newWindowsCompanionControlFunc = func(context.Context) (windowsCompanionControl, error) {
		return &testWindowsCompanionControl{installed: false}, nil
	}
	wslStopEdgeFunc = func(string) error { return nil }
	integrationDir := filepath.Join(router.DefaultStateDir(), wslIntegrationDirname)
	if err := os.MkdirAll(integrationDir, 0700); err != nil {
		t.Fatal(err)
	}
	return integrationDir
}

func fakeWSLUninstallAnchor(t *testing.T, anchorPath string) {
	t.Helper()
	oldHost := certtrust.LinuxHost
	t.Cleanup(func() { certtrust.LinuxHost = oldHost })
	certtrust.LinuxHost.FileExists = func(path string) (bool, error) {
		if path != wslTestCAAnchor {
			return false, nil
		}
		_, err := os.Stat(anchorPath)
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return err == nil, err
	}
	certtrust.LinuxHost.ReadFile = func(path string) ([]byte, error) {
		if path != wslTestCAAnchor {
			return nil, os.ErrNotExist
		}
		return os.ReadFile(anchorPath)
	}
}

func wslUninstallMetadata(t *testing.T, fingerprint string) string {
	t.Helper()
	data, err := json.Marshal(wslIntegrationMetadata{
		ProtocolVersion: companion.ProtocolVersion,
		OwnerInstance:   "owner-1",
		CAFingerprint:   fingerprint,
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

type wslUninstallRunner func(context.Context, string, ...string) error

func (r wslUninstallRunner) Run(ctx context.Context, command string, args ...string) error {
	return r(ctx, command, args...)
}

func isolateHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	return home
}
