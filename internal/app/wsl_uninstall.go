package app

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/roie/gohere/internal/certtrust"
	"github.com/roie/gohere/internal/router"
	"github.com/roie/gohere/internal/wsledge"
)

var (
	wslStopEdgeFunc                            = wsledge.Stop
	wslUntrustCARunner certtrust.CommandRunner = appCommandRunner{}
)

func uninstallWSLIntegration(ctx context.Context, stdout io.Writer) error {
	if stdout == nil {
		stdout = io.Discard
	}
	stateDir := router.DefaultStateDir()
	integrationDir := filepath.Join(stateDir, wslIntegrationDirname)

	removedWindows := false
	attemptedWindowsRemoval := false
	var windowsRemovalErr error
	resolved, companionErr := openWindowsCompanion(ctx, "control.routes", "control.uninstall")
	windowsInstalled := companionErr == nil && resolved.Info.RouterInstalled
	if windowsInstalled && confirmPrompt(stdout, "Remove the shared Windows gohere router too? [y/N] ") {
		attemptedWindowsRemoval = true
		routes, err := resolved.Control.Routes(ctx)
		switch {
		case err != nil:
			windowsRemovalErr = windowsCompanionUnavailableError(fmt.Errorf("could not list Windows routes, so the Windows router was kept: %w", err))
		case len(routes) > 0:
			return fmt.Errorf("the shared Windows authority still has %d route%s; stop or prune them before removing it", len(routes), pluralS(len(routes)))
		default:
			removeState := confirmPrompt(stdout, "Remove Windows routes, token, and logs too? [y/N] ")
			output, err := resolved.Control.Uninstall(ctx, removeState)
			if err != nil {
				windowsRemovalErr = windowsCompanionUnavailableError(err)
			} else {
				fmt.Fprint(stdout, output)
				removedWindows = true
			}
		}
	}

	if err := wslStopEdgeFunc(integrationDir); err != nil {
		return err
	}
	removedTrust, err := untrustWSLIntegrationCA(ctx, stateDir)
	if err != nil {
		return fmt.Errorf("could not remove WSL certificate trust; integration state was kept: %w", err)
	}
	if err := os.RemoveAll(integrationDir); err != nil {
		return err
	}
	if removedTrust {
		fmt.Fprintln(stdout, "gohere WSL edge and certificate trust removed.")
	} else {
		fmt.Fprintln(stdout, "gohere WSL edge removed; no local certificate trust was identified.")
	}
	if windowsRemovalErr != nil {
		fmt.Fprintln(stdout, "Windows authority removal failed; WSL cleanup completed.")
		return windowsRemovalErr
	}
	if !removedWindows {
		if attemptedWindowsRemoval {
			fmt.Fprintln(stdout, "Windows gohere authority may require cleanup.")
		} else if companionErr == nil && !windowsInstalled {
			fmt.Fprintln(stdout, "No complete Windows gohere router installation was found.")
		} else {
			fmt.Fprintln(stdout, "Windows gohere authority kept.")
		}
	}
	if companionErr != nil {
		fmt.Fprintf(stdout, "Windows authority could not be inspected: %v\n", companionErr)
	}
	return nil
}

func untrustWSLIntegrationCA(ctx context.Context, stateDir string) (bool, error) {
	integrationDir := filepath.Join(stateDir, wslIntegrationDirname)
	metadata, metadataErr := loadWSLIntegrationMetadata(stateDir)
	if metadataErr != nil && !errors.Is(metadataErr, os.ErrNotExist) {
		return false, fmt.Errorf("read WSL integration metadata.json: %w", metadataErr)
	}
	var fingerprints []string
	if fingerprint := strings.ToLower(strings.TrimSpace(metadata.CAFingerprint)); fingerprint != "" {
		decoded, err := hex.DecodeString(fingerprint)
		if err != nil || len(decoded) != sha256.Size {
			return false, errors.New("invalid CA fingerprint in WSL integration metadata.json")
		}
		fingerprints = append(fingerprints, fingerprint)
	}

	caPath := filepath.Join(integrationDir, "windows-ca.pem")
	certificate, err := os.ReadFile(caPath)
	switch {
	case err == nil:
		fingerprint, err := certificateFingerprint(string(certificate))
		if err != nil {
			return false, fmt.Errorf("read WSL CA %s: %w", caPath, err)
		}
		if !slices.Contains(fingerprints, fingerprint) {
			fingerprints = append(fingerprints, fingerprint)
		}
	case !errors.Is(err, os.ErrNotExist):
		return false, err
	}
	if len(fingerprints) > 0 {
		if err := certtrust.UntrustCA(ctx, "linux", wslUntrustCARunner, fingerprints...); err != nil {
			return false, err
		}
		return true, nil
	}

	_, ownerErr := os.Lstat(filepath.Join(integrationDir, "owner-instance"))
	if ownerErr != nil && !errors.Is(ownerErr, os.ErrNotExist) {
		return false, ownerErr
	}
	if metadataErr == nil || ownerErr == nil {
		return false, errors.New("missing CA ownership evidence; restore the integration's windows-ca.pem or original CA fingerprint and retry")
	}
	return false, certtrust.CheckLinuxCAAbsent()
}

func confirmPrompt(output io.Writer, prompt string) bool {
	fmt.Fprint(output, prompt)
	answer, _ := bufio.NewReader(promptInput).ReadString('\n')
	answer = strings.ToLower(strings.TrimSpace(answer))
	return answer == "y" || answer == "yes"
}
