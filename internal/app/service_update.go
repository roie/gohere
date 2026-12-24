package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/roie/gohere/internal/router"
	"github.com/roie/gohere/internal/setup"
)

var Version = "dev"

var installedServiceOutdatedFunc = installedServiceOutdated
var serviceVersionFunc = serviceVersion
var errUpdateDeferred = errors.New("service update deferred")

type releaseVersion [3]uint64

func serviceVersion(ctx context.Context, path string) string {
	versionCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(versionCtx, path, "--version")
	cmd.WaitDelay = time.Second
	output, err := cmd.Output()
	if err != nil {
		return ""
	}
	return string(output)
}

func serviceUpgradeNeeded(ctx context.Context, path, current string) bool {
	if _, ok := parseReleaseVersion(current); !ok {
		return false
	}
	return shouldUpgradeService(current, serviceVersionFunc(ctx, path))
}

func shouldUpgradeService(currentVersion, installedVersion string) bool {
	current, currentOK := parseReleaseVersion(currentVersion)
	installed, installedOK := parseReleaseVersion(installedVersion)
	return currentOK && installedOK && slices.Compare(current[:], installed[:]) > 0
}

func parseReleaseVersion(value string) (releaseVersion, bool) {
	value = strings.TrimSpace(value)
	value = strings.TrimPrefix(value, "gohere ")
	value = strings.TrimPrefix(value, "v")
	parts := strings.Split(value, ".")
	if len(parts) != 3 {
		return releaseVersion{}, false
	}
	var parsed releaseVersion
	for index, part := range parts {
		if part == "" || len(part) > 1 && part[0] == '0' {
			return releaseVersion{}, false
		}
		component, err := strconv.ParseUint(part, 10, 64)
		if err != nil {
			return releaseVersion{}, false
		}
		parsed[index] = component
	}
	return parsed, true
}

func nativeUpgradeNeeded(ctx context.Context) bool {
	stable := filepath.Join(router.DefaultStateDir(), "bin", stableBinaryName(runtime.GOOS))
	return serviceUpgradeNeeded(ctx, stable, Version)
}

func routerInUse(ctx context.Context, client adminClient) (bool, error) {
	routes, err := client.Routes(ctx)
	if err != nil {
		return false, fmt.Errorf("could not check for running projects before updating gohere: %w", err)
	}
	now := time.Now()
	return slices.ContainsFunc(routes, func(r router.Route) bool {
		return !router.RouteLeaseExpired(r, now) && !router.RouteReservationExpired(r, now)
	}), nil
}

func updateService(ctx context.Context, out io.Writer, health func(context.Context) error, requireHTTPSSetup bool) error {
	if !nativeUpgradeNeeded(ctx) {
		if requireHTTPSSetup {
			return errors.New("cannot safely replace the installed gohere service to enable HTTPS. Use the matching CLI or run gohere setup explicitly")
		}
		return ctx.Err()
	}
	client, err := defaultAdminClientFunc()
	if err != nil {
		return localRouterControlError(runtime.GOOS, router.DefaultStateDir())
	}
	checkIdle := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		busy, err := routerInUse(ctx, client)
		if err != nil {
			return err
		}
		if busy {
			if requireHTTPSSetup {
				return errors.New("gohere needs to restart the service to enable HTTPS. Stop the running projects and try again")
			}
			return errUpdateDeferred
		}
		return nil
	}
	if err := checkIdle(); err != nil {
		if errors.Is(err, errUpdateDeferred) {
			return nil
		}
		return err
	}
	if requireHTTPSSetup {
		if file, ok := promptInput.(*os.File); ok && !isTerminalOutput(file) {
			return errors.New("gohere needs permission to enable HTTPS. Run gohere in a terminal")
		}
		if err := confirmSetup(out); err != nil {
			return err
		}
	}
	cfg := setup.Config{HTTPS: requireHTTPSSetup, BeforeReplace: func() error {
		if !nativeUpgradeNeeded(ctx) {
			return errUpdateDeferred
		}
		if err := checkIdle(); err != nil {
			return err
		}
		return serviceStopFunc(ctx)
	}}
	err = setupForGOOS(ctx, runtimeGOOS(), cfg)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if errors.Is(err, errUpdateDeferred) {
		if requireHTTPSSetup {
			return errors.New("the installed service changed before HTTPS setup. Run gohere again")
		}
		return nil
	}
	if !requireHTTPSSetup && errors.Is(err, setup.ErrPortPermission) {
		fmt.Fprintln(out, "Could not grant port access. Keeping the current gohere service.")
		return nil
	}
	if err != nil {
		return err
	}
	return waitForSetupRouter(ctx, health)
}

func installedServiceOutdated() bool {
	if detectWSLFunc() {
		return false
	}
	current, err := os.Executable()
	if err != nil {
		return false
	}
	return serviceBinaryOutdated(current, filepath.Join(router.DefaultStateDir(), "bin", stableBinaryName(runtime.GOOS)))
}

func serviceBinaryOutdated(current, stable string) bool {
	currentInfo, err := os.Stat(current)
	if err != nil {
		return false
	}
	stableInfo, err := os.Stat(stable)
	if err != nil {
		return false
	}
	if os.SameFile(currentInfo, stableInfo) {
		return false
	}
	if currentInfo.Size() != stableInfo.Size() {
		return true
	}
	currentSum, err := fileSHA256(current)
	if err != nil {
		return false
	}
	stableSum, err := fileSHA256(stable)
	return err == nil && !bytes.Equal(currentSum, stableSum)
}

func fileSHA256(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return nil, err
	}
	return hash.Sum(nil), nil
}
