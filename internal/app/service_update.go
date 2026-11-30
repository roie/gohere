package app

import (
	"bytes"
	"crypto/sha256"
	"io"
	"os"
	"path/filepath"
	"runtime"

	"github.com/roie/gohere/internal/router"
)

var installedServiceOutdatedFunc = installedServiceOutdated

const outdatedServiceNotice = "The gohere service is from a different gohere version. Run gohere setup to update it.\n"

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
