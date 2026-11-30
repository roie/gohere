package app

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
)

type processState int

const (
	processUnknown processState = iota
	processMatched
	processMismatched
	processAbsent
)

func (s processState) String() string {
	switch s {
	case processMatched:
		return "matched"
	case processMismatched:
		return "mismatched"
	case processAbsent:
		return "absent"
	default:
		return "unknown"
	}
}

type routerProcess interface {
	Inspect(stableBinary string) (processState, error)
	Terminate() error
	Close() error
}

// KERN_PROCARGS2 prefixes the executable path with argc: https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_sysctl.c
func parseProcArgs2Path(buf []byte) (string, error) {
	if len(buf) <= 4 {
		return "", errors.New("kern.procargs2 buffer is too short")
	}
	path, _, found := bytes.Cut(buf[4:], []byte{0})
	if !found {
		return "", errors.New("kern.procargs2 executable path is not terminated")
	}
	if len(path) == 0 {
		return "", errors.New("kern.procargs2 executable path is empty")
	}
	return string(path), nil
}

func compareUnixExecutable(exe, stableBinary string) (processState, error) {
	resolvedExe, err := resolveExecutablePath(exe)
	if err != nil {
		return processUnknown, err
	}
	resolvedStable, err := resolveExecutablePath(stableBinary)
	if err != nil {
		return processUnknown, err
	}
	if resolvedExe == resolvedStable {
		return processMatched, nil
	}
	exeInfo, err := os.Stat(resolvedExe)
	if err != nil {
		return processUnknown, err
	}
	stableInfo, err := os.Stat(resolvedStable)
	if err != nil {
		return processUnknown, err
	}
	if os.SameFile(exeInfo, stableInfo) {
		return processMatched, nil
	}
	return processMismatched, nil
}

func resolveExecutablePath(path string) (string, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if err == nil {
		return resolved, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	dir, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, filepath.Base(path)), nil
}

// Unlinked executables gain a " (deleted)" suffix: https://man7.org/linux/man-pages/man5/proc_pid_exe.5.html
func linuxExecutableLink(target string, lstat func(string) (os.FileInfo, error)) string {
	trimmed, deleted := strings.CutSuffix(target, " (deleted)")
	if !deleted {
		return target
	}
	if _, err := lstat(target); err == nil {
		return target
	}
	return trimmed
}

func windowsExecutableMatches(exe, stableBinary string) bool {
	if strings.EqualFold(exe, stableBinary) {
		return true
	}
	exeDir, exeBase := splitWindowsPath(exe)
	stableDir, stableBase := splitWindowsPath(stableBinary)
	if stableBase == "" || !strings.EqualFold(exeDir, stableDir) {
		return false
	}
	exeBase = strings.ToLower(exeBase)
	prefix := strings.ToLower(stableBase) + "."
	return strings.HasPrefix(exeBase, prefix) && strings.HasSuffix(exeBase, ".bak") && len(exeBase) > len(prefix)+len(".bak")
}

func splitWindowsPath(path string) (dir, base string) {
	i := strings.LastIndexAny(path, `\/`)
	return path[:i+1], path[i+1:]
}
