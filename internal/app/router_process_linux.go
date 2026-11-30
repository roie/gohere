package app

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func processExecutable(pid int) (string, error) {
	target, err := os.Readlink(filepath.Join("/proc", strconv.Itoa(pid), "exe"))
	if err != nil {
		return "", err
	}
	return linuxExecutableLink(target, os.Lstat), nil
}

// File capabilities make the router non-dumpable, which fails the ptrace access
// check guarding /proc/PID/exe: https://man7.org/linux/man-pages/man5/proc_pid_exe.5.html
func inspectUnreadableExecutable(pid int, stableBinary string, exeErr error) (processState, error) {
	if !errors.Is(exeErr, os.ErrPermission) {
		return processUnknown, exeErr
	}
	dir := filepath.Join("/proc", strconv.Itoa(pid))
	status, err := os.ReadFile(filepath.Join(dir, "status"))
	if err != nil {
		return processUnknown, errors.Join(exeErr, err)
	}
	cmdline, err := os.ReadFile(filepath.Join(dir, "cmdline"))
	if err != nil {
		return processUnknown, errors.Join(exeErr, err)
	}
	state := nondumpableRouterState(string(status), string(cmdline), stableBinary, os.Getuid())
	if state == processUnknown {
		return processUnknown, exeErr
	}
	return state, nil
}

func nondumpableRouterState(status, cmdline, stableBinary string, uid int) processState {
	if !runsAsUser(status, uid) {
		return processUnknown
	}
	if cmdline != stableBinary+"\x00service\x00run\x00" {
		return processMismatched
	}
	return processMatched
}

func runsAsUser(status string, uid int) bool {
	want := strconv.Itoa(uid)
	for line := range strings.SplitSeq(status, "\n") {
		if ids, ok := strings.CutPrefix(line, "Uid:"); ok {
			fields := strings.Fields(ids)
			return len(fields) == 4 && fields[0] == want && fields[1] == want
		}
	}
	return false
}
