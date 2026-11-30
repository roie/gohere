//go:build linux || darwin

package app

import (
	"errors"
	"os"
	"syscall"
)

type unixRouterProcess struct {
	pid     int
	process *os.Process
}

// Where supported, Go uses pidfds to avoid PID-reuse races: https://github.com/golang/go/blob/go1.27.3/src/os/pidfd_linux.go
func openRouterProcess(pid int) routerProcess {
	process, _ := os.FindProcess(pid)
	return &unixRouterProcess{pid: pid, process: process}
}

func (p *unixRouterProcess) exists() (bool, error) {
	err := p.process.Signal(syscall.Signal(0))
	switch {
	case err == nil, errors.Is(err, syscall.EPERM):
		return true, nil
	case errors.Is(err, os.ErrProcessDone), errors.Is(err, syscall.ESRCH):
		return false, nil
	default:
		return false, err
	}
}

func (p *unixRouterProcess) Inspect(stableBinary string) (processState, error) {
	alive, err := p.exists()
	if err != nil {
		return processUnknown, err
	}
	if !alive {
		return processAbsent, nil
	}
	state, inspectErr := processUnknown, error(nil)
	if exe, err := processExecutable(p.pid); err != nil {
		state, inspectErr = inspectUnreadableExecutable(p.pid, stableBinary, err)
	} else {
		state, inspectErr = compareUnixExecutable(exe, stableBinary)
	}
	// /proc executable lookup uses a numeric PID, not the pidfd: https://man7.org/linux/man-pages/man5/proc_pid_exe.5.html
	alive, err = p.exists()
	if err != nil {
		return processUnknown, errors.Join(inspectErr, err)
	}
	if !alive {
		return processAbsent, nil
	}
	return state, inspectErr
}

func (p *unixRouterProcess) Terminate() error {
	return p.process.Signal(syscall.SIGTERM)
}

func (p *unixRouterProcess) Close() error {
	return p.process.Release()
}
