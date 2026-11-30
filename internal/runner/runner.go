package runner

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/roie/gohere/internal/project"
)

type Config struct {
	Command             []string
	Dir                 string
	Env                 []string
	ChosenPort          int
	ListenHost          string
	RequireDetectedPort bool
	Stdout              io.Writer
	Stderr              io.Writer
	StartupTimeout      time.Duration
	ReachabilityTimeout time.Duration
}

type Result struct {
	Port     int
	ctx      context.Context
	cmd      *exec.Cmd
	done     chan struct{}
	detected chan int
	config   Config
	waitErr  error
}

const defaultChosenPortStartupDeadline = 60 * time.Second

func (r *Result) Stop() error {
	if r == nil || r.cmd == nil || r.cmd.Process == nil {
		return nil
	}
	if err := terminateProcessTree(r.cmd); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return err
	}
	<-r.done
	return nil
}

func (r *Result) Wait() error {
	if r == nil || r.done == nil {
		return nil
	}
	<-r.done
	if r.waitErr != nil && r.ctx != nil && r.ctx.Err() != nil {
		return nil
	}
	return r.waitErr
}

func (r *Result) PID() int {
	if r == nil || r.cmd == nil || r.cmd.Process == nil {
		return 0
	}
	return r.cmd.Process.Pid
}

func ChooseFreePort() (int, error) {
	return ChooseFreePortForHost("127.0.0.1")
}

func ChooseFreePortForHost(host string) (int, error) {
	if host == "" {
		host = "127.0.0.1"
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
	if err != nil {
		return 0, err
	}
	defer ln.Close()

	return listenerPort(ln)
}

func listenerPort(ln net.Listener) (int, error) {
	addr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		return 0, fmt.Errorf("listener address %s is not TCP", ln.Addr())
	}
	return addr.Port, nil
}

func ChildEnv(base []string, port int) []string {
	return ChildEnvForHost(base, port, "127.0.0.1")
}

func ChildEnvForHost(base []string, port int, host string) []string {
	if host == "" {
		host = "127.0.0.1"
	}
	portValue := strconv.Itoa(port)
	overrides := map[string]string{
		"PORT":      portValue,
		"HOST":      host,
		"NUXT_PORT": portValue,
		"NUXT_HOST": host,
	}

	out := make([]string, 0, len(base)+len(overrides))
	seen := make(map[string]bool, len(overrides))
	for _, item := range base {
		key, _, ok := strings.Cut(item, "=")
		if !ok {
			out = append(out, item)
			continue
		}
		if value, ok := overrides[key]; ok {
			out = append(out, key+"="+value)
			seen[key] = true
			continue
		}
		out = append(out, item)
	}

	for _, key := range []string{"PORT", "HOST", "NUXT_PORT", "NUXT_HOST"} {
		if !seen[key] {
			out = append(out, key+"="+overrides[key])
		}
	}
	// Astro backgrounds itself under detected agents; gohere supervises its child in the foreground.
	// https://github.com/withastro/astro/blob/astro@7.4.13/packages/astro/src/cli/server.ts#L51-L61
	for _, key := range []string{"ASTRO_DEV_BACKGROUND", "ASTRO_PREVIEW_BACKGROUND"} {
		if !slices.ContainsFunc(base, func(item string) bool { return strings.HasPrefix(item, key+"=") }) {
			out = append(out, key+"=0")
		}
	}
	return out
}

func HasExplicitPortOrHostFlag(command string) bool {
	return HasExplicitPortFlag(command) || HasExplicitHostFlag(command)
}

func HasExplicitPortFlag(command string) bool {
	for _, field := range commandWords(command) {
		switch field {
		case "--port", "-p":
			return true
		}
		if strings.HasPrefix(field, "--port=") {
			return true
		}
		if strings.HasPrefix(field, "-p") && len(field) > 2 {
			port, err := strconv.Atoi(strings.TrimPrefix(field, "-p"))
			if err == nil && port > 0 && port <= 65535 {
				return true
			}
		}
	}
	return false
}

func ExplicitPort(command string) (int, bool) {
	fields := commandWords(command)
	for i, field := range fields {
		value := ""
		switch {
		case field == "--port" || field == "-p":
			if i+1 < len(fields) {
				value = fields[i+1]
			}
		case strings.HasPrefix(field, "--port="):
			value = strings.TrimPrefix(field, "--port=")
		case strings.HasPrefix(field, "-p") && len(field) > 2:
			value = strings.TrimPrefix(field, "-p")
		}
		port, err := strconv.Atoi(value)
		if err == nil && port > 0 && port <= 65535 {
			return port, true
		}
	}
	return 0, false
}

func HasExplicitHostFlag(command string) bool {
	for _, field := range commandWords(command) {
		switch field {
		case "--host", "--hostname":
			return true
		}
		if strings.HasPrefix(field, "--host=") ||
			strings.HasPrefix(field, "--hostname=") {
			return true
		}
	}
	return false
}

func InjectPortArgs(command string, port int, portFlag string) []string {
	return InjectPortArgsForHost(command, port, portFlag, "127.0.0.1")
}

func InjectPortArgsForHost(command string, port int, portFlag string, host string) []string {
	if host == "" {
		host = "127.0.0.1"
	}
	explicitHost := HasExplicitHostFlag(command)
	tool := firstCommandWord(command)
	if HasExplicitPortFlag(command) {
		if !explicitHost && supportsExplicitHostArg(tool, command) {
			return []string{"--", "--host", host}
		}
		return nil
	}

	portValue := strconv.Itoa(port)
	if portFlag != "" {
		return []string{"--", portFlag, portValue}
	}

	args := []string{"--"}
	if !explicitHost {
		args = append(args, "--host", host)
	}
	switch {
	case isViteLikeTool(tool):
		// Vite-like tools get --strictPort because gohere already selected a free port.
		return append(args, "--port", portValue, "--strictPort")
	case tool == "next":
		return []string{"--", "-p", portValue}
	case tool == "rsbuild" && supportsExplicitHostArg(tool, command):
		return append(args, "--port", portValue, "--strict-port")
	case supportsExplicitHostArg(tool, command):
		return append(args, "--port", portValue)
	case tool == "wrangler":
		return []string{"--", "--port", portValue}
	default:
		return nil
	}
}

func InjectBrowserArgs(command string, args []string) []string {
	tool := firstCommandWord(command)
	supported := isViteLikeTool(tool)
	switch tool {
	case "webpack", "webpack-cli", "webpack-dev-server", "rspack", "rsbuild":
		supported = supportsExplicitHostArg(tool, command)
	}
	if !supported {
		return args
	}
	if len(args) == 0 {
		args = []string{"--"}
	}
	return append(args, "--no-open")
}

func supportsExplicitHostArg(tool, command string) bool {
	if isViteLikeTool(tool) || tool == "nuxt" {
		return true
	}
	words := commandWords(command)
	subcommand := ""
	if len(words) > 1 {
		subcommand = words[1]
	}
	switch tool {
	case "ng", "vue-cli-service":
		return subcommand == "serve"
	case "webpack", "webpack-cli":
		return subcommand == "serve"
	case "webpack-dev-server":
		return true
	case "rspack":
		return subcommand == "dev" || subcommand == "serve" || subcommand == "s" || subcommand == "preview"
	case "rsbuild":
		return subcommand == "" || strings.HasPrefix(subcommand, "-") || subcommand == "dev" || subcommand == "preview"
	case "parcel":
		return subcommand != "build" && subcommand != "watch" && subcommand != "help"
	default:
		return false
	}
}

func isViteLikeTool(tool string) bool {
	return tool == "vite" || tool == "svelte-kit" || tool == "astro" || tool == "vp"
}

func BuildScriptCommand(pm project.PackageManager, script string, extraArgs []string) []string {
	var cmd []string
	switch pm {
	case project.PackageManagerPNPM:
		cmd = []string{"pnpm", "run", script}
		extraArgs = trimArgSeparator(extraArgs)
	case project.PackageManagerYarn:
		cmd = []string{"yarn", script}
		extraArgs = trimArgSeparator(extraArgs)
	case project.PackageManagerBun:
		cmd = []string{"bun", "run", script}
		extraArgs = trimArgSeparator(extraArgs)
	default:
		cmd = []string{"npm", "run", script}
	}
	return append(cmd, extraArgs...)
}

func trimArgSeparator(args []string) []string {
	if len(args) > 0 && args[0] == "--" {
		return args[1:]
	}
	return args
}

func Start(ctx context.Context, cfg Config) (*Result, error) {
	result, err := Launch(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if err := result.WaitReady(); err != nil {
		return nil, err
	}
	return result, nil
}

func Launch(ctx context.Context, cfg Config) (*Result, error) {
	if len(cfg.Command) == 0 {
		return nil, errors.New("command is required")
	}
	if cfg.StartupTimeout == 0 {
		cfg.StartupTimeout = 15 * time.Second
	}
	if cfg.Stdout == nil {
		cfg.Stdout = io.Discard
	}
	if cfg.Stderr == nil {
		cfg.Stderr = io.Discard
	}
	cmd := exec.CommandContext(ctx, cfg.Command[0], cfg.Command[1:]...)
	cmd.Dir = cfg.Dir
	cmd.Env = cfg.Env
	if len(cmd.Env) == 0 {
		cmd.Env = os.Environ()
	}
	configureProcessTree(cmd)
	cmd.Cancel = func() error { return terminateProcessTree(cmd) }
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		stdout.Close()
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	detected := make(chan int, 1)
	var scanWG sync.WaitGroup
	scanWG.Add(2)
	go streamAndScan(stdout, cfg.Stdout, detected, &scanWG)
	go streamAndScan(stderr, cfg.Stderr, detected, &scanWG)
	done := make(chan struct{})
	result := &Result{ctx: ctx, cmd: cmd, done: done, detected: detected, config: cfg}
	go func() {
		result.waitErr = cmd.Wait()
		scanWG.Wait()
		close(done)
	}()
	return result, nil
}

func (r *Result) WaitReady() (err error) {
	defer func() {
		if err != nil {
			select {
			case <-r.done:
			default:
				r.Stop()
			}
		}
	}()
	cfg := r.config
	timeout := cfg.StartupTimeout
	deadline := time.After(timeout)
	var poll <-chan time.Time
	if !cfg.RequireDetectedPort && cfg.ChosenPort != 0 {
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		poll = ticker.C
	}
	for {
		select {
		case port := <-r.detected:
			return r.confirmListener(port)
		case <-r.done:
			return r.startupError()
		case <-poll:
			if r.ownsServingPort(cfg.ChosenPort) {
				return r.confirmListener(cfg.ChosenPort)
			}
		case <-deadline:
			return r.chosenPortAfterTimeout(timeout)
		}
	}
}

func (r *Result) ownsServingPort(port int) bool {
	ctx, cancel := context.WithTimeout(r.ctx, time.Second)
	defer cancel()
	owned, err := listenerOwned(ctx, r.listenerHost(), port, r.PID())
	return err == nil && owned && PortReachable(port)
}

func (r *Result) chosenPortAfterTimeout(timeout time.Duration) error {
	cfg := r.config
	if !cfg.RequireDetectedPort && cfg.ChosenPort != 0 && PortReachable(cfg.ChosenPort) {
		return r.confirmListener(cfg.ChosenPort)
	}
	if !cfg.RequireDetectedPort && cfg.ChosenPort != 0 {
		reachabilityTimeout := cfg.ReachabilityTimeout
		if reachabilityTimeout == 0 {
			reachabilityTimeout = defaultChosenPortStartupDeadline - timeout
		}
		port, err := waitForChosenPort(r, r.detected, r.done, cfg.ChosenPort, reachabilityTimeout)
		if err == nil {
			return r.confirmListener(port)
		}
		if !errors.Is(err, ErrNoLocalURL) {
			return err
		}
	}
	terminateProcessTree(r.cmd)
	<-r.done
	return ErrNoLocalURL
}

func (r *Result) startupError() error {
	if r.waitErr == nil {
		r.waitErr = ErrProcessFinished
	} else {
		r.waitErr = errors.Join(ErrProcessFailed, r.waitErr)
	}
	return r.waitErr
}

func waitForChosenPort(result *Result, detected <-chan int, done <-chan struct{}, chosenPort int, timeout time.Duration) (int, error) {
	if timeout <= 0 {
		return 0, ErrNoLocalURL
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case port := <-detected:
			return port, nil
		case <-done:
			return 0, result.startupError()
		case <-ticker.C:
			if PortReachable(chosenPort) {
				return chosenPort, nil
			}
		case <-timer.C:
			return 0, ErrNoLocalURL
		}
	}
}

func streamAndScan(r io.Reader, w io.Writer, detected chan<- int, wg *sync.WaitGroup) {
	defer wg.Done()

	reader := bufio.NewReaderSize(r, 64*1024)
	var line []byte
	oversized := false
	for {
		chunk, err := reader.ReadSlice('\n')
		_, _ = w.Write(chunk)
		if !oversized {
			if len(line)+len(chunk) <= 1024*1024 {
				line = append(line, chunk...)
			} else {
				line = line[:0]
				oversized = true
			}
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if !oversized {
			if port, ok := DetectPortFromOutput(string(line)); ok {
				select {
				case detected <- port:
				default:
				}
			}
		}
		line = line[:0]
		oversized = false
		if err != nil {
			return
		}
	}
}

func PortReachable(port int) bool {
	timeout := 200 * time.Millisecond
	transport := &http.Transport{
		DialContext: (&net.Dialer{Timeout: timeout}).DialContext,
	}
	client := http.Client{Timeout: timeout, Transport: transport}
	resp, err := client.Head("http://127.0.0.1:" + strconv.Itoa(port))
	if err != nil {
		transport.CloseIdleConnections()
		return false
	}
	if resp.Body != nil {
		resp.Body.Close()
	}
	transport.CloseIdleConnections()
	return true
}

func DetectPortFromOutput(line string) (int, bool) {
	matches := localURLPort.FindStringSubmatch(line)
	if len(matches) != 2 {
		return 0, false
	}
	port, err := strconv.Atoi(matches[1])
	if err != nil || port <= 0 || port > 65535 {
		return 0, false
	}
	return port, true
}

func firstCommandWord(command string) string {
	if words := commandWords(command); len(words) > 0 {
		return words[0]
	}
	return ""
}

func commandWords(command string) []string {
	if strings.ContainsAny(command, "|;<>()#`\\\r\n") || strings.Contains(strings.ReplaceAll(command, "&&", ""), "&") {
		return nil
	}
	if strings.Contains(command, "&&") {
		if strings.ContainsAny(command, "'\"") {
			return nil
		}
		for part := range strings.SplitSeq(command, "&&") {
			if strings.TrimSpace(part) == "" {
				return nil
			}
		}
		_, command, _ = strings.CutLast(command, "&&")
	}
	fields := strings.Fields(command)
	for len(fields) > 0 {
		word := fields[0]
		if word == "env" || isEnvAssignment(word) {
			fields = fields[1:]
			continue
		}
		if _, base, ok := strings.CutLast(word, "/"); ok {
			word = base
		}
		fields[0] = strings.ToLower(word)
		return fields
	}
	return nil
}

func isEnvAssignment(word string) bool {
	key, _, ok := strings.Cut(word, "=")
	if !ok || key == "" {
		return false
	}
	for i, r := range key {
		switch {
		case r == '_':
		case r >= 'A' && r <= 'Z':
		case r >= 'a' && r <= 'z':
		case i > 0 && r >= '0' && r <= '9':
		default:
			return false
		}
	}
	return true
}

var localURLPort = regexp.MustCompile(`https?://(?:localhost|127\.0\.0\.1|0\.0\.0\.0):([0-9]{1,5})(?:[/?#\s]|$)`)

var (
	ErrProcessFinished = errors.New("process finished before a local URL was detected")
	ErrProcessFailed   = errors.New("process failed before a local URL was detected")
	ErrNoLocalURL      = errors.New("started process, but no local URL was detected")
)
