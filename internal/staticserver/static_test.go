package staticserver

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestDetectStaticProjectRequiresIndexHTML(t *testing.T) {
	dir := t.TempDir()
	if IsStaticProject(dir) {
		t.Fatal("empty dir should not be static project")
	}
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("<h1>Hello</h1>"), 0644); err != nil {
		t.Fatal(err)
	}
	if !IsStaticProject(dir) {
		t.Fatal("index.html should be static project")
	}
}

func TestHandlerServesIndexAndFiles(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "index.html"), []byte("<h1>Hello</h1>"), 0644)
	os.WriteFile(filepath.Join(dir, "app.js"), []byte("console.log('hi')"), 0644)
	handler := Handler(dir)

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "<h1>Hello</h1>" {
		t.Fatalf("index response = %d %q", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/app.js", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "console.log('hi')" {
		t.Fatalf("file response = %d %q", rec.Code, rec.Body.String())
	}
}

func TestHandlerDoesNotExposeDirectoryListings(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "index.html"), []byte("<h1>Hello</h1>"), 0644)
	os.Mkdir(filepath.Join(dir, "assets"), 0755)
	handler := Handler(dir)

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/assets/", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("directory response = %d %q", rec.Code, rec.Body.String())
	}
}

func TestHandlerServesDirectoryIndex(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "docs"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "docs", "index.html"), []byte("<h1>Docs</h1>"), 0644); err != nil {
		t.Fatal(err)
	}
	handler := Handler(dir)

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/docs/", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "<h1>Docs</h1>" {
		t.Fatalf("directory index response = %d %q", rec.Code, rec.Body.String())
	}
}

func TestLiveHandlerInjectsReloadClientIntoHTML(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("<html><body><h1>Hello</h1></body></html>"), 0644); err != nil {
		t.Fatal(err)
	}
	handler := HandlerWithConfig(Config{Dir: dir, Live: true})

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	body := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(body, "<h1>Hello</h1>") {
		t.Fatalf("html response = %d %q", rec.Code, body)
	}
	if !strings.Contains(body, `EventSource("/__gohere/live")`) {
		t.Fatalf("live client was not injected into html: %q", body)
	}
	if !strings.Contains(body, "</script></body>") {
		t.Fatalf("live client should be injected before body close: %q", body)
	}
}

func TestInjectLiveClientPreservesUTF8BeforeBodyClose(t *testing.T) {
	input := []byte("<html><body>İ</body></html>")
	want := "<html><body>İ" + liveClientScript + "</body></html>"

	got := injectLiveClient(input)
	if !utf8.Valid(got) {
		t.Fatalf("injected HTML is not valid UTF-8: %q", string(got))
	}
	if string(got) != want {
		t.Fatalf("injected HTML = %q, want %q", string(got), want)
	}
}

func TestLiveHandlerDoesNotInjectIntoNonHTML(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "app.js"), []byte("console.log('hi')"), 0644); err != nil {
		t.Fatal(err)
	}
	handler := HandlerWithConfig(Config{Dir: dir, Live: true})

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/app.js", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "console.log('hi')" {
		t.Fatalf("js response = %d %q", rec.Code, rec.Body.String())
	}
}

func TestLiveServerEmitsReloadEventOnFileChange(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "index.html")
	if err := os.WriteFile(path, []byte("<h1>Hello</h1>"), 0644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	server, err := StartWithConfig(ctx, Config{Dir: dir, Live: true, PollInterval: 10 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1:"+server.PortString()+"/__gohere/live", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if got := resp.Header.Get("Content-Type"); !strings.HasPrefix(got, "text/event-stream") {
		t.Fatalf("content type = %q, want text/event-stream", got)
	}

	reader := bufio.NewReader(resp.Body)
	line, err := reader.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(line, ": connected") {
		t.Fatalf("first SSE line = %q, want connected comment", line)
	}

	if err := os.WriteFile(path, []byte("<h1>Changed</h1>"), 0644); err != nil {
		t.Fatal(err)
	}

	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("reading SSE event: %v", err)
		}
		if strings.HasPrefix(line, "data: reload") {
			return
		}
	}
}

func TestHandlerDoesNotServePathTraversalOutsideRoot(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "site")
	if err := os.Mkdir(root, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "index.html"), []byte("<h1>Hello</h1>"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(parent, "secret.txt"), []byte("secret"), 0644); err != nil {
		t.Fatal(err)
	}
	handler := Handler(root)

	for _, path := range []string{"/../secret.txt", "/%2e%2e/secret.txt", "/%5c..%5csecret.txt"} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusNotFound {
			t.Fatalf("path %q response = %d %q", path, rec.Code, rec.Body.String())
		}
	}
}

func TestHandlerRejectsSymlinkEscape(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "site")
	if err := os.Mkdir(root, 0755); err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(parent, "secret.txt")
	if err := os.WriteFile(secret, []byte("outside-secret"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(root, "escape.txt")); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlinks unavailable: %v", err)
		}
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	Handler(root).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/escape.txt", nil))
	if rec.Code != http.StatusNotFound || strings.Contains(rec.Body.String(), "outside-secret") {
		t.Fatalf("escape response = %d %q", rec.Code, rec.Body.String())
	}
}

func TestHandlerRejectsIntermediateDirectorySymlinkEscape(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "site")
	outside := filepath.Join(parent, "outside")
	if err := os.Mkdir(root, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(outside, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("outside-secret"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "assets")); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlinks unavailable: %v", err)
		}
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	Handler(root).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/assets/secret.txt", nil))
	if rec.Code != http.StatusNotFound || strings.Contains(rec.Body.String(), "outside-secret") {
		t.Fatalf("escape response = %d %q", rec.Code, rec.Body.String())
	}
}

func TestHandlerAllowsSymlinkContainedByRoot(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "real.txt"), []byte("inside"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("real.txt", filepath.Join(root, "link.txt")); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlinks unavailable: %v", err)
		}
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	Handler(root).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/link.txt", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "inside" {
		t.Fatalf("contained symlink response = %d %q", rec.Code, rec.Body.String())
	}
}

func TestOpenStaticFileRetainsConfinedDescriptorAfterRename(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "site")
	if err := os.Mkdir(root, 0755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "asset.txt")
	if err := os.WriteFile(path, []byte("inside"), 0644); err != nil {
		t.Fatal(err)
	}
	file, _, _, _, err := openStaticFile(root, "asset.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()

	if err := os.Rename(path, filepath.Join(root, "moved.txt")); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(parent, "outside.txt")
	if err := os.WriteFile(outside, []byte("outside-secret"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, path); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlinks unavailable: %v", err)
		}
		t.Fatal(err)
	}

	data, err := io.ReadAll(file)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "inside" {
		t.Fatalf("opened descriptor read %q, want inside", data)
	}
}

func TestLiveHandlerRejectsSymlinkEscape(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "site")
	if err := os.Mkdir(root, 0755); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(parent, "outside.html")
	if err := os.WriteFile(outside, []byte("<html><body>outside-secret</body></html>"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "escape.html")); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlinks unavailable: %v", err)
		}
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	HandlerWithConfig(Config{Dir: root, Live: true}).ServeHTTP(
		rec,
		httptest.NewRequest(http.MethodGet, "/escape.html", nil),
	)
	if rec.Code != http.StatusNotFound ||
		strings.Contains(rec.Body.String(), "outside-secret") ||
		strings.Contains(rec.Body.String(), liveClientScript) {
		t.Fatalf("live escape response = %d %q", rec.Code, rec.Body.String())
	}
}

func TestStartServesOnHiddenPort(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "index.html"), []byte("<h1>Hello</h1>"), 0644)

	server, err := Start(t.Context(), dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	resp, err := http.Get("http://127.0.0.1:" + server.PortString() + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if string(data) != "<h1>Hello</h1>" {
		t.Fatalf("body = %q", string(data))
	}
}

func TestListenerPortRejectsNonTCPListener(t *testing.T) {
	_, err := listenerPort(nonTCPListener{})
	if err == nil {
		t.Fatal("expected non-TCP listener error")
	}
	if !strings.Contains(err.Error(), "not TCP") {
		t.Fatalf("error = %q, want not TCP", err.Error())
	}
}

func TestStartWithConfigLiveReturnsSnapshotError(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")
	server, err := StartWithConfig(t.Context(), Config{Dir: missing, Live: true})
	if err == nil {
		if server != nil {
			server.Close()
		}
		t.Fatal("expected missing static root error")
	}
	if !strings.Contains(err.Error(), "snapshot static root") {
		t.Fatalf("error = %q, want snapshot static root context", err.Error())
	}
}

type nonTCPListener struct{}

func (nonTCPListener) Accept() (net.Conn, error) { return nil, errors.New("unused") }
func (nonTCPListener) Close() error              { return nil }
func (nonTCPListener) Addr() net.Addr            { return nonTCPAddr("pipe") }

type nonTCPAddr string

func (a nonTCPAddr) Network() string { return string(a) }
func (a nonTCPAddr) String() string  { return string(a) }

func TestHandlerDoesNotServeHiddenPaths(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"index.html":               "<h1>Home</h1>",
		".env":                     "hidden-secret",
		".git/config":              "hidden-secret",
		"assets/.secret":           "hidden-secret",
		".private/index.html":      "hidden-secret",
		"nested/.cache/data.json":  "hidden-secret",
		".well-known/security.txt": "contact: security@example.test",
		"assets/app.min.js":        "console.log('ok')",
	}
	for name, body := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0644); err != nil {
			t.Fatal(err)
		}
	}

	for _, live := range []bool{false, true} {
		handler := HandlerWithConfig(Config{Dir: root, Live: live})
		for _, target := range []string{"/.env", "/.git/config", "/assets/.secret", "/.private/", "/nested/.cache/data.json", "/%2eenv", "/assets/../.env"} {
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
			if rec.Code != http.StatusNotFound || strings.Contains(rec.Body.String(), "hidden-secret") {
				t.Fatalf("live=%v %s response = %d %q", live, target, rec.Code, rec.Body.String())
			}
		}
		for target, want := range map[string]string{
			"/.well-known/security.txt": "contact: security@example.test",
			"/assets/app.min.js":        "console.log('ok')",
		} {
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
			if rec.Code != http.StatusOK || rec.Body.String() != want {
				t.Fatalf("live=%v %s response = %d %q", live, target, rec.Code, rec.Body.String())
			}
		}
	}
}

func TestHandlerDoesNotServeHiddenPathsThroughSymlinks(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, ".env"), []byte("hidden-secret"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, ".git"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".git", "config"), []byte("hidden-secret"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "gitdir"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "gitdir", "config"), []byte("hidden-secret"), 0644); err != nil {
		t.Fatal(err)
	}
	links := map[string]string{
		"config.txt": ".env",
		"repo":       ".git",
		".hidden":    "gitdir",
	}
	for link, target := range links {
		if err := os.Symlink(target, filepath.Join(root, link)); err != nil {
			if runtime.GOOS == "windows" {
				t.Skipf("symlinks unavailable: %v", err)
			}
			t.Fatal(err)
		}
	}

	for _, live := range []bool{false, true} {
		handler := HandlerWithConfig(Config{Dir: root, Live: live})
		for _, target := range []string{"/config.txt", "/repo/config", "/.hidden/config"} {
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
			if rec.Code != http.StatusNotFound || strings.Contains(rec.Body.String(), "hidden-secret") {
				t.Fatalf("live=%v %s response = %d %q", live, target, rec.Code, rec.Body.String())
			}
		}
	}
}

func TestHandlerServesFilesWhenRootIsInsideHiddenDirectory(t *testing.T) {
	root := filepath.Join(t.TempDir(), ".config", "site")
	if err := os.MkdirAll(root, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "index.html"), []byte("<h1>Home</h1>"), 0644); err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	Handler(root).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "<h1>Home</h1>" {
		t.Fatalf("index response = %d %q", rec.Code, rec.Body.String())
	}
}

func TestHandlerDoesNotServePrivateKeyFiles(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"server.key":           "key-secret",
		"cert.PEM":             "key-secret",
		"client.p12":           "key-secret",
		"bundle.pfx":           "key-secret",
		"certs/nested/tls.key": "key-secret",
		"keynote.html":         "<h1>Keynote</h1>",
		"pem.txt":              "plain",
		"public.crt":           "public-cert",
	}
	for name, body := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0644); err != nil {
			t.Fatal(err)
		}
	}
	blocked := []string{"/server.key", "/cert.PEM", "/client.p12", "/bundle.pfx", "/certs/nested/tls.key"}
	if err := os.Symlink("server.key", filepath.Join(root, "public.txt")); err == nil {
		blocked = append(blocked, "/public.txt")
	} else if runtime.GOOS != "windows" {
		t.Fatal(err)
	}

	for _, live := range []bool{false, true} {
		handler := HandlerWithConfig(Config{Dir: root, Live: live})
		for _, target := range blocked {
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
			if rec.Code != http.StatusNotFound || strings.Contains(rec.Body.String(), "key-secret") {
				t.Fatalf("live=%v %s response = %d %q", live, target, rec.Code, rec.Body.String())
			}
		}
		for _, target := range []string{"/keynote.html", "/pem.txt", "/public.crt"} {
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
			if rec.Code != http.StatusOK {
				t.Fatalf("live=%v %s response = %d %q", live, target, rec.Code, rec.Body.String())
			}
		}
	}
}
