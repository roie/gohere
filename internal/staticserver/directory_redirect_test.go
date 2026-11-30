package staticserver

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDirectoryRedirectPreservesRelativeAssets(t *testing.T) {
	for _, live := range []bool{false, true} {
		name := "static"
		if live {
			name = "live"
		}
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.Mkdir(filepath.Join(root, "docs"), 0755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, "docs", "index.html"), []byte(`<link rel="stylesheet" href="app.css">`), 0644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, "docs", "app.css"), []byte("body{}"), 0644); err != nil {
				t.Fatal(err)
			}
			handler := HandlerWithConfig(Config{Dir: root, Live: live})
			for _, requestPath := range []string{"/docs?x=1", "//docs?x=1"} {
				response := httptest.NewRecorder()
				handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "http://example.test"+requestPath, nil))
				if response.Code != http.StatusMovedPermanently || response.Header().Get("Location") != "/docs/?x=1" {
					t.Fatalf("%s status=%d location=%q", requestPath, response.Code, response.Header().Get("Location"))
				}
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/docs/?x=1", nil))
			if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `href="app.css"`) {
				t.Fatalf("index status=%d", response.Code)
			}
			base, err := url.Parse("http://example.test/docs/?x=1")
			if err != nil {
				t.Fatal(err)
			}
			asset, err := url.Parse("app.css")
			if err != nil {
				t.Fatal(err)
			}
			response = httptest.NewRecorder()
			handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, base.ResolveReference(asset).String(), nil))
			if response.Code != http.StatusOK || response.Body.String() != "body{}" {
				t.Fatalf("relative asset status=%d body=%q", response.Code, response.Body.String())
			}
		})
	}
}
