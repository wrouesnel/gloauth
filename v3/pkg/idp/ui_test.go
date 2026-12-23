package idp

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rs/zerolog"

	"github.com/wrouesnel/gloauth/v3/pkg/config"
)

func writeFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// A branding directory replaces the templates it has, and the built-in ones are
// used for the rest; the logo and stylesheet it names are served.
func TestBranding(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{
		"message.html": `{{define "content"}}<p class="custom">{{.Title}}: {{.Message}}</p>{{end}}`,
		"logo.png":     "PNG",
		"site.css":     "body { color: purple }",
	})
	h := newHarness(t, config.OIDC{Branding: config.OIDCBranding{Name: "Example Site", Templates: dir,
		Logo: filepath.Join(dir, "logo.png"), CSS: filepath.Join(dir, "site.css")}})

	resp, body := h.get("/logged-out")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `<p class="custom">Signed out: You have been signed out.</p>`) {
		t.Fatalf("custom template: %d %s", resp.StatusCode, body)
	}
	// The built-in layout, with the brand, logo and stylesheet.
	for _, want := range []string{"Example Site", `src="/static/logo"`, `href="/static/custom.css"`} {
		if !strings.Contains(body, want) {
			t.Errorf("page lacks %s", want)
		}
	}
	for path, want := range map[string]string{"/static/logo": "PNG", "/static/custom.css": "purple", "/static/style.css": "{"} {
		if resp, body := h.get(path); resp.StatusCode != http.StatusOK || !strings.Contains(body, want) {
			t.Errorf("%s: %d %q", path, resp.StatusCode, body)
		}
	}
}

func TestNoBrandingFiles(t *testing.T) {
	h := newHarness(t, config.OIDC{})
	for _, path := range []string{"/static/logo", "/static/custom.css"} {
		if resp, _ := h.get(path); resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s without branding: %d", path, resp.StatusCode)
		}
	}
	resp, body := h.get("/logged-out")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "You have been signed out.") || strings.Contains(body, "/static/logo") {
		t.Fatalf("signed out page: %d %s", resp.StatusCode, body)
	}
}

// A template that fails as it's shown gives an error page, not half a page.
func TestTemplateFails(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{"message.html": `{{define "content"}}{{.Admin.Missing}}{{end}}`})
	h := newHarness(t, config.OIDC{Branding: config.OIDCBranding{Templates: dir}})
	resp, body := h.get("/logged-out")
	if resp.StatusCode != http.StatusInternalServerError || strings.Contains(body, "<html") {
		t.Fatalf("broken template: %d %s", resp.StatusCode, body)
	}
}

// Branding that can't be used stops the provider starting.
func TestBadBranding(t *testing.T) {
	for name, setup := range map[string]func(dir string) config.OIDCBranding{
		"unreadable layout": func(dir string) config.OIDCBranding {
			mustMkdir(t, filepath.Join(dir, "layout.html"))
			return config.OIDCBranding{Templates: dir}
		},
		"unreadable page": func(dir string) config.OIDCBranding {
			mustMkdir(t, filepath.Join(dir, "login.html"))
			return config.OIDCBranding{Templates: dir}
		},
		"template doesn't parse": func(dir string) config.OIDCBranding {
			writeFiles(t, dir, map[string]string{"admin.html": `{{define "content"}}{{if}}{{end}}`})
			return config.OIDCBranding{Templates: dir}
		},
		"missing logo": func(dir string) config.OIDCBranding {
			return config.OIDCBranding{Logo: filepath.Join(dir, "logo.png")}
		},
		"missing stylesheet": func(dir string) config.OIDCBranding {
			return config.OIDCBranding{CSS: filepath.Join(dir, "site.css")}
		},
	} {
		t.Run(name, func(t *testing.T) {
			branding := setup(t.TempDir())
			if _, err := New(config.OIDC{Domain: "example.test", Branding: branding}, users, zerolog.Nop()); err == nil {
				t.Fatal("started with unusable branding")
			}
		})
	}
}

func mustMkdir(t *testing.T, path string) {
	t.Helper()
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
}
