package idp

import (
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/wrouesnel/gloauth/v3/pkg/config"
)

// An application that hasn't signed anyone in shows no time on the admin page.
func TestAdminListsUnusedApps(t *testing.T) {
	cfg := adminConfig(t)
	cfg.Clients = []config.OIDCClient{{ID: "unused.example.test", Name: "Unused"}}
	h := newHarness(t, cfg)
	h.adminSignIn("alice")
	_, body := h.get("/admin")
	i := strings.Index(body, "unused.example.test")
	if i < 0 {
		t.Fatal("configured application not listed")
	}
	row := body[i:]
	row = row[:strings.Index(row, "</tr>")]
	if !strings.Contains(row, "Config file") || !strings.Contains(row, "<td></td>") {
		t.Fatalf("row for an unused application: %s", row)
	}
}

func TestAdminBlockForms(t *testing.T) {
	h := newHarness(t, adminConfig(t))
	h.adminSignIn("alice")
	for _, form := range []url.Values{
		{"client": {""}, "for": {"1h"}},
		{"client": {testApp}, "for": {"a fortnight"}},
	} {
		resp, body := h.adminPost("/admin/apps/block", form)
		if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "Choose an application") {
			t.Errorf("%v: %d", form, resp.StatusCode)
		}
	}

	// Blocking again replaces the block, and drops blocks that have run out.
	h.adminPost("/admin/apps/block", url.Values{"client": {"other.example.test"}, "for": {"1h"}})
	h.p.updateAdmin(func(a *adminSettings) error { //nolint:errcheck // checked by what follows
		a.Blocks[0].Until = timeNow().Add(-1)
		return nil
	})
	h.adminPost("/admin/apps/block", url.Values{"client": {testApp}, "for": {"1h"}, "reason": {"first"}})
	h.adminPost("/admin/apps/block", url.Values{"client": {strings.ToUpper(testApp)}, "for": {""}, "reason": {"second"}})
	blocks := h.p.settings.Load().admin.Blocks
	if len(blocks) != 1 || blocks[0].Reason != "second" || !blocks[0].Until.IsZero() {
		t.Fatalf("blocks: %+v", blocks)
	}
}

// Applications set up on the admin page can be changed, keeping or replacing
// their secret, and mistakes are shown on the form.
func TestAdminEditsApps(t *testing.T) {
	h := newHarness(t, adminConfig(t))
	h.adminSignIn("alice")
	h.adminPost("/admin/apps/save", url.Values{"id": {testApp}, "name": {"The App"}, "groups": {"admins"}, "secret": {"new"}})
	h.adminPost("/admin/apps/save", url.Values{"id": {"other.example.test"}, "secret": {"none"}})
	secret := h.p.settings.Load().clients[testApp].secretSHA256

	resp, body := h.get("/admin/apps/edit?id=" + testApp)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "Edit "+testApp) || !strings.Contains(body, "The App") {
		t.Fatalf("edit form: %d %s", resp.StatusCode, body)
	}

	for _, tc := range []struct {
		name string
		form url.Values
		want string
	}{
		{"empty id", url.Values{"id": {" "}}, "be empty or contain spaces"},
		{"id with spaces", url.Values{"id": {"my app"}}, "be empty or contain spaces"},
		{"gone", url.Values{"original": {"gone.example.test"}, "id": {"gone.example.test"}}, "no longer on the admin page"},
		{"taken", url.Values{"original": {testApp}, "id": {"other.example.test"}, "secret": {"keep"}}, "already set up"},
		{"bad redirect", url.Values{"original": {testApp}, "id": {testApp}, "redirectURIs": {"ftp://x"}}, "fixed host"},
	} {
		resp, body := h.adminPost("/admin/apps/save", tc.form)
		if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, tc.want) {
			t.Errorf("%s: %d, want a form saying %q", tc.name, resp.StatusCode, tc.want)
		}
	}

	resp, _ = h.adminPost("/admin/apps/save", url.Values{"original": {testApp}, "id": {testApp}, "name": {"Renamed"}, "secret": {"keep"}})
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/admin?notice=saved" {
		t.Fatalf("saving changes: %d to %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	c := h.p.settings.Load().clients[testApp]
	if c.name != "Renamed" || c.secretSHA256 != secret || len(h.p.settings.Load().admin.Clients) != 2 {
		t.Fatalf("after saving: %+v", c)
	}
	h.adminPost("/admin/apps/save", url.Values{"original": {testApp}, "id": {testApp}, "secret": {"none"}})
	if c := h.p.settings.Load().clients[testApp]; c.secretSHA256 != "" {
		t.Fatal("secret kept when it was to be removed")
	}
}

func TestAdminSettingsForms(t *testing.T) {
	h := newHarness(t, adminConfig(t))
	h.adminSignIn("alice")
	for _, domain := range []string{"localhost", "not_a.domain", "-bad.example.org", ".", strings.Repeat("a.", 127) + "org"} {
		resp, body := h.adminPost("/admin/settings", url.Values{"trustedDomains": {domain}})
		if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "isn&#39;t a domain name") {
			t.Errorf("%s: %d", domain, resp.StatusCode)
		}
	}

	// A domain an application relies on can't be removed.
	h.adminPost("/admin/settings", url.Values{"trustedDomains": {"lab.example.org"}})
	if resp, body := h.adminPost("/admin/apps/save", url.Values{"id": {"wiki.lab.example.org"}}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("setting up an app under the new domain: %d %s", resp.StatusCode, body)
	}
	resp, body := h.adminPost("/admin/settings", url.Values{"trustedDomains": {""}})
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "needs redirectURIs") {
		t.Fatalf("removing a domain an app needs: %d", resp.StatusCode)
	}
	if !trustedHost(h.p.settings.Load().trustedDomains, "wiki.lab.example.org") {
		t.Fatal("the domain was removed anyway")
	}
}

// When the admin file can't be saved, the change isn't made and the admin is told.
func TestAdminCantSave(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can write anywhere")
	}
	cfg := adminConfig(t)
	h := newHarness(t, cfg)
	h.adminSignIn("alice")
	h.adminPost("/admin/apps/save", url.Values{"id": {testApp}, "secret": {"none"}})
	h.adminPost("/admin/apps/block", url.Values{"client": {"blocked.example.test"}, "for": {""}})
	if err := os.Chmod(cfg.StateDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(cfg.StateDir, 0o700) })
	before := h.p.settings.Load()

	for _, tc := range []struct {
		path   string
		form   url.Values
		status int
	}{
		{"/admin/apps/block", url.Values{"client": {testApp}, "for": {"1h"}}, http.StatusInternalServerError},
		{"/admin/apps/unblock", url.Values{"client": {"blocked.example.test"}}, http.StatusInternalServerError},
		{"/admin/apps/delete", url.Values{"id": {testApp}}, http.StatusInternalServerError},
		{"/admin/apps/save", url.Values{"id": {"new.example.test"}}, http.StatusBadRequest},
		{"/admin/settings", url.Values{"brandName": {"Lab"}}, http.StatusBadRequest},
	} {
		resp, body := h.adminPost(tc.path, tc.form)
		if resp.StatusCode != tc.status || !strings.Contains(body, "saving "+cfg.StateDir) {
			t.Errorf("%s: %d, want %d with the error", tc.path, resp.StatusCode, tc.status)
		}
	}
	if h.p.settings.Load() != before {
		t.Fatal("settings changed although they couldn't be saved")
	}
}

// Without anywhere to save them, settings can't be changed.
func TestUpdateAdminWithoutFile(t *testing.T) {
	h := newHarness(t, config.OIDC{})
	if err := h.p.updateAdmin(func(*adminSettings) error { return nil }); err == nil || !strings.Contains(err.Error(), "nowhere to save") {
		t.Fatalf("got %v", err)
	}
	h.p.reloadAdmin() // nothing to reload
}
