package idp

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wrouesnel/gloauth/v3/pkg/config"
)

// The admin file is only read again when it changes, and its disappearing
// doesn't take the settings with it.
func TestReloadAdminOnlyOnChange(t *testing.T) {
	path := filepath.Join(t.TempDir(), adminFileName)
	writeFiles(t, filepath.Dir(path), map[string]string{adminFileName: "brandName = \"Lab\"\n"})
	h := newHarness(t, config.OIDC{AdminFile: path})
	before := h.p.settings.Load()
	if before.brand != "Lab" {
		t.Fatalf("brand %q", before.brand)
	}
	h.p.reloadAdmin()
	if h.p.settings.Load() != before {
		t.Fatal("settings reloaded from an unchanged file")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	h.p.reloadAdmin()
	if h.p.settings.Load() != before {
		t.Fatal("settings changed when the file went")
	}
}

// When the admin file can't be replaced, the change isn't made.
func TestSaveAdminCantReplace(t *testing.T) {
	path := filepath.Join(t.TempDir(), adminFileName)
	h := newHarness(t, config.OIDC{AdminFile: path})
	// Something else took the file's name.
	mustMkdir(t, path)
	writeFiles(t, path, map[string]string{"x": ""})
	err := h.p.updateAdmin(func(a *adminSettings) error { a.BrandName = "Lab"; return nil })
	if err == nil || !strings.Contains(err.Error(), "saving "+path) {
		t.Fatalf("got %v", err)
	}
	if h.p.settings.Load().brand == "Lab" {
		t.Fatal("change made although it couldn't be saved")
	}
	entries, _ := os.ReadDir(filepath.Dir(path))
	if len(entries) != 1 {
		t.Fatalf("left behind %v", entries)
	}
}
