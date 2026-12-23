//go:build pam && cgo

package pam

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/msteinert/pam"
	"github.com/rs/zerolog"

	"github.com/wrouesnel/gloauth/v3/pkg/backends"
	"github.com/wrouesnel/gloauth/v3/pkg/config"
	"github.com/wrouesnel/gloauth/v3/pkg/handler"
)

// usePAMServices makes PAM use the given service files, in a directory of their
// own, and returns that directory.
func usePAMServices(t *testing.T, services map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range services {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	savedDir, savedStart := pamDir, pamStart
	t.Cleanup(func() { pamDir, pamStart = savedDir, savedStart })
	pamDir = dir
	pamStart = func(service, user string, h func(pam.Style, string) (string, error)) (*pam.Transaction, error) {
		return pam.StartConfDir(service, user, pam.ConversationFunc(h), dir)
	}
	return dir
}

// passwordService is a PAM service that accepts the password "dogood", asking
// for it through the conversation, with the given account management module.
func passwordService(t *testing.T, account string) string {
	t.Helper()
	check := filepath.Join(t.TempDir(), "check")
	// pam_exec passes the password on stdin, ending in a NUL.
	script := "#!/bin/sh\n[ \"$(tr -d '\\000')\" = dogood ]\n"
	if err := os.WriteFile(check, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return "auth required pam_exec.so expose_authtok quiet " + check + "\n" +
		"account required " + account + "\n"
}

func TestPamService(t *testing.T) {
	for name, tc := range map[string]struct {
		files []string
		want  string
	}{
		"gloauth":           {[]string{"gloauth"}, "gloauth"},
		"glauth":            {[]string{"glauth"}, "glauth"},
		"both":              {[]string{"gloauth", "glauth"}, "gloauth"},
		"neither, so other": {nil, "gloauth"},
	} {
		t.Run(name, func(t *testing.T) {
			services := map[string]string{}
			for _, f := range tc.files {
				services[f] = ""
			}
			usePAMServices(t, services)
			if got := pamService(); got != tc.want {
				t.Errorf("got %s, want %s", got, tc.want)
			}
		})
	}
}

func TestConversation(t *testing.T) {
	conv := conversation("dogood")
	for style, want := range map[pam.Style]string{
		pam.PromptEchoOff: "dogood",
		pam.PromptEchoOn:  "",
		pam.ErrorMsg:      "",
		pam.TextInfo:      "",
	} {
		if got, err := conv(style, "message"); got != want || err != nil {
			t.Errorf("style %d: got %q %v, want %q", style, got, err, want)
		}
	}
	if got, err := conv(pam.BinaryPrompt, "message"); got != "" || err == nil {
		t.Errorf("binary prompt answered: %q %v", got, err)
	}
}

func TestAuthenticatePAM(t *testing.T) {
	for name, tc := range map[string]struct {
		service  string
		account  string
		password string
		ok       bool
	}{
		"right password":      {"gloauth", "pam_permit.so", "dogood", true},
		"glauth service":      {"glauth", "pam_permit.so", "dogood", true},
		"wrong password":      {"gloauth", "pam_permit.so", "dogbad", false},
		"empty password":      {"gloauth", "pam_permit.so", "", false},
		"account refused":     {"gloauth", "pam_deny.so", "dogood", false},
		"service doesn't fit": {"other-service", "pam_permit.so", "dogood", false},
	} {
		t.Run(name, func(t *testing.T) {
			usePAMServices(t, map[string]string{tc.service: passwordService(t, tc.account)})
			if err := authenticatePAM("alice", "", tc.password); (err == nil) != tc.ok {
				t.Errorf("got %v, want success %v", err, tc.ok)
			}
		})
	}
}

func TestAuthenticatePAMStartFails(t *testing.T) {
	usePAMServices(t, nil)
	failure := errors.New("no PAM")
	pamStart = func(string, string, func(pam.Style, string) (string, error)) (*pam.Transaction, error) {
		return nil, failure
	}
	if err := authenticatePAM("alice", "", "dogood"); !errors.Is(err, failure) {
		t.Errorf("got %v", err)
	}
}

// The pam backend serves the account files, checking passwords with PAM.
func TestPamHandler(t *testing.T) {
	usePAMServices(t, map[string]string{"gloauth": passwordService(t, "pam_permit.so")})
	dir := t.TempDir()
	for name, content := range map[string]string{
		"passwd": "alice:x:1000:1000:Alice:/home/alice:/bin/sh\n",
		"group":  "alice:x:1000:\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	factory, found := backends.Lookup("pam")
	if !found {
		t.Fatal("pam isn't registered")
	}
	log := zerolog.Nop()
	h := factory(handler.Backend(config.Backend{UnixFilesDir: dir, BaseDN: "dc=example,dc=com",
		NameFormatAsArray: []string{"cn"}, GroupFormatAsArray: []string{"ou"}}),
		handler.Logger(&log), handler.Config(&config.Config{}))
	found, u, err := h.FindUser(t.Context(), "alice", false)
	if !found || err != nil {
		t.Fatalf("FindUser: %v %v", found, err)
	}
	if err := u.PassAppCustom(&u, "dogood"); err != nil {
		t.Errorf("right password refused: %v", err)
	}
	if err := u.PassAppCustom(&u, "dogbad"); err == nil {
		t.Error("wrong password accepted")
	}
}
