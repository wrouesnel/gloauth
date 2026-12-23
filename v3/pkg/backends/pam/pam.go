//go:build pam && cgo

package pam

import (
	"errors"
	"os"
	"path/filepath"

	"github.com/msteinert/pam"

	"github.com/wrouesnel/gloauth/v3/pkg/backends"
	"github.com/wrouesnel/gloauth/v3/pkg/backends/unix"
	"github.com/wrouesnel/gloauth/v3/pkg/handler"
)

func init() {
	backends.Register("pam", NewPamHandler)
}

// pamDir is where PAM's service files are, and pamStart starts a PAM
// transaction. Tests replace them to use services of their own.
var (
	pamDir   = "/etc/pam.d"
	pamStart = pam.StartFunc
)

// NewPamHandler creates a new instance of the pam backend.
func NewPamHandler(opts ...handler.Option) handler.Handler {
	return unix.New(authenticatePAM, opts...)
}

// authenticatePAM checks a password with the "gloauth" PAM service, falling
// back to "other" as PAM does when there is no such service. A system set up
// before gloauth was renamed may have a "glauth" service instead, which is used
// when there is no "gloauth" one.
//
// Only root, or a member of the shadow group, can check passwords other than
// its own with pam_unix.
func authenticatePAM(userName, _ string, password string) error {
	if password == "" {
		return errors.New("empty password")
	}
	t, err := pamStart(pamService(), userName, conversation(password))
	if err != nil {
		return err
	}
	if err := t.Authenticate(0); err != nil {
		return err
	}
	return t.AcctMgmt(0)
}

// conversation answers PAM's password prompts with the password.
func conversation(password string) func(pam.Style, string) (string, error) {
	return func(s pam.Style, msg string) (string, error) {
		switch s {
		case pam.PromptEchoOff:
			return password, nil
		case pam.PromptEchoOn, pam.ErrorMsg, pam.TextInfo:
			return "", nil
		}
		return "", errors.New("unrecognized PAM message style")
	}
}

// pamService is the PAM service passwords are checked with.
func pamService() string {
	if _, err := os.Stat(filepath.Join(pamDir, "gloauth")); err != nil {
		if _, err := os.Stat(filepath.Join(pamDir, "glauth")); err == nil {
			return "glauth"
		}
	}
	return "gloauth"
}
