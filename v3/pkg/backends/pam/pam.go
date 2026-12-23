//go:build pam && cgo

package pam

import (
	"errors"
	"os"

	"github.com/msteinert/pam"

	"github.com/wrouesnel/gloauth/v3/pkg/backends"
	"github.com/wrouesnel/gloauth/v3/pkg/backends/unix"
	"github.com/wrouesnel/gloauth/v3/pkg/handler"
)

func init() {
	backends.Register("pam", NewPamHandler)
}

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
	t, err := pam.StartFunc(pamService(), userName, func(s pam.Style, msg string) (string, error) {
		switch s {
		case pam.PromptEchoOff:
			return password, nil
		case pam.PromptEchoOn, pam.ErrorMsg, pam.TextInfo:
			return "", nil
		}
		return "", errors.New("unrecognized PAM message style")
	})
	if err != nil {
		return err
	}
	if err := t.Authenticate(0); err != nil {
		return err
	}
	return t.AcctMgmt(0)
}

// pamService is the PAM service passwords are checked with.
func pamService() string {
	if _, err := os.Stat("/etc/pam.d/gloauth"); err != nil {
		if _, err := os.Stat("/etc/pam.d/glauth"); err == nil {
			return "glauth"
		}
	}
	return "gloauth"
}
