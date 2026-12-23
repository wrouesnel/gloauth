//go:build pam && cgo

package all

import (
	_ "github.com/wrouesnel/gloauth/v3/pkg/backends/pam"
)
