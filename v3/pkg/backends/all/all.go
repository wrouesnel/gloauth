// Package all imports every backend that builds without cgo, registering it
// with the backends package.
package all

import (
	_ "github.com/wrouesnel/gloauth/v3/pkg/backends/mysql"
	_ "github.com/wrouesnel/gloauth/v3/pkg/backends/postgres"
	_ "github.com/wrouesnel/gloauth/v3/pkg/backends/sqlite"
	_ "github.com/wrouesnel/gloauth/v3/pkg/backends/unix"
)
