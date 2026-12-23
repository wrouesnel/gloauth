package all_test

import (
	"testing"

	"github.com/wrouesnel/gloauth/v3/pkg/backends"
	_ "github.com/wrouesnel/gloauth/v3/pkg/backends/all"
)

// Every backend that builds without cgo is registered.
func TestAllRegistered(t *testing.T) {
	for _, name := range []string{"mysql", "postgres", "sqlite", "unix"} {
		if _, found := backends.Lookup(name); !found {
			t.Errorf("%s isn't registered", name)
		}
	}
}
