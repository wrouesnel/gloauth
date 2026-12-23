package backends

import (
	"slices"
	"testing"

	"github.com/wrouesnel/gloauth/v3/pkg/handler"
)

func TestRegistry(t *testing.T) {
	var built []string
	factory := func(name string) Factory {
		return func(...handler.Option) handler.Handler {
			built = append(built, name)
			return nil
		}
	}
	Register("test-b", factory("b"))
	Register("test-a", factory("a"))

	f, found := Lookup("test-b")
	if !found {
		t.Fatal("test-b isn't registered")
	}
	f()
	if !slices.Equal(built, []string{"b"}) {
		t.Errorf("Lookup returned the wrong factory: built %v", built)
	}
	if _, found := Lookup("test-missing"); found {
		t.Error("an unregistered datastore was found")
	}
	if names := Names(); !slices.IsSorted(names) || !slices.Contains(names, "test-a") || !slices.Contains(names, "test-b") {
		t.Errorf("Names: %v", names)
	}

	defer func() {
		if recover() == nil {
			t.Error("registering a datastore twice didn't panic")
		}
	}()
	Register("test-a", factory("again"))
}
