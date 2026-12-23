package stats

import (
	"expvar"
	"testing"
)

func TestStringerQuotes(t *testing.T) {
	if got := Stringer("v3.0.0").String(); got != `"v3.0.0"` {
		t.Errorf("String() = %s, want the value quoted as JSON", got)
	}
}

func TestMapsArePublished(t *testing.T) {
	General.Set("version", Stringer("v3.0.0"))
	for name, m := range map[string]*expvar.Map{"proxy": General, "proxy_frontend": Frontend, "proxy_backend": Backend} {
		if expvar.Get(name) != m {
			t.Errorf("expvar %q isn't published", name)
		}
	}
	if got := expvar.Get("proxy").String(); got != `{"version": "v3.0.0"}` {
		t.Errorf("proxy = %s", got)
	}
}
