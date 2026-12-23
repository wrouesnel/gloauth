package idp

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"testing"

	"github.com/rs/zerolog"
)

// The OIDC library's records reach gloauth's log a level down, with their
// attributes, whatever group they're in.
func TestSlogHandler(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(SlogHandler(zerolog.New(&buf).Level(zerolog.InfoLevel))).
		With("issuer", "https://auth.example.test").WithGroup("request")

	for _, tc := range []struct {
		level   slog.Level
		logged  bool
		zerolog string
	}{
		{slog.LevelDebug, false, ""},
		{slog.LevelInfo, false, ""},
		{slog.LevelWarn, true, "info"},
		{slog.LevelError, true, "warn"},
	} {
		buf.Reset()
		if got := log.Enabled(context.Background(), tc.level); got != tc.logged {
			t.Errorf("%s: enabled %v", tc.level, got)
		}
		log.Log(context.Background(), tc.level, "something happened", "client", "app.example.test")
		if !tc.logged {
			if buf.Len() != 0 {
				t.Errorf("%s: logged %s", tc.level, buf.String())
			}
			continue
		}
		var record map[string]any
		if err := json.Unmarshal(buf.Bytes(), &record); err != nil {
			t.Fatalf("%s: %v: %s", tc.level, err, buf.String())
		}
		want := map[string]any{"level": tc.zerolog, "message": "something happened", "component": "oidc",
			"issuer": "https://auth.example.test", "client": "app.example.test"}
		for k, v := range want {
			if record[k] != v {
				t.Errorf("%s: %s is %v, want %v", tc.level, k, record[k], v)
			}
		}
	}
}
