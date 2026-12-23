package idp

import (
	"database/sql"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"github.com/wrouesnel/gloauth/v3/pkg/config"
)

// editState runs statements on a provider's state file while the provider isn't
// running.
func editState(t *testing.T, dir string, statements ...string) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(dir, stateDBFile))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, s := range statements {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
}

// A state file that isn't a database, or whose tables can't be read, stops the
// provider starting rather than starting it with everyone signed out.
func TestStateFileUnreadable(t *testing.T) {
	future := time.Now().Add(time.Hour).Unix()
	for _, tc := range []struct {
		name  string
		setup func(dir string)
		want  string
	}{
		{"not a database", func(dir string) {
			writeFiles(t, dir, map[string]string{stateDBFile: strings.Repeat("not a database ", 100)})
		}, stateDBFile},
		{"table can't be queried", func(dir string) {
			editState(t, dir, `CREATE VIEW sessions AS SELECT 'key' AS key, '{}' AS data`)
		}, "restoring sessions"},
		{"record can't be scanned", func(dir string) {
			editState(t, dir, `CREATE VIEW refresh_tokens AS SELECT 'key' AS key, NULL AS data, `+strconv.FormatInt(future, 10)+` AS expires`)
		}, "restoring sessions"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			tc.setup(dir)
			_, err := New(config.OIDC{Domain: "example.test", StateDir: dir}, users, zerolog.Nop())
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want an error with %q", err, tc.want)
			}
		})
	}
}

// A record that can't be decoded is skipped, and the rest are restored; a
// sign-in saved before sign-ins had handles is given one.
func TestStateFileOddRecords(t *testing.T) {
	cfg := adminConfig(t)
	h := newHarness(t, cfg)
	tokens := h.signInTo(testApp, "alice")
	h.p.Close()

	editState(t, cfg.StateDir,
		`INSERT INTO sessions (key, data, expires) VALUES ('broken', 'not json', 9999999999)`,
		`UPDATE refresh_tokens SET data = json_remove(data, '$.handle')`)
	h = h.restart()
	if n := len(h.p.store.listSessions(timeNow())); n != 1 {
		t.Fatalf("%d sessions restored, want alice's", n)
	}
	for _, rt := range h.p.store.refreshTokens {
		if len(rt.handle) != 16 {
			t.Fatalf("restored sign-in has handle %q", rt.handle)
		}
	}
	if status := h.refreshStatus(testApp, tokens.RefreshToken); status != http.StatusOK {
		t.Fatalf("refreshing a sign-in saved without a handle: %d", status)
	}
}

// When the state file refuses writes, the provider carries on from memory.
func TestStateFileRefusesWrites(t *testing.T) {
	h := newHarness(t, adminConfig(t))
	db := h.p.store.db.db
	for _, table := range tables {
		if _, err := db.Exec(`CREATE TRIGGER refuse_` + table + ` BEFORE INSERT ON ` + table +
			` BEGIN SELECT RAISE(ABORT, 'disk full'); END`); err != nil {
			t.Fatal(err)
		}
	}
	tokens := h.signInTo(testApp, "alice")
	if status := h.userinfoStatus(tokens.AccessToken); status != http.StatusOK {
		t.Fatalf("access token while the state file refuses writes: %d", status)
	}
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM sessions`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("%d sessions saved, %v", n, err)
	}
}

// Expired records are purged from the state file; when it refuses, they're purged
// the next time.
func TestStateFilePurge(t *testing.T) {
	h := newHarness(t, adminConfig(t))
	h.signInTo(testApp, "alice")
	db := h.p.store.db.db
	count := func() int {
		var n int
		if err := db.QueryRow(`SELECT count(*) FROM sessions`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if _, err := db.Exec(`CREATE TRIGGER refuse BEFORE DELETE ON sessions BEGIN SELECT RAISE(ABORT, 'disk trouble'); END`); err != nil {
		t.Fatal(err)
	}
	later := time.Now().Add(48 * time.Hour)
	h.p.store.expire(later)
	if len(h.p.store.listSessions(later)) != 0 || count() != 1 {
		t.Fatalf("while purging is refused: %d sessions in the file", count())
	}
	if _, err := db.Exec(`DROP TRIGGER refuse`); err != nil {
		t.Fatal(err)
	}
	h.p.store.expire(later)
	if count() != 0 {
		t.Fatal("expired session not purged")
	}
}
