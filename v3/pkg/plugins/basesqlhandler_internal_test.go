package plugins

import (
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/rs/zerolog"
	semconv "go.opentelemetry.io/otel/semconv/v1.10.0"
	_ "modernc.org/sqlite"

	"github.com/wrouesnel/gloauth/v3/pkg/config"
	"github.com/wrouesnel/gloauth/v3/pkg/handler"
)

// exitCode is what the replaced exit panics with.
type exitCode int

// The program exits when the database can't be opened or reached.
func TestNewDatabaseHandlerExits(t *testing.T) {
	saved := exit
	t.Cleanup(func() { exit = saved })
	exit = func(code int) { panic(exitCode(code)) }

	for name, tc := range map[string]struct {
		driver, database string
	}{
		"unknown driver":     {"no-such-driver", "whatever"},
		"unreachable server": {"sqlite", filepath.Join(t.TempDir(), "missing", "gloauth.db")},
	} {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if got := recover(); got != exitCode(1) {
					t.Errorf("got %v, want exit 1", got)
				}
			}()
			log := zerolog.Nop()
			NewDatabaseHandler(fakeBackend{driver: tc.driver},
				handler.Backend(config.Backend{Database: tc.database}), handler.Logger(&log))
			t.Error("NewDatabaseHandler returned")
		})
	}
}

// fakeBackend is a SqlBackend that only names a driver.
type fakeBackend struct{ driver string }

func (b fakeBackend) GetDriverName() string                                     { return b.driver }
func (b fakeBackend) GetPrepareSymbol() string                                  { return "?" }
func (b fakeBackend) CreateSchema(*sql.DB)                                      {}
func (b fakeBackend) MigrateSchema(*sql.DB, func(*sql.DB, string, string) bool) {}

// Traces name the database system each backend's driver talks to.
func TestOtlpDriverAttribute(t *testing.T) {
	for driver, want := range map[string]string{
		"sqlite":   semconv.DBSystemSqlite.Value.AsString(),
		"sqlite3":  semconv.DBSystemSqlite.Value.AsString(),
		"postgres": semconv.DBSystemPostgreSQL.Value.AsString(),
		"mysql":    semconv.DBSystemMySQL.Value.AsString(),
		"other":    semconv.DBSystemOtherSQL.Value.AsString(),
	} {
		attr := otlpDriverAttribute(fakeBackend{driver: driver})
		if attr.Key != semconv.DBSystemKey || attr.Value.AsString() != want {
			t.Errorf("%s: got %s=%s, want %s", driver, attr.Key, attr.Value.AsString(), want)
		}
	}
}
