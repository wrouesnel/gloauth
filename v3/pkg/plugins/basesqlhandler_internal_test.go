package plugins

import (
	"database/sql"
	"testing"

	semconv "go.opentelemetry.io/otel/semconv/v1.10.0"
)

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
