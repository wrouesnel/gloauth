package sqlite

import (
	"database/sql"
	"path/filepath"
	"testing"
)

// Schema statements that fail are skipped rather than crashing the backend.
func TestSchemaOnClosedDatabase(t *testing.T) {
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "gloauth.db"))
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
	SqliteBackend{}.CreateSchema(db)
	// Ask for every migration.
	SqliteBackend{}.MigrateSchema(db, func(_ *sql.DB, table, _ string) bool { return table == "groups" })
}
