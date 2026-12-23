package postgres

import (
	"database/sql"
	"testing"
)

// Schema statements that fail are skipped rather than crashing the backend.
func TestSchemaOnClosedDatabase(t *testing.T) {
	db, err := sql.Open("postgres", "host=127.0.0.1 port=1 dbname=gloauth sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
	PostgresBackend{}.CreateSchema(db)
	// Ask for every migration.
	PostgresBackend{}.MigrateSchema(db, func(_ *sql.DB, table, _ string) bool { return table == "groups" })
}
