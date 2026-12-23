package mysql

import (
	"database/sql"
	"testing"
)

// Schema statements that fail are skipped rather than crashing the backend.
func TestSchemaOnClosedDatabase(t *testing.T) {
	db, err := sql.Open("mysql", "gloauth@tcp(127.0.0.1:1)/gloauth")
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
	MysqlBackend{}.CreateSchema(db)
	// Ask for every migration.
	MysqlBackend{}.MigrateSchema(db, func(_ *sql.DB, table, _ string) bool { return table == "groups" })
}
