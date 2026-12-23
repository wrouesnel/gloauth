package postgres

import (
	"database/sql"

	_ "github.com/lib/pq"

	"github.com/wrouesnel/gloauth/v3/pkg/backends"
	"github.com/wrouesnel/gloauth/v3/pkg/handler"
	"github.com/wrouesnel/gloauth/v3/pkg/plugins"
)

type PostgresBackend struct {
}

func init() {
	backends.Register("postgres", NewPostgresHandler)
}

func NewPostgresHandler(opts ...handler.Option) handler.Handler {
	backend := PostgresBackend{}
	return plugins.NewDatabaseHandler(backend, opts...)
}

func (b PostgresBackend) GetDriverName() string {
	return "postgres"
}

func (b PostgresBackend) GetPrepareSymbol() string {
	return "$1"
}

// Create db/schema if necessary
//
//nolint:errcheck // schema statements are best effort, as they were in the plugin
func (b PostgresBackend) CreateSchema(db *sql.DB) {
	db.Exec(`
CREATE TABLE IF NOT EXISTS users (
	id SERIAL PRIMARY KEY,
	name TEXT NOT NULL,
	uidnumber INTEGER NOT NULL,
	primarygroup INTEGER NOT NULL,
	othergroups TEXT DEFAULT '',
	givenname TEXT DEFAULT '',
	sn TEXT DEFAULT '',
	mail TEXT DEFAULT '',
	loginshell TEXT DEFAULT '',
	homedirectory TEXT DEFAULT '',
	disabled SMALLINT  DEFAULT 0,
	passsha256 TEXT DEFAULT '',
	passbcrypt TEXT DEFAULT '',
	otpsecret TEXT DEFAULT '',
	yubikey TEXT DEFAULT '',
	sshkeys TEXT DEFAULT '',
	custattr TEXT DEFAULT '{}')
`)
	db.Exec("CREATE UNIQUE INDEX IF NOT EXISTS idx_user_name on users(name)")
	db.Exec("CREATE TABLE IF NOT EXISTS ldapgroups (id SERIAL PRIMARY KEY, name TEXT NOT NULL, gidnumber INTEGER NOT NULL)")
	db.Exec("CREATE UNIQUE INDEX IF NOT EXISTS idx_group_name on ldapgroups(name)")
	db.Exec("CREATE TABLE IF NOT EXISTS includegroups (id SERIAL PRIMARY KEY, parentgroupid INTEGER NOT NULL, includegroupid INTEGER NOT NULL)")
	db.Exec("CREATE TABLE IF NOT EXISTS capabilities (id SERIAL PRIMARY KEY, userid INTEGER NOT NULL, action TEXT NOT NULL, object TEXT NOT NULL)")
}

// Migrate schema if necessary
//
//nolint:errcheck // schema statements are best effort, as they were in the plugin
func (b PostgresBackend) MigrateSchema(db *sql.DB, checker func(*sql.DB, string, string) bool) {
	if !checker(db, "users", "sshkeys") {
		db.Exec("ALTER TABLE users ADD COLUMN sshkeys TEXT DEFAULT ''")
	}
	if checker(db, "groups", "name") {
		db.Exec("DROP TABLE ldapgroups")
		db.Exec("ALTER TABLE groups RENAME TO ldapgroups")
	}
}
