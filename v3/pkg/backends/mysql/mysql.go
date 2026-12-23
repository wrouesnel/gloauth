package mysql

import (
	"database/sql"

	_ "github.com/go-sql-driver/mysql"

	"github.com/wrouesnel/gloauth/v3/pkg/backends"
	"github.com/wrouesnel/gloauth/v3/pkg/handler"
	"github.com/wrouesnel/gloauth/v3/pkg/plugins"
)

type MysqlBackend struct {
}

func init() {
	backends.Register("mysql", NewMySQLHandler)
}

func NewMySQLHandler(opts ...handler.Option) handler.Handler {
	backend := MysqlBackend{}
	return plugins.NewDatabaseHandler(backend, opts...)
}

func (b MysqlBackend) GetDriverName() string {
	return "mysql"
}

func (b MysqlBackend) GetPrepareSymbol() string {
	return "?"
}

// Create db/schema if necessary
//
//nolint:errcheck // schema statements are best effort, as they were in the plugin
func (b MysqlBackend) CreateSchema(db *sql.DB) {
	db.Exec(`
CREATE TABLE IF NOT EXISTS users (
	id INTEGER AUTO_INCREMENT PRIMARY KEY,
	name VARCHAR(64) NOT NULL,
	uidnumber INTEGER NOT NULL,
	primarygroup INTEGER NOT NULL,
	othergroups VARCHAR(1024) DEFAULT '',
	givenname VARCHAR(64) DEFAULT '',
	sn VARCHAR(64) DEFAULT '',
	mail VARCHAR(254) DEFAULT '',
	loginshell VARCHAR(64) DEFAULT '',
	homedirectory VARCHAR(64) DEFAULT '',
	disabled SMALLINT  DEFAULT 0,
	passsha256 VARCHAR(64) DEFAULT '',
	passbcrypt VARCHAR(128) DEFAULT '',
	otpsecret VARCHAR(64) DEFAULT '',
	yubikey VARCHAR(128) DEFAULT '',
	sshkeys TEXT DEFAULT (''),
	custattr TEXT DEFAULT ('{}'))
`)
	db.Exec("CREATE UNIQUE INDEX idx_user_name on users(name)")
	db.Exec("CREATE TABLE IF NOT EXISTS ldapgroups (id INTEGER AUTO_INCREMENT PRIMARY KEY, name VARCHAR(64) NOT NULL, gidnumber INTEGER NOT NULL)")
	db.Exec("CREATE UNIQUE INDEX idx_group_name on ldapgroups(name)")
	db.Exec("CREATE TABLE IF NOT EXISTS includegroups (id INTEGER AUTO_INCREMENT PRIMARY KEY, parentgroupid INTEGER NOT NULL, includegroupid INTEGER NOT NULL)")
	db.Exec("CREATE TABLE IF NOT EXISTS capabilities (id INTEGER AUTO_INCREMENT PRIMARY KEY, userid INTEGER NOT NULL, action VARCHAR(128) NOT NULL, object VARCHAR(128) NOT NULL)")
}

// Migrate schema if necessary
//
//nolint:errcheck // schema statements are best effort, as they were in the plugin
func (b MysqlBackend) MigrateSchema(db *sql.DB, checker func(*sql.DB, string, string) bool) {
	if !checker(db, "users", "sshkeys") {
		db.Exec("ALTER TABLE users ADD COLUMN sshkeys TEXT DEFAULT ('')")
	}
	// Earlier versions made passbcrypt too narrow for a hex-encoded bcrypt hash.
	db.Exec("ALTER TABLE users MODIFY passbcrypt VARCHAR(128) DEFAULT ''")
	if checker(db, "`groups`", "name") { // GROUPS is a reserved word since MySQL 8.0.2
		db.Exec("DROP TABLE ldapgroups")
		db.Exec("ALTER TABLE `groups` RENAME ldapgroups")
	}
}
