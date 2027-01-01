package main

// S5 schema guard: before the first write to whatsapp.db or messages.db the
// bridge checks both databases read-only (under the session lock) and refuses
// every state it would otherwise migrate, reinitialise or misread. whatsmeow
// migrates automatically in sqlstore.New and dbutil writes its version table
// even while reading the version, so the check uses its own read-only,
// immutable connection on an already opened, verified file descriptor.
//
// The expected schemas are derived at runtime from the code that writes them:
// the pinned whatsmeow upgrade table (in memory) and messagesSchemaSQL. There
// is no migration and no switch to disable the guard.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"sort"
	"strings"
	"syscall"

	"go.mau.fi/whatsmeow/store/sqlstore"
)

// sessionMarkerName is written only by the deployment registry (stage 07.7c):
// a session volume with it belongs to a registered session instance.
const sessionMarkerName = "session.instance"

// Database states of the guard (log values).
const (
	dbAbsent      = "absent"     // no file or an empty file
	dbSupported   = "supported"  // exactly the schema this bridge writes
	dbOlder       = "older"      // whatsmeow version below this bridge (would be migrated)
	dbNewer       = "newer"      // whatsmeow version above this bridge
	dbCorrupt     = "corrupt"    // not SQLite, not a rollback-journal database, integrity check failed
	dbUnknown     = "unknown"    // readable, but not a schema this bridge knows
	dbIncomplete  = "incomplete" // hot journal, WAL/SHM, or one database without the other
	dbMissingSess = "missing_registered_session"
)

var (
	errSchemaRefused = errors.New("database schema refused")
	sqliteTableName  = regexp.MustCompile(`^[a-z_]{1,64}$`)
)

// schemaRefusal carries fixed log values only (states and a reason text).
type schemaRefusal struct{ session, messages, reason string }

func (e *schemaRefusal) Error() string { return e.reason }
func (e *schemaRefusal) Unwrap() error { return errSchemaRefused }

// fileIdentity of a database file at check time (exists=false: absent).
type fileIdentity struct {
	exists           bool
	dev, ino         uint64
	size, mtimeNanos int64
}

// schemaCheck is the guard's result for one start.
type schemaCheck struct {
	Session, Messages string
	Registered        bool
	Fresh             bool // both databases absent: this start initialises them
	session, messages fileIdentity
}

type expectedSchema struct {
	version, compat int
	tables          map[string][]string // whatsmeow tables and their sorted columns
	messages        [][4]sql.NullString // sqlite_master rows of messages.db
}

// expectedSchemas builds the schemas this binary writes, in memory only.
func expectedSchemas(ctx context.Context) (*expectedSchema, error) {
	exp := &expectedSchema{}
	db, err := sql.Open("sqlite3", "file:wa-expected-session?mode=memory&_foreign_keys=on")
	if err != nil {
		return nil, err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if err := sqlstore.NewWithDB(db, "sqlite3", nil).Upgrade(ctx); err != nil {
		return nil, err
	}
	if err := db.QueryRowContext(ctx, "SELECT version, compat FROM whatsmeow_version").Scan(&exp.version, &exp.compat); err != nil {
		return nil, err
	}
	if exp.tables, err = tableColumns(ctx, db); err != nil {
		return nil, err
	}
	mdb, err := sql.Open("sqlite3", "file:wa-expected-messages?mode=memory")
	if err != nil {
		return nil, err
	}
	defer mdb.Close()
	mdb.SetMaxOpenConns(1)
	if _, err := mdb.ExecContext(ctx, messagesSchemaSQL); err != nil {
		return nil, err
	}
	if exp.messages, err = masterRows(ctx, mdb); err != nil {
		return nil, err
	}
	return exp, nil
}

func tableColumns(ctx context.Context, db *sql.DB) (map[string][]string, error) {
	rows, err := db.QueryContext(ctx, "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")
	if err != nil {
		return nil, err
	}
	var names []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			rows.Close()
			return nil, err
		}
		names = append(names, n)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	tables := make(map[string][]string, len(names))
	for _, n := range names {
		if !sqliteTableName.MatchString(n) {
			tables[n] = nil // an unexpected name never equals the expected set
			continue
		}
		cols, err := db.QueryContext(ctx, fmt.Sprintf("SELECT name FROM pragma_table_info('%s')", n))
		if err != nil {
			return nil, err
		}
		var list []string
		for cols.Next() {
			var c string
			if err := cols.Scan(&c); err != nil {
				cols.Close()
				return nil, err
			}
			list = append(list, c)
		}
		cols.Close()
		if err := cols.Err(); err != nil {
			return nil, err
		}
		sort.Strings(list)
		tables[n] = list
	}
	return tables, nil
}

func masterRows(ctx context.Context, db *sql.DB) ([][4]sql.NullString, error) {
	rows, err := db.QueryContext(ctx, "SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY type, name")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out [][4]sql.NullString
	for rows.Next() {
		var r [4]sql.NullString
		if err := rows.Scan(&r[0], &r[1], &r[2], &r[3]); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func sameTables(a, b map[string][]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		w, ok := b[k]
		if !ok || v == nil || strings.Join(v, ",") != strings.Join(w, ",") {
			return false
		}
	}
	return true
}

func sameRows(a, b [][4]sql.NullString) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// dbFile inspects one database and its SQLite sidecars without opening them
// for writing. unsafe files are errors (never repaired); an interrupted
// transaction (hot journal) or WAL files make the database incomplete.
func dbFile(root *os.Root, name string) (fileIdentity, bool, error) {
	incomplete := false
	for _, s := range sqliteSidecarSuffixes {
		fi, err := root.Lstat(name + s)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return fileIdentity{}, false, fmt.Errorf("cannot inspect %s%s: %s", name, s, osErrorKind(err))
		}
		if !fi.Mode().IsRegular() {
			return fileIdentity{}, false, fmt.Errorf("%s%s is not a regular file", name, s)
		}
		// an empty journal is not hot; WAL/SHM never belong to these databases
		if s != "-journal" || fi.Size() > 0 {
			incomplete = true
		}
	}
	fi, err := root.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return fileIdentity{}, incomplete, nil
	}
	if err != nil {
		return fileIdentity{}, false, fmt.Errorf("cannot inspect %s: %s", name, osErrorKind(err))
	}
	id, err := identityOf(fi, name)
	return id, incomplete, err
}

func identityOf(fi os.FileInfo, name string) (fileIdentity, error) {
	if fi.Mode()&fs.ModeSymlink != 0 {
		return fileIdentity{}, fmt.Errorf("%s must not be a symlink", name)
	}
	if !fi.Mode().IsRegular() {
		return fileIdentity{}, fmt.Errorf("%s is not a regular file", name)
	}
	if owned, supported := ownedByCurrentUser(fi); supported && !owned {
		return fileIdentity{}, fmt.Errorf("%s is not owned by the current user", name)
	}
	if n, supported := linkCount(fi); supported && n != 1 {
		return fileIdentity{}, fmt.Errorf("%s must not have additional hard links", name)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fileIdentity{}, fmt.Errorf("%s cannot be identified on this platform", name)
	}
	return fileIdentity{exists: true, dev: uint64(st.Dev), ino: uint64(st.Ino), size: fi.Size(), mtimeNanos: fi.ModTime().UnixNano()}, nil
}

// openVerified opens name read-only without following links and checks that
// the opened file is the inspected one; SQLite then reads exactly this file.
func openVerified(root *os.Root, name string, want fileIdentity) (*os.File, error) {
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("cannot open %s: %s", name, osErrorKind(err))
	}
	fi, err := f.Stat()
	if err == nil {
		var got fileIdentity
		if got, err = identityOf(fi, name); err == nil && got != want {
			err = fmt.Errorf("%s changed while it was checked", name)
		}
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// readOnlyDB is an immutable, query-only SQLite connection on an open file.
func readOnlyDB(f *os.File) (*sql.DB, error) {
	db, err := sql.Open("sqlite3", fmt.Sprintf("file:/proc/self/fd/%d?mode=ro&immutable=1&_query_only=1", f.Fd()))
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	return db, nil
}

// sqliteHeaderOK: a SQLite 3 file in rollback-journal mode (never WAL).
func sqliteHeaderOK(f *os.File) bool {
	head := make([]byte, 100)
	n, err := f.ReadAt(head, 0)
	return err == nil && n == 100 && string(head[:16]) == "SQLite format 3\x00" && head[18] == 1 && head[19] == 1
}

func checkIntegrity(ctx context.Context, db *sql.DB, pragma string) bool {
	rows, err := db.QueryContext(ctx, "PRAGMA "+pragma)
	if err != nil {
		return false
	}
	defer rows.Close()
	var results []string
	for rows.Next() {
		var s string
		if rows.Scan(&s) != nil {
			return false
		}
		results = append(results, s)
	}
	return rows.Err() == nil && len(results) == 1 && results[0] == "ok"
}

// sessionState classifies a non-empty whatsapp.db (devices: rows in
// whatsmeow_device; no key column is read).
func sessionState(ctx context.Context, f *os.File, exp *expectedSchema) (string, int, error) {
	if !sqliteHeaderOK(f) {
		return dbCorrupt, 0, nil
	}
	db, err := readOnlyDB(f)
	if err != nil {
		return "", 0, err
	}
	defer db.Close()
	if !checkIntegrity(ctx, db, "integrity_check") {
		return dbCorrupt, 0, ctx.Err()
	}
	tables, err := tableColumns(ctx, db)
	if err != nil {
		return dbCorrupt, 0, ctx.Err()
	}
	if _, ok := tables["whatsmeow_version"]; !ok {
		return dbUnknown, 0, nil
	}
	rows, err := db.QueryContext(ctx, "SELECT version, compat FROM whatsmeow_version")
	if err != nil {
		return dbUnknown, 0, ctx.Err()
	}
	var versions [][2]sql.NullInt64
	for rows.Next() {
		var v [2]sql.NullInt64
		if rows.Scan(&v[0], &v[1]) != nil {
			rows.Close()
			return dbUnknown, 0, ctx.Err()
		}
		versions = append(versions, v)
	}
	rows.Close()
	if len(versions) != 1 || !versions[0][0].Valid || !versions[0][1].Valid {
		return dbUnknown, 0, nil
	}
	version, compat := versions[0][0].Int64, versions[0][1].Int64
	switch {
	case version < int64(exp.version):
		return dbOlder, 0, nil
	case version > int64(exp.version):
		return dbNewer, 0, nil
	case compat != int64(exp.compat) || !sameTables(tables, exp.tables):
		return dbUnknown, 0, nil
	}
	var devices int
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM whatsmeow_device").Scan(&devices); err != nil || devices > 1 {
		return dbUnknown, 0, ctx.Err()
	}
	return dbSupported, devices, nil
}

// messagesState classifies a non-empty messages.db.
func messagesState(ctx context.Context, f *os.File, exp *expectedSchema) (string, error) {
	if !sqliteHeaderOK(f) {
		return dbCorrupt, nil
	}
	db, err := readOnlyDB(f)
	if err != nil {
		return "", err
	}
	defer db.Close()
	if !checkIntegrity(ctx, db, "quick_check") {
		return dbCorrupt, ctx.Err()
	}
	rows, err := masterRows(ctx, db)
	if err != nil {
		return dbCorrupt, ctx.Err()
	}
	var userVersion int
	if err := db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&userVersion); err != nil {
		return dbCorrupt, ctx.Err()
	}
	if userVersion != 0 || !sameRows(rows, exp.messages) {
		return dbUnknown, nil
	}
	return dbSupported, nil
}

// checkDatabaseSchemas is the guard. It runs under the session lock, before
// any database file is created, changed or opened for writing, and before
// WhatsApp or REST start. It writes nothing.
func checkDatabaseSchemas(ctx context.Context, p *preparedDirs) (*schemaCheck, error) {
	res := &schemaCheck{Session: dbAbsent, Messages: dbAbsent}
	refuse := func(reason string) (*schemaCheck, error) {
		return res, &schemaRefusal{session: res.Session, messages: res.Messages, reason: reason}
	}
	if fi, err := p.Store.Lstat(sessionMarkerName); err == nil {
		if !fi.Mode().IsRegular() {
			return nil, fmt.Errorf("%s is not a regular file", sessionMarkerName)
		}
		res.Registered = true
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("cannot inspect %s: %s", sessionMarkerName, osErrorKind(err))
	}

	sid, sIncomplete, err := dbFile(p.Store, sessionDBName)
	if err != nil {
		return nil, err
	}
	mid, mIncomplete, err := dbFile(p.messagesRoot(), messagesDBName)
	if err != nil {
		return nil, err
	}
	res.session, res.messages = sid, mid
	if sIncomplete || mIncomplete {
		if sIncomplete {
			res.Session = dbIncomplete
		}
		if mIncomplete {
			res.Messages = dbIncomplete
		}
		return refuse("a database has a hot journal or WAL files (interrupted write or foreign use); never recovered automatically")
	}
	sessionEmpty, messagesEmpty := !sid.exists || sid.size == 0, !mid.exists || mid.size == 0

	if sessionEmpty {
		if res.Registered {
			res.Session = dbMissingSess
			return refuse("the session database is missing or empty but the volume belongs to a registered session; a registered session is never initialised again")
		}
		if !messagesEmpty {
			res.Messages = dbIncomplete
			return refuse("messages.db exists without a session database; refused")
		}
		res.Fresh = true
		return res, nil
	}

	exp, err := expectedSchemas(ctx)
	if err != nil {
		return nil, errors.New("the expected schemas could not be built")
	}
	sf, err := openVerified(p.Store, sessionDBName, sid)
	if err != nil {
		return nil, err
	}
	state, devices, err := sessionState(ctx, sf, exp)
	sf.Close()
	if err != nil {
		return nil, errors.New("the session database check did not finish")
	}
	res.Session = state
	switch state {
	case dbOlder:
		return refuse("the session database has an older whatsmeow schema; it would be migrated automatically (never done without an explicit migration stage)")
	case dbNewer:
		return refuse("the session database has a newer whatsmeow schema than this bridge")
	case dbCorrupt:
		return refuse("the session database is not an intact SQLite database in rollback-journal mode")
	case dbUnknown:
		return refuse("the session database has an unknown schema (tables, columns, version rows or devices)")
	}

	if messagesEmpty {
		if devices == 0 && !res.Registered {
			return res, nil // an unfinished first pairing: messages.db is created now
		}
		res.Messages = dbIncomplete
		return refuse("messages.db is missing or empty although the session database holds a session")
	}
	mf, err := openVerified(p.messagesRoot(), messagesDBName, mid)
	if err != nil {
		return nil, err
	}
	state, err = messagesState(ctx, mf, exp)
	mf.Close()
	if err != nil {
		return nil, errors.New("the messages database check did not finish")
	}
	res.Messages = state
	if state != dbSupported {
		return refuse("messages.db does not have the schema this bridge creates")
	}
	return res, nil
}

// recheckDatabaseFiles runs right before the databases are opened for
// writing (still under the session lock): existing files must be the checked
// ones; files that were absent may only be the empty files that
// prepareDatabaseFiles created.
func recheckDatabaseFiles(p *preparedDirs, c *schemaCheck) error {
	for _, d := range []struct {
		root *os.Root
		name string
		want fileIdentity
	}{{p.Store, sessionDBName, c.session}, {p.messagesRoot(), messagesDBName, c.messages}} {
		fi, err := d.root.Lstat(d.name)
		if err != nil {
			return fmt.Errorf("cannot inspect %s: %s", d.name, osErrorKind(err))
		}
		got, err := identityOf(fi, d.name)
		if err != nil {
			return err
		}
		if d.want.exists {
			if got != d.want {
				return fmt.Errorf("%s changed after the schema check", d.name)
			}
		} else if got.size != 0 {
			return fmt.Errorf("%s appeared with content after the schema check", d.name)
		}
	}
	return nil
}
