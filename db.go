package main

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"time"

	_ "modernc.org/sqlite"
)

// Schema notes: TEXT ids/timestamps and org_id on every table keep this
// portable to Postgres and multi-tenant later. v1 always uses org "default".
const schema = `
CREATE TABLE IF NOT EXISTS settings (org_id TEXT NOT NULL DEFAULT 'default', k TEXT NOT NULL, v TEXT NOT NULL, PRIMARY KEY (org_id, k));
CREATE TABLE IF NOT EXISTS tokens (id TEXT PRIMARY KEY, org_id TEXT NOT NULL DEFAULT 'default', name TEXT NOT NULL, scope TEXT NOT NULL, hash TEXT NOT NULL UNIQUE, created TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS pools (id TEXT PRIMARY KEY, org_id TEXT NOT NULL DEFAULT 'default', label TEXT NOT NULL UNIQUE, image TEXT NOT NULL, max_runners INTEGER NOT NULL, cpus TEXT NOT NULL DEFAULT '', memory TEXT NOT NULL DEFAULT '', created TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS jobs (id TEXT PRIMARY KEY, org_id TEXT NOT NULL DEFAULT 'default', repo TEXT NOT NULL, name TEXT NOT NULL, workflow TEXT NOT NULL, run_id TEXT NOT NULL, labels TEXT NOT NULL, status TEXT NOT NULL, conclusion TEXT NOT NULL DEFAULT '', runner TEXT NOT NULL DEFAULT '', pool TEXT NOT NULL DEFAULT '', url TEXT NOT NULL DEFAULT '', created TEXT NOT NULL, started TEXT NOT NULL DEFAULT '', finished TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS work (id TEXT PRIMARY KEY, org_id TEXT NOT NULL DEFAULT 'default', kind TEXT NOT NULL, ref TEXT NOT NULL, pool TEXT NOT NULL DEFAULT '', status TEXT NOT NULL, agent TEXT NOT NULL DEFAULT '', created TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS secrets (org_id TEXT NOT NULL DEFAULT 'default', name TEXT NOT NULL, ciphertext TEXT NOT NULL, updated TEXT NOT NULL, PRIMARY KEY (org_id, name));
CREATE TABLE IF NOT EXISTS ssh_keys (org_id TEXT NOT NULL DEFAULT 'default', name TEXT NOT NULL, public_key TEXT NOT NULL, private_ciphertext TEXT NOT NULL, created TEXT NOT NULL, PRIMARY KEY (org_id, name));
CREATE TABLE IF NOT EXISTS targets (org_id TEXT NOT NULL DEFAULT 'default', name TEXT NOT NULL, host TEXT NOT NULL, ssh_key TEXT NOT NULL DEFAULT '', protected INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (org_id, name));
CREATE TABLE IF NOT EXISTS tasks (org_id TEXT NOT NULL DEFAULT 'default', name TEXT NOT NULL, target TEXT NOT NULL, script TEXT NOT NULL, secrets TEXT NOT NULL DEFAULT '[]', PRIMARY KEY (org_id, name));
CREATE TABLE IF NOT EXISTS runs (id TEXT PRIMARY KEY, org_id TEXT NOT NULL DEFAULT 'default', task TEXT NOT NULL, target TEXT NOT NULL, status TEXT NOT NULL, triggered_by TEXT NOT NULL, log TEXT NOT NULL DEFAULT '', exit_code INTEGER, created TEXT NOT NULL, started TEXT NOT NULL DEFAULT '', finished TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS audit (id TEXT PRIMARY KEY, org_id TEXT NOT NULL DEFAULT 'default', at TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, detail TEXT NOT NULL);
`

const org = "default"

func openDB(path string) (*sql.DB, error) {
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		return nil, err
	}
	return db, nil
}

func newID() string {
	b := make([]byte, 8)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func now() string { return time.Now().UTC().Format(time.RFC3339) }

func (s *Server) setting(k string) string {
	var v string
	s.db.QueryRow(`SELECT v FROM settings WHERE org_id=? AND k=?`, org, k).Scan(&v)
	return v
}

func (s *Server) setSetting(k, v string) error {
	_, err := s.db.Exec(`INSERT INTO settings (org_id,k,v) VALUES (?,?,?) ON CONFLICT (org_id,k) DO UPDATE SET v=excluded.v`, org, k, v)
	return err
}

func (s *Server) audit(actor, action, detail string) {
	s.db.Exec(`INSERT INTO audit (id,org_id,at,actor,action,detail) VALUES (?,?,?,?,?,?)`, newID(), org, now(), actor, action, detail)
}

// queryMaps runs a query and returns rows as JSON-friendly maps.
func (s *Server) queryMaps(q string, args ...any) ([]map[string]any, error) {
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cols, _ := rows.Columns()
	out := []map[string]any{}
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return nil, err
		}
		m := map[string]any{}
		for i, c := range cols {
			if b, ok := vals[i].([]byte); ok {
				m[c] = string(b)
			} else {
				m[c] = vals[i]
			}
		}
		out = append(out, m)
	}
	return out, rows.Err()
}
