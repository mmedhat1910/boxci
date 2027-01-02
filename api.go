package main

import (
	"database/sql"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed web/index.html
var dashboardHTML []byte

//go:embed web/favicon.ico
var favicon []byte

type Server struct {
	db      *sql.DB
	box     *Box
	baseURL string

	noAgent    bool     // no built-in agent, so no builds
	buildCache string   // Docker build cache limit, e.g. 20GB
	tmpDir     string   // private scratch space, cleared on start
	tagErrors  sync.Map // project -> why automatic builds are stuck
}

var scopeLevel = map[string]int{"read": 1, "operate": 2, "admin": 3}

type caller struct {
	Name  string
	Scope string
	Human bool // authenticated through the dashboard session cookie
}

type ctxHandler func(w http.ResponseWriter, r *http.Request, c caller)

func (s *Server) lookupToken(tok string) (caller, bool) {
	var c caller
	err := s.db.QueryRow(`SELECT name, scope FROM tokens WHERE org_id=? AND hash=?`, org, hashToken(tok)).Scan(&c.Name, &c.Scope)
	return c, err == nil
}

func (s *Server) authenticate(r *http.Request) (caller, bool) {
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		return s.lookupToken(strings.TrimPrefix(h, "Bearer "))
	}
	if ck, err := r.Cookie("boxci_session"); err == nil {
		c, ok := s.lookupToken(ck.Value)
		c.Human = true
		return c, ok
	}
	return caller{}, false
}

// need wraps a handler with a minimum scope. "agent" is its own scope;
// "human" means an admin dashboard session (bearer tokens can't approve).
func (s *Server) need(scope string, h ctxHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, ok := s.authenticate(r)
		if !ok {
			httpErr(w, 401, "unauthorized")
			return
		}
		switch scope {
		case "agent":
			ok = c.Scope == "agent"
		case "human":
			ok = c.Human && c.Scope == "admin"
		default:
			ok = scopeLevel[c.Scope] >= scopeLevel[scope]
		}
		if !ok {
			httpErr(w, 403, "token scope "+c.Scope+" cannot do this (needs "+scope+")")
			return
		}
		if c.Human {
			c.Name = "dashboard:" + c.Name
		}
		h(w, r, c)
	}
}

func httpErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func readJSON(r *http.Request, v any) error {
	return json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20)).Decode(v)
}

var nameRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
var envNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)

func (s *Server) routes() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(dashboardHTML)
	})
	m.HandleFunc("GET /favicon.ico", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/x-icon")
		w.Header().Set("Cache-Control", "max-age=86400")
		w.Write(favicon)
	})
	m.HandleFunc("POST /api/login", s.login)
	m.HandleFunc("POST /api/logout", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "boxci_session", Path: "/", MaxAge: -1})
		w.WriteHeader(204)
	})
	m.HandleFunc("GET /api/me", s.need("read", func(w http.ResponseWriter, r *http.Request, c caller) {
		writeJSON(w, 200, map[string]any{"name": c.Name, "scope": c.Scope, "human": c.Human})
	}))

	// pools
	m.HandleFunc("GET /api/pools", s.need("read", s.listPools))
	m.HandleFunc("POST /api/pools", s.need("admin", s.createPool))
	m.HandleFunc("POST /api/pools/{label}/scale", s.need("operate", s.scalePool))
	m.HandleFunc("DELETE /api/pools/{label}", s.need("admin", s.deleteRow("pools", "label", "pool.delete")))

	// jobs (mirrored from GitHub)
	m.HandleFunc("GET /api/jobs", s.need("read", s.listJobs))
	m.HandleFunc("GET /api/jobs/{id}", s.need("read", s.getOne(`SELECT * FROM jobs WHERE org_id=? AND id=?`)))

	// deploy targets, tasks, runs
	m.HandleFunc("GET /api/targets", s.need("read", s.list(`SELECT name,host,ssh_key,protected FROM targets WHERE org_id=? ORDER BY name`)))
	m.HandleFunc("POST /api/targets", s.need("admin", s.upsertTarget))
	m.HandleFunc("DELETE /api/targets/{name}", s.need("admin", s.deleteRow("targets", "name", "target.delete")))
	m.HandleFunc("GET /api/tasks", s.need("read", s.list(`SELECT name,target,script,secrets FROM tasks WHERE org_id=? ORDER BY name`)))
	m.HandleFunc("POST /api/tasks", s.need("admin", s.upsertTask))
	m.HandleFunc("DELETE /api/tasks/{name}", s.need("admin", s.deleteRow("tasks", "name", "task.delete")))
	m.HandleFunc("POST /api/tasks/{name}/run", s.need("operate", s.runTask))
	m.HandleFunc("GET /api/runs", s.need("read", s.listRuns))
	m.HandleFunc("GET /api/runs/{id}", s.need("read", s.getOne(`SELECT * FROM runs WHERE org_id=? AND id=?`)))
	m.HandleFunc("POST /api/runs/{id}/approve", s.need("human", s.decideRun(true)))
	m.HandleFunc("POST /api/runs/{id}/reject", s.need("human", s.decideRun(false)))

	s.releaseRoutes(m)

	// secrets & ssh keys (write-only)
	m.HandleFunc("GET /api/secrets", s.need("read", s.list(`SELECT name,updated FROM secrets WHERE org_id=? ORDER BY name`)))
	m.HandleFunc("PUT /api/secrets/{name}", s.need("admin", s.setSecret))
	m.HandleFunc("DELETE /api/secrets/{name}", s.need("admin", s.deleteRow("secrets", "name", "secret.delete")))
	m.HandleFunc("GET /api/ssh-keys", s.need("read", s.list(`SELECT name,public_key,created FROM ssh_keys WHERE org_id=? ORDER BY name`)))
	m.HandleFunc("POST /api/ssh-keys", s.need("admin", s.createSSHKey))
	m.HandleFunc("DELETE /api/ssh-keys/{name}", s.need("admin", s.deleteRow("ssh_keys", "name", "sshkey.delete")))

	// tokens, audit, metrics
	m.HandleFunc("GET /api/tokens", s.need("admin", s.list(`SELECT id,name,scope,created FROM tokens WHERE org_id=? ORDER BY created`)))
	m.HandleFunc("POST /api/tokens", s.need("admin", s.createToken))
	m.HandleFunc("DELETE /api/tokens/{id}", s.need("admin", s.deleteRow("tokens", "id", "token.delete")))
	m.HandleFunc("GET /api/audit", s.need("admin", s.list(`SELECT at,actor,action,detail FROM audit WHERE org_id=? ORDER BY at DESC LIMIT 500`)))
	m.HandleFunc("GET /api/metrics", s.need("read", s.metrics))

	// GitHub
	m.HandleFunc("GET /api/github", s.need("admin", s.githubStatus))
	m.HandleFunc("GET /github/callback", s.githubCallback)
	m.HandleFunc("POST /github/webhook", s.githubWebhook)

	// host agent (outbound long-poll)
	m.HandleFunc("GET /api/agent/next", s.need("agent", s.agentNext))
	m.HandleFunc("POST /api/agent/runs/{id}/log", s.need("agent", s.agentLog))
	m.HandleFunc("POST /api/agent/runs/{id}/finish", s.need("agent", s.agentFinish))
	m.HandleFunc("POST /api/agent/work/{id}/done", s.need("agent", s.agentWorkDone))
	return m
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var in struct{ Token string }
	if readJSON(r, &in) != nil {
		httpErr(w, 400, "bad json")
		return
	}
	c, ok := s.lookupToken(in.Token)
	if !ok || c.Scope != "admin" {
		httpErr(w, 401, "need an admin token")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "boxci_session", Value: in.Token, Path: "/", HttpOnly: true,
		SameSite: http.SameSiteStrictMode, Secure: strings.HasPrefix(s.baseURL, "https://"), MaxAge: 7 * 86400})
	s.audit("dashboard:"+c.Name, "login", "")
	w.WriteHeader(204)
}

func (s *Server) list(q string) ctxHandler {
	return func(w http.ResponseWriter, r *http.Request, c caller) {
		rows, err := s.queryMaps(q, org)
		if err != nil {
			httpErr(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, rows)
	}
}

func (s *Server) getOne(q string) ctxHandler {
	return func(w http.ResponseWriter, r *http.Request, c caller) {
		rows, err := s.queryMaps(q, org, r.PathValue("id"))
		if err != nil || len(rows) == 0 {
			httpErr(w, 404, "not found")
			return
		}
		writeJSON(w, 200, rows[0])
	}
}

func (s *Server) deleteRow(table, col, action string) ctxHandler {
	return func(w http.ResponseWriter, r *http.Request, c caller) {
		key := r.PathValue(col)
		res, _ := s.db.Exec(`DELETE FROM `+table+` WHERE org_id=? AND `+col+`=?`, org, key)
		if n, _ := res.RowsAffected(); n == 0 {
			httpErr(w, 404, "not found")
			return
		}
		s.audit(c.Name, action, key)
		w.WriteHeader(204)
	}
}

// ---- pools ----

func (s *Server) listPools(w http.ResponseWriter, r *http.Request, c caller) {
	rows, err := s.queryMaps(`SELECT p.label,p.image,p.max_runners,p.cpus,p.memory,
		(SELECT COUNT(*) FROM work w WHERE w.pool=p.label AND w.status='claimed') AS running,
		(SELECT COUNT(*) FROM work w WHERE w.pool=p.label AND w.status='queued') AS queued
		FROM pools p WHERE p.org_id=? ORDER BY p.label`, org)
	if err != nil {
		httpErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, rows)
}

func (s *Server) createPool(w http.ResponseWriter, r *http.Request, c caller) {
	var in struct {
		Label, Image, CPUs, Memory string
		MaxRunners                 int `json:"max_runners"`
	}
	if readJSON(r, &in) != nil || !nameRe.MatchString(in.Label) {
		httpErr(w, 400, "label required (letters, digits, - _ .)")
		return
	}
	if in.Image == "" {
		in.Image = "ghcr.io/actions/actions-runner:latest"
	}
	if in.MaxRunners <= 0 {
		in.MaxRunners = 2
	}
	_, err := s.db.Exec(`INSERT INTO pools (id,org_id,label,image,max_runners,cpus,memory,created) VALUES (?,?,?,?,?,?,?,?)
		ON CONFLICT (label) DO UPDATE SET image=excluded.image,max_runners=excluded.max_runners,cpus=excluded.cpus,memory=excluded.memory`,
		newID(), org, in.Label, in.Image, in.MaxRunners, in.CPUs, in.Memory, now())
	if err != nil {
		httpErr(w, 500, err.Error())
		return
	}
	s.audit(c.Name, "pool.upsert", fmt.Sprintf("%s image=%s max=%d", in.Label, in.Image, in.MaxRunners))
	writeJSON(w, 200, map[string]string{"label": in.Label})
}

func (s *Server) scalePool(w http.ResponseWriter, r *http.Request, c caller) {
	var in struct {
		MaxRunners int `json:"max_runners"`
	}
	if readJSON(r, &in) != nil || in.MaxRunners < 0 || in.MaxRunners > 100 {
		httpErr(w, 400, "max_runners must be 0..100")
		return
	}
	res, _ := s.db.Exec(`UPDATE pools SET max_runners=? WHERE org_id=? AND label=?`, in.MaxRunners, org, r.PathValue("label"))
	if n, _ := res.RowsAffected(); n == 0 {
		httpErr(w, 404, "no such pool")
		return
	}
	s.audit(c.Name, "pool.scale", fmt.Sprintf("%s max=%d", r.PathValue("label"), in.MaxRunners))
	writeJSON(w, 200, map[string]int{"max_runners": in.MaxRunners})
}

// ---- jobs ----

func limitParam(r *http.Request) int {
	n, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if n <= 0 || n > 500 {
		return 100
	}
	return n
}

func (s *Server) listJobs(w http.ResponseWriter, r *http.Request, c caller) {
	q := `SELECT * FROM jobs WHERE org_id=?`
	args := []any{org}
	if st := r.URL.Query().Get("status"); st != "" {
		q += ` AND status=?`
		args = append(args, st)
	}
	if repo := r.URL.Query().Get("repo"); repo != "" {
		q += ` AND repo=?`
		args = append(args, repo)
	}
	q += ` ORDER BY created DESC LIMIT ` + strconv.Itoa(limitParam(r))
	rows, err := s.queryMaps(q, args...)
	if err != nil {
		httpErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, rows)
}

// ---- targets / tasks / runs ----

func (s *Server) upsertTarget(w http.ResponseWriter, r *http.Request, c caller) {
	var in struct {
		Name, Host string
		SSHKey     string `json:"ssh_key"`
		Protected  bool
	}
	if readJSON(r, &in) != nil || !nameRe.MatchString(in.Name) || in.Host == "" {
		httpErr(w, 400, "name and host required (host = 'local' or user@host[:port])")
		return
	}
	if in.Host != "local" && in.SSHKey == "" {
		httpErr(w, 400, "remote targets need an ssh_key")
		return
	}
	_, err := s.db.Exec(`INSERT INTO targets (org_id,name,host,ssh_key,protected) VALUES (?,?,?,?,?)
		ON CONFLICT (org_id,name) DO UPDATE SET host=excluded.host,ssh_key=excluded.ssh_key,protected=excluded.protected`,
		org, in.Name, in.Host, in.SSHKey, in.Protected)
	if err != nil {
		httpErr(w, 500, err.Error())
		return
	}
	s.audit(c.Name, "target.upsert", fmt.Sprintf("%s host=%s key=%s protected=%v", in.Name, in.Host, in.SSHKey, in.Protected))
	writeJSON(w, 200, map[string]string{"name": in.Name})
}

func (s *Server) upsertTask(w http.ResponseWriter, r *http.Request, c caller) {
	var in struct {
		Name, Target, Script string
		Secrets              []string
	}
	if readJSON(r, &in) != nil || !nameRe.MatchString(in.Name) || in.Target == "" || in.Script == "" {
		httpErr(w, 400, "name, target and script required")
		return
	}
	for _, n := range in.Secrets {
		if !envNameRe.MatchString(n) {
			httpErr(w, 400, "secret names must be valid env var names: "+n)
			return
		}
	}
	if in.Secrets == nil {
		in.Secrets = []string{}
	}
	sec, _ := json.Marshal(in.Secrets)
	_, err := s.db.Exec(`INSERT INTO tasks (org_id,name,target,script,secrets) VALUES (?,?,?,?,?)
		ON CONFLICT (org_id,name) DO UPDATE SET target=excluded.target,script=excluded.script,secrets=excluded.secrets`,
		org, in.Name, in.Target, in.Script, string(sec))
	if err != nil {
		httpErr(w, 500, err.Error())
		return
	}
	s.audit(c.Name, "task.upsert", fmt.Sprintf("%s target=%s secrets=%s", in.Name, in.Target, sec))
	writeJSON(w, 200, map[string]string{"name": in.Name})
}

func (s *Server) runTask(w http.ResponseWriter, r *http.Request, c caller) {
	name := r.PathValue("name")
	var target string
	var protected bool
	err := s.db.QueryRow(`SELECT t.target, g.protected FROM tasks t JOIN targets g ON g.org_id=t.org_id AND g.name=t.target
		WHERE t.org_id=? AND t.name=?`, org, name).Scan(&target, &protected)
	if err != nil {
		httpErr(w, 404, "no such task (or its target is missing)")
		return
	}
	id := newID()
	status := "queued"
	if protected {
		status = "pending_approval"
	}
	tx, _ := s.db.Begin()
	tx.Exec(`INSERT INTO runs (id,org_id,task,target,status,triggered_by,created) VALUES (?,?,?,?,?,?,?)`, id, org, name, target, status, c.Name, now())
	if !protected {
		tx.Exec(`INSERT INTO work (id,org_id,kind,ref,status,created) VALUES (?,?,'task',?,'queued',?)`, newID(), org, id, now())
	}
	if err := tx.Commit(); err != nil {
		httpErr(w, 500, err.Error())
		return
	}
	s.audit(c.Name, "task.run", fmt.Sprintf("%s run=%s status=%s", name, id, status))
	writeJSON(w, 202, map[string]string{"id": id, "status": status})
}

func (s *Server) listRuns(w http.ResponseWriter, r *http.Request, c caller) {
	q := `SELECT id,kind,project,release,task,target,status,triggered_by,exit_code,created,started,finished FROM runs WHERE org_id=?`
	args := []any{org}
	if t := r.URL.Query().Get("task"); t != "" {
		q += ` AND task=?`
		args = append(args, t)
	}
	q += ` ORDER BY created DESC LIMIT ` + strconv.Itoa(limitParam(r))
	rows, err := s.queryMaps(q, args...)
	if err != nil {
		httpErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, rows)
}

func (s *Server) decideRun(approve bool) ctxHandler {
	return func(w http.ResponseWriter, r *http.Request, c caller) {
		id := r.PathValue("id")
		status := "rejected"
		if approve {
			status = "queued"
		}
		tx, _ := s.db.Begin()
		res, _ := tx.Exec(`UPDATE runs SET status=? WHERE org_id=? AND id=? AND status='pending_approval'`, status, org, id)
		if n, _ := res.RowsAffected(); n == 0 {
			tx.Rollback()
			httpErr(w, 409, "run is not pending approval")
			return
		}
		if approve {
			var kind, agent string
			tx.QueryRow(`SELECT kind FROM runs WHERE id=?`, id).Scan(&kind)
			if kind != "task" {
				agent = builtinAgent // it has the images
			}
			insertRunWork(tx, id, agent)
		} else {
			tx.Exec(`UPDATE runs SET finished=? WHERE id=?`, now(), id)
		}
		tx.Commit()
		s.audit(c.Name, "run."+map[bool]string{true: "approve", false: "reject"}[approve], id)
		writeJSON(w, 200, map[string]string{"status": status})
	}
}

// ---- secrets / ssh keys / tokens ----

func (s *Server) setSecret(w http.ResponseWriter, r *http.Request, c caller) {
	name := r.PathValue("name")
	var in struct{ Value string }
	if !envNameRe.MatchString(name) || readJSON(r, &in) != nil || in.Value == "" {
		httpErr(w, 400, "name must be an env var name and value non-empty")
		return
	}
	_, err := s.db.Exec(`INSERT INTO secrets (org_id,name,ciphertext,updated) VALUES (?,?,?,?)
		ON CONFLICT (org_id,name) DO UPDATE SET ciphertext=excluded.ciphertext,updated=excluded.updated`, org, name, s.box.Seal(in.Value), now())
	if err != nil {
		httpErr(w, 500, err.Error())
		return
	}
	s.audit(c.Name, "secret.set", name)
	w.WriteHeader(204)
}

func (s *Server) createSSHKey(w http.ResponseWriter, r *http.Request, c caller) {
	var in struct{ Name string }
	if readJSON(r, &in) != nil || !nameRe.MatchString(in.Name) {
		httpErr(w, 400, "name required")
		return
	}
	pub, priv, err := genSSHKey("boxci-" + in.Name)
	if err != nil {
		httpErr(w, 500, err.Error())
		return
	}
	_, err = s.db.Exec(`INSERT INTO ssh_keys (org_id,name,public_key,private_ciphertext,created) VALUES (?,?,?,?,?)`, org, in.Name, pub, s.box.Seal(priv), now())
	if err != nil {
		httpErr(w, 409, "key name already exists")
		return
	}
	s.audit(c.Name, "sshkey.create", in.Name)
	writeJSON(w, 200, map[string]string{"name": in.Name, "public_key": pub})
}

func (s *Server) createToken(w http.ResponseWriter, r *http.Request, c caller) {
	var in struct{ Name, Scope string }
	if readJSON(r, &in) != nil || in.Name == "" {
		httpErr(w, 400, "name required")
		return
	}
	if in.Scope == "" {
		in.Scope = "read"
	}
	if _, ok := scopeLevel[in.Scope]; !ok && in.Scope != "agent" {
		httpErr(w, 400, "scope must be read, operate, admin or agent")
		return
	}
	if in.Name == builtinAgent {
		httpErr(w, 400, "that name is reserved") // runs belong to agents by name
		return
	}
	tok, err := s.insertToken(in.Name, in.Scope)
	if err != nil {
		httpErr(w, 500, err.Error())
		return
	}
	s.audit(c.Name, "token.create", in.Name+" scope="+in.Scope)
	writeJSON(w, 200, map[string]string{"token": tok, "scope": in.Scope})
}

func (s *Server) insertToken(name, scope string) (string, error) {
	tok := newToken()
	_, err := s.db.Exec(`INSERT INTO tokens (id,org_id,name,scope,hash,created) VALUES (?,?,?,?,?,?)`, newID(), org, name, scope, hashToken(tok), now())
	return tok, err
}

// ---- metrics ----

func (s *Server) metrics(w http.ResponseWriter, r *http.Request, c caller) {
	out := map[string]any{}
	count := func(q string, args ...any) map[string]int64 {
		m := map[string]int64{}
		rows, _ := s.queryMaps(q, args...)
		for _, row := range rows {
			m[fmt.Sprint(row["k"])] = row["n"].(int64)
		}
		return m
	}
	since := time.Now().Add(-24 * time.Hour).UTC().Format(time.RFC3339)
	out["jobs_24h_by_status"] = count(`SELECT status AS k, COUNT(*) AS n FROM jobs WHERE org_id=? AND created>=? GROUP BY status`, org, since)
	out["jobs_24h_by_conclusion"] = count(`SELECT conclusion AS k, COUNT(*) AS n FROM jobs WHERE org_id=? AND created>=? AND conclusion!='' GROUP BY conclusion`, org, since)
	out["runs_24h_by_status"] = count(`SELECT status AS k, COUNT(*) AS n FROM runs WHERE org_id=? AND created>=? GROUP BY status`, org, since)
	out["runners_by_pool"] = count(`SELECT pool AS k, COUNT(*) AS n FROM work WHERE org_id=? AND kind='runner' AND status='claimed' GROUP BY pool`, org)
	out["queued_work"] = count(`SELECT kind AS k, COUNT(*) AS n FROM work WHERE org_id=? AND status='queued' GROUP BY kind`, org)
	writeJSON(w, 200, out)
}

// ---- agent protocol ----

type WorkItem struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
	// runner
	Image     string `json:"image,omitempty"`
	Repo      string `json:"repo,omitempty"` // cache is scoped per repo
	CPUs      string `json:"cpus,omitempty"`
	Memory    string `json:"memory,omitempty"`
	JITConfig string `json:"jitconfig,omitempty"`
	// task
	RunID  string            `json:"run_id,omitempty"`
	Host   string            `json:"host,omitempty"`
	Script string            `json:"script,omitempty"`
	Env    map[string]string `json:"env,omitempty"`
	SSHKey string            `json:"ssh_key,omitempty"`
	Files  map[string]string `json:"files,omitempty"` // private files put in $BOXCI_TMP
}

func (s *Server) agentNext(w http.ResponseWriter, r *http.Request, c caller) {
	deadline := time.Now().Add(25 * time.Second)
	for time.Now().Before(deadline) {
		item, err := s.claim(c.Name)
		if err != nil {
			log.Printf("claim: %v", err)
		}
		if item != nil {
			if r.Context().Err() != nil { // the agent gave up while we prepared it
				s.unclaim(item)
				return
			}
			writeJSON(w, 200, item)
			return
		}
		select {
		case <-r.Context().Done():
			return
		case <-time.After(time.Second):
		}
	}
	w.WriteHeader(204)
}

// unclaim puts work that never reached its agent back in the queue.
func (s *Server) unclaim(it *WorkItem) {
	if it.Kind == "task" {
		s.db.Exec(`UPDATE runs SET status='queued', started='' WHERE id=? AND status='running'`, it.RunID)
	}
	s.db.Exec(`UPDATE work SET status='queued', agent=CASE WHEN EXISTS
		(SELECT 1 FROM runs r WHERE r.id=work.ref AND work.kind='task' AND r.kind!='task') THEN ? ELSE '' END
		WHERE id=? AND status='claimed'`, builtinAgent, it.ID)
}

// claim picks the oldest queued work item that fits its pool's capacity.
func (s *Server) claim(agent string) (*WorkItem, error) {
	rows, err := s.queryMaps(`SELECT w.id,w.kind,w.ref,w.pool FROM work w LEFT JOIN pools p ON p.label=w.pool
		LEFT JOIN runs r ON w.kind='task' AND r.id=w.ref
		WHERE w.org_id=? AND w.status='queued' AND (w.agent='' OR w.agent=?) AND (w.kind='task' OR
		  (SELECT COUNT(*) FROM work x WHERE x.pool=w.pool AND x.status='claimed') < COALESCE(p.max_runners,0))
		  -- one build per project and one deploy per project and server at a time
		  AND (w.kind!='task' OR r.kind='task' OR NOT EXISTS (SELECT 1 FROM work x JOIN runs y ON y.id=x.ref
		    WHERE x.kind='task' AND x.status='claimed' AND y.kind!='task' AND y.project=r.project
		    AND (CASE WHEN y.kind='deploy' THEN y.target ELSE '' END)=(CASE WHEN r.kind='deploy' THEN r.target ELSE '' END)))
		ORDER BY w.created, w.rowid LIMIT 1`, org, agent)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	wid, kind, ref, pool := rows[0]["id"].(string), rows[0]["kind"].(string), rows[0]["ref"].(string), rows[0]["pool"].(string)
	res, _ := s.db.Exec(`UPDATE work SET status='claimed', agent=? WHERE id=? AND status='queued'`, agent, wid)
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, nil
	}
	item, err := s.buildWork(wid, kind, ref, pool)
	if err != nil {
		s.db.Exec(`UPDATE work SET status='failed' WHERE id=?`, wid)
		if kind == "task" {
			s.db.Exec(`UPDATE runs SET status='failed', log=?, finished=? WHERE id=?`, "boxci: "+err.Error()+"\n", now(), ref)
		}
		return nil, err
	}
	return item, nil
}

func (s *Server) buildWork(wid, kind, ref, pool string) (*WorkItem, error) {
	if kind == "runner" {
		var image, cpus, memory, repo string
		if err := s.db.QueryRow(`SELECT image,cpus,memory FROM pools WHERE label=?`, pool).Scan(&image, &cpus, &memory); err != nil {
			return nil, errors.New("pool gone")
		}
		s.db.QueryRow(`SELECT repo FROM jobs WHERE id=?`, ref).Scan(&repo)
		jit, err := s.jitConfig(repo, pool, "boxci-"+pool+"-"+wid)
		if err != nil {
			return nil, fmt.Errorf("jit config for %s: %w", repo, err)
		}
		return &WorkItem{Kind: kind, ID: wid, Image: image, Repo: repo, CPUs: cpus, Memory: memory, JITConfig: jit}, nil
	}
	var runKind string
	s.db.QueryRow(`SELECT kind FROM runs WHERE id=?`, ref).Scan(&runKind)
	if runKind != "task" {
		return s.buildReleaseWork(wid, ref, runKind)
	}
	var task, script, secJSON, host, keyName string
	err := s.db.QueryRow(`SELECT r.task, t.script, t.secrets, g.host, g.ssh_key FROM runs r
		JOIN tasks t ON t.org_id=r.org_id AND t.name=r.task JOIN targets g ON g.org_id=r.org_id AND g.name=r.target
		WHERE r.id=?`, ref).Scan(&task, &script, &secJSON, &host, &keyName)
	if err != nil {
		return nil, errors.New("task or target no longer exists")
	}
	var names []string
	json.Unmarshal([]byte(secJSON), &names)
	env := map[string]string{}
	for _, n := range names {
		if env[n], err = s.secretValue(n); err != nil {
			return nil, err
		}
	}
	item := &WorkItem{Kind: kind, ID: wid, RunID: ref, Host: host, Script: script, Env: env}
	if host != "local" {
		if item.SSHKey, err = s.sshKey(keyName); err != nil {
			return nil, err
		}
	}
	s.db.Exec(`UPDATE runs SET status='running', started=? WHERE id=?`, now(), ref)
	if len(names) > 0 || keyName != "" {
		s.audit("system", "secret.use", fmt.Sprintf("run=%s task=%s secrets=%v ssh_key=%s", ref, task, names, keyName))
	}
	return item, nil
}

// holdsRun tells whether this agent claimed the run and hasn't finished it.
func (s *Server) holdsRun(agent, runID string) bool {
	var n int
	s.db.QueryRow(`SELECT COUNT(*) FROM work w JOIN runs r ON r.id=w.ref WHERE w.org_id=? AND w.kind='task' AND w.ref=?
		AND w.agent=? AND w.status='claimed' AND r.status='running'`, org, runID, agent).Scan(&n)
	return n > 0
}

func (s *Server) agentLog(w http.ResponseWriter, r *http.Request, c caller) {
	var in struct{ Chunk string }
	if readJSON(r, &in) != nil {
		httpErr(w, 400, "bad json")
		return
	}
	if !s.holdsRun(c.Name, r.PathValue("id")) {
		httpErr(w, 409, "this agent is not running that run")
		return
	}
	s.db.Exec(`UPDATE runs SET log = log || ? WHERE id=? AND status='running'`, in.Chunk, r.PathValue("id"))
	w.WriteHeader(204)
}

func (s *Server) agentFinish(w http.ResponseWriter, r *http.Request, c caller) {
	var in struct {
		ExitCode int    `json:"exit_code"`
		Result   string `json:"result"`
	}
	if readJSON(r, &in) != nil {
		httpErr(w, 400, "bad json")
		return
	}
	status := "succeeded"
	if in.ExitCode != 0 {
		status = "failed"
	}
	id := r.PathValue("id")
	if !s.holdsRun(c.Name, id) {
		httpErr(w, 409, "this agent is not running that run")
		return
	}
	var kind string
	s.db.QueryRow(`SELECT kind FROM runs WHERE id=?`, id).Scan(&kind)
	if kind == "build" && status == "succeeded" {
		if err := s.saveBuildResult(id, in.Result); err != nil {
			status = "failed"
			s.db.Exec(`UPDATE runs SET log = log || ? WHERE id=?`, "boxci: "+err.Error()+"\n", id)
		}
	}
	res, err := s.db.Exec(`UPDATE runs SET status=?, exit_code=?, finished=? WHERE id=? AND status='running'`, status, in.ExitCode, now(), id)
	s.db.Exec(`UPDATE work SET status='done' WHERE kind='task' AND ref=?`, id)
	if err == nil && kind == "build" && status == "succeeded" {
		if n, _ := res.RowsAffected(); n == 1 {
			s.autoDeploy(id)
		}
	}
	w.WriteHeader(204)
}

func (s *Server) agentWorkDone(w http.ResponseWriter, r *http.Request, c caller) {
	s.db.Exec(`UPDATE work SET status='done' WHERE id=? AND agent=?`, r.PathValue("id"), c.Name)
	w.WriteHeader(204)
}
