package main

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// A project groups the repos of one product. A release pins one commit per
// repo; its images are built once on this box and then copied, unchanged, to
// the project's servers. Builds and deploys are ordinary runs (runs.kind), so
// they share logs, approvals, redaction and the agent protocol with tasks.

type Project struct {
	Name     string          `json:"name"`
	Repos    []ProjectRepo   `json:"repos"`
	Servers  []ProjectServer `json:"servers"`
	AutoTags string          `json:"auto_tags"` // build new tags matching this glob; "" = off
	Keep     int             `json:"keep"`      // how many built releases stay on this box
}

type ProjectRepo struct {
	Name         string   `json:"name"`
	Source       string   `json:"source"`  // owner/name on GitHub, or a git URL
	SSHKey       string   `json:"ssh_key"` // optional deploy key, else the GitHub App is used
	Context      string   `json:"context"`
	Dockerfile   string   `json:"dockerfile"`
	BuildArgs    []string `json:"build_args"`    // KEY=VALUE
	BuildSecrets []string `json:"build_secrets"` // names of boxci secrets
}

type ProjectServer struct {
	Target string `json:"target"`
	Dir    string `json:"dir"`
	Script string `json:"script"`
	Auto   bool   `json:"auto"` // deploy every successful build
}

// ReleaseItem is a snapshot of the repo's build settings plus what was built.
type ReleaseItem struct {
	ProjectRepo
	Ref    string `json:"ref"`
	Commit string `json:"commit"`
	Image  string `json:"image"`
	Size   int64  `json:"size"`
}

type release struct {
	Number int
	Status string // status of the build run
	Pruned bool
	Items  []ReleaseItem
}

type buildSpec struct {
	Fresh bool `json:"fresh"`
}

// deploySpec is fixed when the deploy is requested, so what gets approved is what runs.
type deploySpec struct {
	Host   string        `json:"host"`
	SSHKey string        `json:"ssh_key"`
	Dir    string        `json:"dir"`
	Script string        `json:"script"`
	Items  []deployImage `json:"items"`
}

type deployImage struct {
	Name  string `json:"name"`
	Image string `json:"image"`
}

const (
	builtinAgent  = "builtin-agent"
	defaultDeploy = "docker compose up -d"
	activeRuns    = `('queued','running','pending_approval')`
)

var (
	slugRe     = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	ghRepoRe   = regexp.MustCompile(`^[A-Za-z0-9-]+/[A-Za-z0-9_.-]+$`)
	gitURLRe   = regexp.MustCompile(`^(https://[^@\s]+|ssh://[^\s-]\S*|[A-Za-z0-9_.]+@[A-Za-z0-9][A-Za-z0-9.-]*:\S+|/\S+)$`)
	refRe      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/+@=#-]{0,199}$`)
	shaRe      = regexp.MustCompile(`^[0-9a-f]{7,40}$`)
	fullShaRe  = regexp.MustCompile(`^[0-9a-f]{40}$`)
	imageTagRe = regexp.MustCompile(`^r[0-9]+-[0-9a-f]{7}-[0-9a-f]{6}$`)
	relPath    = regexp.MustCompile(`^[A-Za-z0-9_.][A-Za-z0-9_./ -]*$`)
)

func validSlug(s string) bool { return len(s) <= 40 && slugRe.MatchString(s) }

func (p *Project) validate() error {
	if !validSlug(p.Name) {
		return errors.New("project name: lowercase letters, digits and single dashes, up to 40")
	}
	if p.Keep <= 0 {
		p.Keep = 5
	}
	if _, err := path.Match(p.AutoTags, "x"); err != nil {
		return errors.New("bad auto_tags pattern")
	}
	if p.Repos == nil {
		p.Repos = []ProjectRepo{}
	}
	if p.Servers == nil {
		p.Servers = []ProjectServer{}
	}
	seen := map[string]bool{}
	for i := range p.Repos {
		r := &p.Repos[i]
		// It starts with a letter because it becomes a variable name (API_IMAGE).
		if !validSlug(r.Name) || r.Name[0] <= '9' || seen[r.Name] {
			return fmt.Errorf("repo name %q must be unique and start with a letter: lowercase letters, digits and single dashes", r.Name)
		}
		seen[r.Name] = true
		if !ghRepoRe.MatchString(r.Source) && !gitURLRe.MatchString(r.Source) {
			return fmt.Errorf("repo %s: source must be owner/name or a git URL without credentials", r.Name)
		}
		// A pasted GitHub link is the same as owner/name, which has App and key access.
		if gh, ok := strings.CutPrefix(r.Source, "https://github.com/"); ok {
			if gh = strings.TrimSuffix(strings.TrimSuffix(gh, "/"), ".git"); ghRepoRe.MatchString(gh) {
				r.Source = gh
			}
		}
		if r.SSHKey != "" && strings.HasPrefix(r.Source, "https://") {
			return fmt.Errorf("repo %s: a deploy key needs an SSH address like git@host:owner/name.git", r.Name)
		}
		if r.Context == "" {
			r.Context = "."
		}
		if r.Dockerfile == "" {
			r.Dockerfile = path.Join(r.Context, "Dockerfile")
		}
		for _, f := range []string{r.Context, r.Dockerfile} {
			if !relPath.MatchString(f) || slices.Contains(strings.Split(f, "/"), "..") {
				return fmt.Errorf("repo %s: %q must be a path inside the repo", r.Name, f)
			}
		}
		for _, a := range r.BuildArgs {
			if k, _, ok := strings.Cut(a, "="); !ok || !envNameRe.MatchString(k) {
				return fmt.Errorf("repo %s: build args look like KEY=VALUE", r.Name)
			}
		}
		for _, n := range r.BuildSecrets {
			if !envNameRe.MatchString(n) {
				return fmt.Errorf("repo %s: bad secret name %q", r.Name, n)
			}
		}
	}
	seen = map[string]bool{}
	for i := range p.Servers {
		v := &p.Servers[i]
		if v.Target == "" || seen[v.Target] {
			return fmt.Errorf("server %q is missing or listed twice", v.Target)
		}
		seen[v.Target] = true
		v.Dir = strings.TrimPrefix(v.Dir, "~/") // ssh sessions start in the home directory
		if v.Dir == "" || strings.HasPrefix(v.Dir, "-") {
			return fmt.Errorf("server %s: dir (where docker-compose.yml lives) is required", v.Target)
		}
		if strings.TrimSpace(v.Script) == "" {
			v.Script = defaultDeploy
		}
	}
	return nil
}

func (s *Server) releaseRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /api/projects", s.need("read", s.listProjects))
	m.HandleFunc("GET /api/projects/{name}", s.need("read", s.getProject))
	m.HandleFunc("PUT /api/projects/{name}", s.need("admin", s.putProject))
	m.HandleFunc("DELETE /api/projects/{name}", s.need("admin", s.deleteProject))
	m.HandleFunc("GET /api/projects/{name}/refs", s.need("operate", s.projectRefs))
	m.HandleFunc("POST /api/projects/{name}/releases", s.need("operate", s.postRelease))
	m.HandleFunc("POST /api/projects/{name}/releases/{number}/deploy", s.need("operate", s.postDeploy))
}

func (s *Server) loadProject(name string) (*Project, error) {
	var cfg string
	if err := s.db.QueryRow(`SELECT config FROM projects WHERE org_id=? AND name=?`, org, name).Scan(&cfg); err != nil {
		return nil, errors.New("no such project")
	}
	p := &Project{}
	return p, json.Unmarshal([]byte(cfg), p)
}

func (s *Server) listProjects(w http.ResponseWriter, r *http.Request, c caller) {
	rows, err := s.queryMaps(`SELECT config FROM projects WHERE org_id=? ORDER BY name`, org)
	if err != nil {
		httpErr(w, 500, err.Error())
		return
	}
	out := []json.RawMessage{}
	for _, row := range rows {
		out = append(out, json.RawMessage(row["config"].(string)))
	}
	writeJSON(w, 200, out)
}

func (s *Server) getProject(w http.ResponseWriter, r *http.Request, c caller) {
	p, err := s.loadProject(r.PathValue("name"))
	if err != nil {
		httpErr(w, 404, err.Error())
		return
	}
	rels, err := s.queryMaps(`SELECT l.number,l.items,l.pruned,l.run_id,l.triggered_by,l.created,r.status,r.finished FROM releases l
		JOIN runs r ON r.id=l.run_id WHERE l.org_id=? AND l.project=? ORDER BY l.number DESC LIMIT 50`, org, p.Name)
	if err != nil {
		httpErr(w, 500, err.Error())
		return
	}
	for _, row := range rels {
		row["items"] = json.RawMessage(row["items"].(string))
		row["pruned"] = row["pruned"].(int64) != 0
	}
	deploys, err := s.queryMaps(`SELECT id,target,release,status,triggered_by,created,started,finished FROM runs
		WHERE org_id=? AND project=? AND kind='deploy' ORDER BY rowid DESC LIMIT 50`, org, p.Name)
	if err != nil {
		httpErr(w, 500, err.Error())
		return
	}
	live := map[string]int{}
	for _, v := range p.Servers {
		live[v.Target], _ = s.liveRelease(p.Name, v.Target)
	}
	autoErr := ""
	if e, ok := s.tagErrors.Load(p.Name); ok && p.AutoTags != "" {
		autoErr = e.(string)
	}
	writeJSON(w, 200, map[string]any{"project": p, "releases": rels, "deploys": deploys, "live": live, "auto_error": autoErr})
}

func (s *Server) putProject(w http.ResponseWriter, r *http.Request, c caller) {
	var p Project
	if readJSON(r, &p) != nil {
		httpErr(w, 400, "bad json")
		return
	}
	p.Name = r.PathValue("name")
	if err := p.validate(); err != nil {
		httpErr(w, 400, err.Error())
		return
	}
	had := map[string]bool{}
	if old, err := s.loadProject(p.Name); err == nil {
		for _, v := range old.Servers {
			had[v.Target] = true
		}
	}
	hosts := map[string]string{}
	for _, v := range p.Servers {
		var host string
		if s.db.QueryRow(`SELECT host FROM targets WHERE org_id=? AND name=?`, org, v.Target).Scan(&host) != nil {
			if had[v.Target] {
				continue // target was deleted; don't block other edits
			}
			httpErr(w, 400, "no such target: "+v.Target)
			return
		}
		// Both would move the same ":live" image tags.
		if other := hosts[host]; other != "" {
			httpErr(w, 400, fmt.Sprintf("%s and %s are the same machine; use a second project for that", other, v.Target))
			return
		}
		hosts[host] = v.Target
	}
	cfg, _ := json.Marshal(p)
	_, err := s.db.Exec(`INSERT INTO projects (org_id,name,config,created) VALUES (?,?,?,?)
		ON CONFLICT (org_id,name) DO UPDATE SET config=excluded.config`, org, p.Name, string(cfg), now())
	if err == nil && p.AutoTags == "" {
		_, err = s.db.Exec(`UPDATE projects SET seen_tags='{}' WHERE org_id=? AND name=?`, org, p.Name)
	}
	if err != nil {
		httpErr(w, 500, err.Error())
		return
	}
	s.audit(c.Name, "project.upsert", string(cfg))
	writeJSON(w, 200, p)
}

// deleteProject forgets the project and removes its images from this box.
// Whatever runs on the servers is left alone.
func (s *Server) deleteProject(w http.ResponseWriter, r *http.Request, c caller) {
	name := r.PathValue("name")
	if _, err := s.loadProject(name); err != nil {
		httpErr(w, 404, err.Error())
		return
	}
	tx, err := s.db.Begin()
	if err != nil {
		httpErr(w, 500, err.Error())
		return
	}
	defer tx.Rollback()
	var active int
	tx.QueryRow(`SELECT COUNT(*) FROM runs WHERE org_id=? AND project=? AND status IN `+activeRuns, org, name).Scan(&active)
	if active > 0 {
		httpErr(w, 409, "a build or deploy is still active or waiting for approval")
		return
	}
	tx.Exec(`DELETE FROM projects WHERE org_id=? AND name=?`, org, name)
	tx.Exec(`DELETE FROM releases WHERE org_id=? AND project=?`, org, name)
	tx.Exec(`UPDATE runs SET project='' WHERE org_id=? AND project=?`, org, name)
	insertRun(tx, "cleanup", name, 0, name+" cleanup", "local", "queued", c.Name, "{}")
	if err := tx.Commit(); err != nil {
		httpErr(w, 500, err.Error())
		return
	}
	s.audit(c.Name, "project.delete", name)
	w.WriteHeader(204)
}

// insertRun records a build, deploy or cleanup. They all run on the built-in
// agent, because that is where the images are.
func insertRun(tx *sql.Tx, kind, project string, number int, title, target, status, by, spec string) string {
	id := newID()
	tx.Exec(`INSERT INTO runs (id,org_id,kind,project,release,task,target,status,triggered_by,spec,created) VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
		id, org, kind, project, number, title, target, status, by, spec, now())
	if status == "queued" {
		insertRunWork(tx, id, builtinAgent)
	}
	return id
}

func insertRunWork(tx *sql.Tx, runID, agent string) {
	tx.Exec(`INSERT INTO work (id,org_id,kind,ref,status,agent,created) VALUES (?,?,'task',?,'queued',?,?)`, newID(), org, runID, agent, now())
}

// ---- git: resolving tags and branches ----

// gitAccess returns the clone URL plus either an HTTP auth header or an SSH key.
func (s *Server) gitAccess(r ProjectRepo) (url, header, key string, err error) {
	isGH := ghRepoRe.MatchString(r.Source)
	if r.SSHKey != "" {
		if key, err = s.sshKey(r.SSHKey); err != nil {
			return
		}
		if isGH {
			return "git@github.com:" + r.Source + ".git", "", key, nil
		}
		return r.Source, "", key, nil
	}
	if !isGH {
		return r.Source, "", "", nil
	}
	url = "https://github.com/" + r.Source + ".git"
	if s.setting("gh_app_id") != "" {
		if tok, e := s.repoToken(r.Source); e == nil {
			header = "Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:"+tok))
		} else {
			log.Printf("git %s: no GitHub App access, trying as a public repo: %v", r.Source, e)
		}
	}
	return
}

func gitSSH(keyPath string) string {
	return "ssh -i " + shellQuote(keyPath) + " -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=15"
}

type repoRefs struct {
	Tags     []string          `json:"tags"` // newest version first
	Branches []string          `json:"branches"`
	commits  map[string]string // full ref -> commit
}

func (s *Server) lsRemote(r ProjectRepo) (*repoRefs, error) {
	url, header, key, err := s.gitAccess(r)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", r.Name, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git", "-c", "versionsort.suffix=-", "ls-remote", "--heads", "--tags", "--sort=-v:refname", "--", url)
	cmd.WaitDelay = time.Second
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	if header != "" {
		cmd.Env = append(cmd.Env, "GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=http.https://github.com/.extraheader", "GIT_CONFIG_VALUE_0="+header)
	}
	if key != "" {
		dir, err := os.MkdirTemp(s.tmpDir, "boxci-git-*")
		if err != nil {
			return nil, err
		}
		defer os.RemoveAll(dir)
		f := filepath.Join(dir, "key")
		if err := os.WriteFile(f, []byte(key), 0o600); err != nil {
			return nil, err
		}
		cmd.Env = append(cmd.Env, "GIT_SSH_COMMAND="+gitSSH(f))
	}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("%s: cannot read %s: %s", r.Name, r.Source, strings.TrimSpace(tail(stderr.String(), 300)+" "+err.Error()))
	}
	return parseRefs(string(out)), nil
}

func parseRefs(out string) *repoRefs {
	refs := &repoRefs{Tags: []string{}, Branches: []string{}, commits: map[string]string{}}
	peeled := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		sha, ref, ok := strings.Cut(line, "\t")
		if !ok {
			continue
		}
		if t, isPeeled := strings.CutSuffix(ref, "^{}"); isPeeled {
			peeled[t] = sha // annotated tag: this is the commit it points to
			continue
		}
		refs.commits[ref] = sha
		if t, ok := strings.CutPrefix(ref, "refs/tags/"); ok {
			refs.Tags = append(refs.Tags, t)
		} else if b, ok := strings.CutPrefix(ref, "refs/heads/"); ok {
			refs.Branches = append(refs.Branches, b)
		}
	}
	for ref, sha := range peeled {
		refs.commits[ref] = sha
	}
	return refs
}

// resolve turns a tag, branch or commit into a commit. A short commit is
// returned as is and completed by the build.
func (r *repoRefs) resolve(ref string) string {
	for _, prefix := range []string{"refs/tags/", "refs/heads/"} {
		if c := r.commits[prefix+ref]; c != "" {
			return c
		}
	}
	if shaRe.MatchString(ref) {
		return ref
	}
	return ""
}

func (s *Server) projectRefs(w http.ResponseWriter, r *http.Request, c caller) {
	p, err := s.loadProject(r.PathValue("name"))
	if err != nil {
		httpErr(w, 404, err.Error())
		return
	}
	out := map[string]any{}
	for _, repo := range p.Repos {
		if refs, err := s.lsRemote(repo); err != nil {
			out[repo.Name] = map[string]string{"error": err.Error()}
		} else {
			out[repo.Name] = refs
		}
	}
	writeJSON(w, 200, out)
}

// ---- releases ----

func (s *Server) loadReleases(project string) ([]release, error) {
	rows, err := s.queryMaps(`SELECT l.number,l.items,l.pruned,r.status FROM releases l JOIN runs r ON r.id=l.run_id
		WHERE l.org_id=? AND l.project=? ORDER BY l.number DESC`, org, project)
	if err != nil {
		return nil, err
	}
	var out []release
	for _, row := range rows {
		l := release{Number: int(row["number"].(int64)), Status: row["status"].(string), Pruned: row["pruned"].(int64) != 0}
		if err := json.Unmarshal([]byte(row["items"].(string)), &l.Items); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, nil
}

func (s *Server) postRelease(w http.ResponseWriter, r *http.Request, c caller) {
	var in struct {
		Refs  map[string]string `json:"refs"`
		Fresh bool              `json:"fresh"`
	}
	if readJSON(r, &in) != nil {
		httpErr(w, 400, "bad json")
		return
	}
	p, err := s.loadProject(r.PathValue("name"))
	if err != nil {
		httpErr(w, 404, err.Error())
		return
	}
	n, id, err := s.createRelease(p, in.Refs, in.Fresh, c.Name)
	if err != nil {
		httpErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 202, map[string]any{"number": n, "run_id": id})
}

// baseItems are the versions a new release starts from: those of the latest
// release that didn't fail.
func baseItems(rels []release) map[string]ReleaseItem {
	base := map[string]ReleaseItem{}
	for _, l := range rels {
		if l.Status != "failed" {
			for _, it := range l.Items {
				base[it.Name] = it
			}
			break
		}
	}
	return base
}

// createRelease pins a commit for every repo and queues the build. Repos
// without a ref keep the commit they had in the latest release that didn't fail.
func (s *Server) createRelease(p *Project, refs map[string]string, fresh bool, by string) (int, string, error) {
	if s.noAgent {
		return 0, "", errors.New("builds need the built-in agent (server was started with --no-agent)")
	}
	if len(p.Repos) == 0 {
		return 0, "", errors.New("add a repo to the project first")
	}
	for name := range refs {
		if !slices.ContainsFunc(p.Repos, func(r ProjectRepo) bool { return r.Name == name }) {
			return 0, "", fmt.Errorf("no repo %q in this project", name)
		}
	}
	rels, err := s.loadReleases(p.Name)
	if err != nil {
		return 0, "", err
	}
	base := baseItems(rels)
	var items []ReleaseItem
	for _, repo := range p.Repos {
		it := ReleaseItem{ProjectRepo: repo, Ref: strings.TrimSpace(refs[repo.Name])}
		if it.Ref == "" {
			old, ok := base[repo.Name]
			if !ok || old.Source != repo.Source {
				return 0, "", fmt.Errorf("%s: pick a tag, branch or commit (there is no earlier release to take it from)", repo.Name)
			}
			it.Ref, it.Commit = old.Ref, old.Commit
		} else {
			if !refRe.MatchString(it.Ref) || strings.Contains(it.Ref, "..") {
				return 0, "", fmt.Errorf("%s: %q is not a valid tag, branch or commit", repo.Name, it.Ref)
			}
			known, err := s.lsRemote(repo)
			if err != nil {
				return 0, "", err
			}
			if it.Commit = known.resolve(it.Ref); it.Commit == "" {
				return 0, "", fmt.Errorf("%s has no tag, branch or commit %q", repo.Name, it.Ref)
			}
		}
		items = append(items, it)
	}
	itemsJSON, _ := json.Marshal(items)
	spec, _ := json.Marshal(buildSpec{Fresh: fresh})
	tx, err := s.db.Begin()
	if err != nil {
		return 0, "", err
	}
	defer tx.Rollback()
	var n int
	if err := tx.QueryRow(`SELECT COALESCE(MAX(number),0)+1 FROM releases WHERE org_id=? AND project=?`, org, p.Name).Scan(&n); err != nil {
		return 0, "", err
	}
	id := insertRun(tx, "build", p.Name, n, fmt.Sprintf("%s #%d build", p.Name, n), "local", "queued", by, string(spec))
	if _, err := tx.Exec(`INSERT INTO releases (org_id,project,number,items,run_id,triggered_by,created) VALUES (?,?,?,?,?,?,?)`,
		org, p.Name, n, string(itemsJSON), id, by, now()); err != nil {
		return 0, "", err
	}
	if err := tx.Commit(); err != nil {
		return 0, "", err
	}
	var desc []string
	for _, it := range items {
		desc = append(desc, it.Name+"@"+it.Ref)
	}
	s.audit(by, "release.build", fmt.Sprintf("%s #%d %s run=%s", p.Name, n, strings.Join(desc, " "), id))
	return n, id, nil
}

// ---- deploys ----

// liveRelease is the last release that deployed successfully (0 = none), and
// the last one that was tried: after a failed deploy its containers may be up.
func (s *Server) liveRelease(project, target string) (live, tried int) {
	const q = `SELECT release FROM runs WHERE org_id=? AND project=? AND target=? AND kind='deploy' AND started!='' `
	s.db.QueryRow(q+`AND status='succeeded' ORDER BY finished DESC, rowid DESC LIMIT 1`, org, project, target).Scan(&live)
	s.db.QueryRow(q+`ORDER BY started DESC, rowid DESC LIMIT 1`, org, project, target).Scan(&tried)
	return
}

func (s *Server) postDeploy(w http.ResponseWriter, r *http.Request, c caller) {
	var in struct{ Target string }
	n, err := strconv.Atoi(r.PathValue("number"))
	if readJSON(r, &in) != nil || err != nil {
		httpErr(w, 400, "release number and target required")
		return
	}
	p, err := s.loadProject(r.PathValue("name"))
	if err != nil {
		httpErr(w, 404, err.Error())
		return
	}
	id, status, err := s.createDeploy(p, n, in.Target, c)
	if err != nil {
		httpErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 202, map[string]string{"id": id, "status": status})
}

func (s *Server) createDeploy(p *Project, number int, target string, c caller) (string, string, error) {
	if s.noAgent {
		return "", "", errors.New("deploys need the built-in agent (server was started with --no-agent)")
	}
	i := slices.IndexFunc(p.Servers, func(v ProjectServer) bool { return v.Target == target })
	if i < 0 {
		return "", "", fmt.Errorf("%q is not a server of this project", target)
	}
	spec := deploySpec{Dir: p.Servers[i].Dir, Script: p.Servers[i].Script}
	var protected bool
	if err := s.db.QueryRow(`SELECT host,ssh_key,protected FROM targets WHERE org_id=? AND name=?`, org, target).Scan(&spec.Host, &spec.SSHKey, &protected); err != nil {
		return "", "", fmt.Errorf("target %q no longer exists", target)
	}
	// A click on Deploy by a logged-in admin is itself the approval. Tokens and
	// automatic deploys still wait for one.
	status := "queued"
	if protected && !(c.Human && c.Scope == "admin") {
		status = "pending_approval"
	}
	tx, err := s.db.Begin()
	if err != nil {
		return "", "", err
	}
	defer tx.Rollback()
	// Read the release inside the transaction: a build may prune it at any time.
	var itemsJSON, buildStatus string
	var pruned bool
	if err := tx.QueryRow(`SELECT l.items,l.pruned,r.status FROM releases l JOIN runs r ON r.id=l.run_id
		WHERE l.org_id=? AND l.project=? AND l.number=?`, org, p.Name, number).Scan(&itemsJSON, &pruned, &buildStatus); err != nil {
		return "", "", errors.New("no such release")
	}
	if buildStatus != "succeeded" {
		return "", "", fmt.Errorf("release #%d is not built (%s)", number, buildStatus)
	}
	if pruned {
		return "", "", fmt.Errorf("release #%d was cleaned up; build it again", number)
	}
	var items []ReleaseItem
	if err := json.Unmarshal([]byte(itemsJSON), &items); err != nil {
		return "", "", err
	}
	for _, it := range items {
		spec.Items = append(spec.Items, deployImage{it.Name, it.Image})
	}
	var dup int
	tx.QueryRow(`SELECT COUNT(*) FROM runs WHERE org_id=? AND kind='deploy' AND project=? AND target=? AND release=? AND status IN ('queued','running')`,
		org, p.Name, target, number).Scan(&dup)
	if dup > 0 {
		return "", "", fmt.Errorf("release #%d is already being deployed to %s", number, target)
	}
	// Only the newest request for a server is worth approving.
	tx.Exec(`UPDATE runs SET status='superseded', finished=? WHERE org_id=? AND kind='deploy' AND project=? AND target=? AND status='pending_approval'`,
		now(), org, p.Name, target)
	specJSON, _ := json.Marshal(spec)
	id := insertRun(tx, "deploy", p.Name, number, fmt.Sprintf("%s #%d deploy", p.Name, number), target, status, c.Name, string(specJSON))
	if err := tx.Commit(); err != nil {
		return "", "", err
	}
	s.audit(c.Name, "release.deploy", fmt.Sprintf("%s #%d target=%s run=%s status=%s", p.Name, number, target, id, status))
	return id, status, nil
}

// autoDeploy sends a finished build to the servers marked auto.
func (s *Server) autoDeploy(runID string) {
	var project string
	var number int
	if s.db.QueryRow(`SELECT project,release FROM runs WHERE id=?`, runID).Scan(&project, &number) != nil {
		return
	}
	p, err := s.loadProject(project)
	if err != nil {
		return
	}
	for _, v := range p.Servers {
		if v.Auto {
			if _, _, err := s.createDeploy(p, number, v.Target, caller{Name: "auto"}); err != nil {
				log.Printf("auto deploy %s #%d to %s: %v", project, number, v.Target, err)
				s.audit("auto", "release.deploy_failed", fmt.Sprintf("%s #%d target=%s: %v", project, number, v.Target, err))
			}
		}
	}
}

// saveBuildResult stores "name commit image size" lines written by the build
// script. They come from an agent and end up in deploy scripts, so they must
// look exactly like something this build could have produced.
func (s *Server) saveBuildResult(runID, result string) error {
	var project, itemsJSON string
	var number int
	if err := s.db.QueryRow(`SELECT project,number,items FROM releases WHERE run_id=?`, runID).Scan(&project, &number, &itemsJSON); err != nil {
		return err
	}
	var items []ReleaseItem
	json.Unmarshal([]byte(itemsJSON), &items)
	got := map[string][]string{}
	for _, line := range strings.Split(result, "\n") {
		if f := strings.Fields(line); len(f) == 4 {
			got[f[0]] = f
		}
	}
	for i := range items {
		f := got[items[i].Name]
		if f == nil {
			return errors.New("build reported no image for " + items[i].Name)
		}
		tag, ok := strings.CutPrefix(f[2], imageRepo(project, items[i].Name)+":")
		if !ok || !imageTagRe.MatchString(tag) || !fullShaRe.MatchString(f[1]) || !strings.HasPrefix(f[1], items[i].Commit) {
			return errors.New("build reported an unexpected commit or image for " + items[i].Name)
		}
		items[i].Commit, items[i].Image = f[1], f[2]
		items[i].Size, _ = strconv.ParseInt(f[3], 10, 64)
	}
	out, _ := json.Marshal(items)
	_, err := s.db.Exec(`UPDATE releases SET items=? WHERE run_id=?`, string(out), runID)
	return err
}

// ---- turning runs into scripts for the agent ----

func (s *Server) sshKey(name string) (string, error) {
	var ct string
	if err := s.db.QueryRow(`SELECT private_ciphertext FROM ssh_keys WHERE org_id=? AND name=?`, org, name).Scan(&ct); err != nil {
		return "", errors.New("missing ssh key " + name)
	}
	key, err := s.box.Open(ct)
	if err != nil {
		return "", errors.New("cannot decrypt ssh key " + name)
	}
	return key, nil
}

func (s *Server) secretValue(name string) (string, error) {
	var ct string
	if err := s.db.QueryRow(`SELECT ciphertext FROM secrets WHERE org_id=? AND name=?`, org, name).Scan(&ct); err != nil {
		return "", errors.New("missing secret " + name)
	}
	v, err := s.box.Open(ct)
	if err != nil {
		return "", errors.New("cannot decrypt secret " + name)
	}
	return v, nil
}

func (s *Server) buildReleaseWork(wid, runID, kind string) (*WorkItem, error) {
	var project, target, specJSON string
	var number int
	if err := s.db.QueryRow(`SELECT project,target,release,spec FROM runs WHERE id=?`, runID).Scan(&project, &target, &number, &specJSON); err != nil {
		return nil, err
	}
	item := &WorkItem{Kind: "task", ID: wid, RunID: runID, Host: "local", Env: map[string]string{}, Files: map[string]string{}}
	var used []string
	switch kind {
	case "cleanup":
		item.Script = "set -eu\n" + pruneScript(project, nil) + "rm -rf -- \"$BOXCI_WORK/git/\"" + project + "\n"
	case "build":
		p, err := s.loadProject(project)
		if err != nil {
			return nil, err
		}
		rels, err := s.loadReleases(project)
		if err != nil {
			return nil, err
		}
		i := slices.IndexFunc(rels, func(l release) bool { return l.Number == number })
		if i < 0 {
			return nil, errors.New("release is gone")
		}
		var spec buildSpec
		json.Unmarshal([]byte(specJSON), &spec)
		kept := s.pruneReleases(p, rels)
		for j, it := range rels[i].Items {
			url, header, key, err := s.gitAccess(it.ProjectRepo)
			if err != nil {
				return nil, err
			}
			item.Env[fmt.Sprintf("BOXCI_GIT_URL_%d", j)] = url
			if header != "" {
				item.Env[fmt.Sprintf("BOXCI_GIT_AUTH_%d", j)] = header
			}
			if key != "" {
				item.Files[fmt.Sprintf("git_%d", j)] = key
				used = append(used, "ssh_key="+it.SSHKey)
			}
			for _, n := range it.BuildSecrets {
				if item.Env["BOXCI_SECRET_"+n], err = s.secretValue(n); err != nil {
					return nil, err
				}
				used = append(used, "secret="+n)
			}
		}
		item.Script = buildScript(project, number, runID, rels[i].Items, kept, spec.Fresh, s.buildCache)
	case "deploy":
		var spec deploySpec
		if err := json.Unmarshal([]byte(specJSON), &spec); err != nil {
			return nil, err
		}
		if spec.Host != "local" {
			key, err := s.sshKey(spec.SSHKey)
			if err != nil {
				return nil, err
			}
			item.Files["target"] = key
			used = append(used, "ssh_key="+spec.SSHKey)
		}
		keep := s.serverKeep(project, target)
		for _, it := range spec.Items {
			keep = append(keep, it.Image)
		}
		item.Script = deployScript(project, target, number, spec, keep)
	default:
		return nil, errors.New("unknown run kind " + kind)
	}
	s.db.Exec(`UPDATE runs SET status='running', started=? WHERE id=?`, now(), runID)
	if len(used) > 0 {
		s.audit("system", "secret.use", fmt.Sprintf("run=%s %s %s #%d %s", runID, kind, project, number, strings.Join(used, " ")))
	}
	return item, nil
}

// pruneReleases marks old releases as cleaned up and returns those that stay:
// the newest p.Keep, plus anything on a server or on its way to one.
func (s *Server) pruneReleases(p *Project, rels []release) []release {
	need := map[int]bool{}
	for _, v := range p.Servers {
		live, tried := s.liveRelease(p.Name, v.Target)
		need[live], need[tried] = true, true
	}
	active, _ := s.queryMaps(`SELECT release FROM runs WHERE org_id=? AND project=? AND kind='deploy' AND status IN `+activeRuns, org, p.Name)
	for _, row := range active {
		need[int(row["release"].(int64))] = true
	}
	var kept []release
	ready := 0
	for _, l := range rels { // newest first
		if l.Status != "succeeded" || l.Pruned {
			continue
		}
		ready++
		if ready > p.Keep && !need[l.Number] {
			// Same condition again in SQL, so a deploy requested just now wins.
			res, err := s.db.Exec(`UPDATE releases SET pruned=1 WHERE org_id=? AND project=? AND number=? AND NOT EXISTS
				(SELECT 1 FROM runs WHERE org_id=? AND project=? AND release=? AND kind='deploy' AND status IN `+activeRuns+`)`,
				org, p.Name, l.Number, org, p.Name, l.Number)
			if err == nil {
				if n, _ := res.RowsAffected(); n == 1 {
					continue
				}
			}
		}
		kept = append(kept, l)
	}
	return kept
}

// serverKeep lists the images a server still needs: what's live and last tried there.
func (s *Server) serverKeep(project, target string) []string {
	live, tried := s.liveRelease(project, target)
	rels, _ := s.loadReleases(project)
	var keep []string
	for _, l := range rels {
		if l.Number == live || l.Number == tried {
			for _, it := range l.Items {
				if it.Image != "" {
					keep = append(keep, it.Image)
				}
			}
		}
	}
	return keep
}

func imageRepo(project, repo string) string { return "boxci/" + project + "/" + repo }

// pruneScript removes this project's images except keep and the ":live" tags.
// Without --force, Docker refuses to remove an image a container still uses.
func pruneScript(project string, keep []string) string {
	return "keep=" + shellQuote(" "+strings.Join(keep, " ")+" ") + `
for img in $(docker image ls --filter 'reference=boxci/` + project + `/*' --format '{{.Repository}}:{{.Tag}}'); do
  case "$img" in *:live|*:'<none>') continue;; esac
  case "$keep" in *" $img "*) continue;; esac
  if docker image rm "$img" >/dev/null 2>&1; then echo "removed old image $img"; else echo "kept $img (in use)"; fi
done
`
}

func buildScript(project string, number int, runID string, items []ReleaseItem, kept []release, fresh bool, cacheMax string) string {
	var b strings.Builder
	p := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	var keep []string
	type built struct{ image, settings string }
	reuse := map[string]built{} // name+commit -> image already on this box
	settings := func(it ReleaseItem) string {
		j, _ := json.Marshal([]any{it.Source, it.Context, it.Dockerfile, it.BuildArgs, it.BuildSecrets})
		return string(j)
	}
	for _, l := range kept {
		for _, it := range l.Items {
			keep = append(keep, it.Image)
			if k := it.Name + " " + it.Commit; reuse[k].image == "" {
				reuse[k] = built{it.Image, settings(it)}
			}
		}
	}
	p("set -euo pipefail")
	p("export GIT_TERMINAL_PROMPT=0 GIT_LFS_SKIP_SMUDGE=1 DOCKER_BUILDKIT=1 BUILDX_NO_DEFAULT_ATTESTATIONS=1")
	p("docker version --format 'Docker {{.Server.Version}}'")
	// Free space first, so a full disk can still recover.
	b.WriteString(pruneScript(project, keep))
	p("docker image prune -f --filter label=boxci.project=%s >/dev/null", project)
	if cacheMax != "" {
		p("docker builder prune -f --max-used-space %s >/dev/null 2>&1 || docker builder prune -f --keep-storage %s >/dev/null 2>&1 || true", shellQuote(cacheMax), shellQuote(cacheMax))
	}
	// Fetch everything before building: access problems show up early and
	// GitHub tokens can't expire halfway through.
	p(`mkdir -p "$BOXCI_WORK/git/%s"`, project)
	for i, it := range items {
		p("\necho; echo '==> Fetching %s'", it.Name)
		p(`m="$BOXCI_WORK/git/%s/%s.git"; url="$BOXCI_GIT_URL_%d"`, project, it.Name, i)
		p(`g() { git -C "$m" "$@"; }`)
		if it.SSHKey != "" {
			p(`export GIT_SSH_COMMAND="ssh -i '$BOXCI_TMP/git_%d' -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=15"`, i)
		} else {
			p(`unset GIT_SSH_COMMAND`)
			p(`if [ -n "${BOXCI_GIT_AUTH_%d:-}" ]; then g() { GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=http.https://github.com/.extraheader GIT_CONFIG_VALUE_0="$BOXCI_GIT_AUTH_%d" git -C "$m" "$@"; }; fi`, i, i)
		}
		p(`[ -d "$m" ] || git init -q --bare "$m"`)
		p(`g fetch -q --prune --force "$url" '+refs/heads/*:refs/heads/*' '+refs/tags/*:refs/tags/*'`)
		// Never fetch a commit by hash: GitHub also serves commits from forks that way.
		p(`commit_%d=$(g rev-parse -q --verify %s) || { echo %s; exit 1; }`, i, shellQuote(it.Commit+"^{commit}"), shellQuote("commit "+it.Commit+" is not on any branch or tag of "+it.Name))
		p(`echo "%s %s is commit $commit_%d"`, it.Name, it.Ref, i)
	}
	for i, it := range items {
		p("\necho; echo '==> Building %s'", it.Name)
		p(`commit=$commit_%d; image=""`, i)
		if !fresh {
			// Same commit, same settings: ship the very image that was tested before.
			p(`case "$commit" in`)
			for k, old := range reuse {
				if name, commit, _ := strings.Cut(k, " "); name == it.Name && old.settings == settings(it) {
					p(`  %s) image=%s;;`, commit, old.image)
				}
			}
			p(`esac`)
			p(`if [ -n "$image" ] && docker image inspect "$image" >/dev/null 2>&1; then echo "already built, reusing $image"; else image=""; fi`)
		}
		p(`if [ -z "$image" ]; then`)
		p(`  image="%s:r%d-${commit:0:7}-%s"`, imageRepo(project, it.Name), number, runID[:6])
		p(`  src="$BOXCI_TMP/src_%d"`, i)
		p(`  git clone -q --shared --no-checkout "$BOXCI_WORK/git/%s/%s.git" "$src"`, project, it.Name)
		p(`  git -C "$src" -c advice.detachedHead=false checkout -q --detach "$commit"`)
		// Docker follows a symlinked build folder or Dockerfile, even out of the repo.
		for _, f := range []string{it.Context, it.Dockerfile} {
			parts := strings.Split(path.Clean(f), "/")
			for n := range parts {
				sub := strings.Join(parts[:n+1], "/")
				p(`  if [ -L "$src/"%s ]; then echo %s; exit 1; fi`, shellQuote(sub), shellQuote(it.Name+": "+sub+" is a symlink; the build folder and Dockerfile must be real paths in the repo"))
			}
		}
		args := `--progress=plain -t "$image" --label boxci.project=` + project + ` --label org.opencontainers.image.revision="$commit"`
		if fresh {
			args += " --pull --no-cache"
		}
		for _, a := range it.BuildArgs {
			args += " --build-arg " + shellQuote(a)
		}
		for _, n := range it.BuildSecrets {
			args += " --secret id=" + n + ",env=BOXCI_SECRET_" + n
		}
		p(`  docker build %s -f "$src/"%s "$src/"%s`, args, shellQuote(it.Dockerfile), shellQuote(it.Context))
		p(`  rm -rf "$src"`)
		p(`fi`)
		p(`echo "%s $commit $image $(docker image inspect --format '{{.Size}}' "$image")" >> "$BOXCI_TMP/result"`, it.Name)
	}
	p("\necho; echo '==> Release #%d is built'", number)
	return b.String()
}

func deployScript(project, target string, number int, spec deploySpec, keep []string) string {
	var b strings.Builder
	p := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	p("set -euo pipefail")
	if spec.Host == "local" {
		p(`on_server() { (cd && bash -c "$1"); } # start in the home directory, like ssh does`)
	} else {
		host, port, _ := strings.Cut(spec.Host, ":")
		if port == "" {
			port = "22"
		}
		p(`q() { printf "'%%s'" "${1//\'/\'\\\'\'}"; }`)
		p(`on_server() { ssh -i "$BOXCI_TMP/target" -p %s -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=15 -o ServerAliveInterval=15 -o ServerAliveCountMax=4 %s "bash -c $(q "$1")"; }`,
			shellQuote(port), shellQuote(host))
	}
	p("echo '==> Checking %s'", target)
	p(`arch=$(on_server %s </dev/null)`, shellQuote(`docker version --format '{{.Server.Arch}}'`))
	if spec.Host != "local" { // on this box the build looks after old images
		p("on_server %s </dev/null", shellQuote(pruneScript(project, keep)))
	}
	p("missing=()")
	for _, it := range spec.Items {
		p(`a=$(docker image inspect --format '{{.Architecture}}' %s) || { echo "image %s is no longer on this box; build the release again"; exit 1; }`, it.Image, it.Image)
		p(`[ "$a" = "$arch" ] || { echo "%s was built for $a, but %s is $arch"; exit 1; }`, it.Name, target)
		if spec.Host != "local" {
			p(`if on_server %s </dev/null; then echo "%s is already there"; else missing+=(%s); fi`,
				shellQuote("docker image inspect "+it.Image+" >/dev/null 2>&1"), it.Name, it.Image)
		}
	}
	if spec.Host != "local" {
		p(`if [ ${#missing[@]} -gt 0 ]; then`)
		p(`  echo "==> Copying ${missing[*]}"`)
		p(`  docker save "${missing[@]}" | gzip -1 | on_server %s`, shellQuote("set -o pipefail; gunzip | docker load"))
		p(`fi`)
	}
	// ":live" is what compose files refer to. It only moves once every image is there.
	run := "set -eo pipefail\ncd " + shellQuote(spec.Dir) + "\n"
	for _, it := range spec.Items {
		run += "docker tag " + it.Image + " " + imageRepo(project, it.Name) + ":live\n"
		run += "export " + strings.ToUpper(strings.ReplaceAll(it.Name, "-", "_")) + "_IMAGE=" + it.Image + "\n"
	}
	run += fmt.Sprintf("export BOXCI_PROJECT=%s BOXCI_RELEASE=%d BOXCI_TARGET=%s\n", project, number, shellQuote(target)) + spec.Script + "\n"
	p("echo '==> Starting release #%d on %s'", number, target)
	p("on_server %s </dev/null", shellQuote(run))
	p("echo '==> Release #%d is live on %s'", number, target)
	return b.String()
}

// ---- automatic builds from new tags ----

func (s *Server) watchTags(every time.Duration) {
	for ; ; time.Sleep(every) {
		rows, _ := s.queryMaps(`SELECT name FROM projects WHERE org_id=? ORDER BY name`, org)
		for _, row := range rows {
			if p, err := s.loadProject(row["name"].(string)); err == nil && p.AutoTags != "" {
				if err := s.checkTags(p); err != nil {
					log.Printf("watch tags: %s: %v", p.Name, err)
					s.tagErrors.Store(p.Name, err.Error())
				} else {
					s.tagErrors.Delete(p.Name)
				}
			}
		}
	}
}

// checkTags builds one release when any repo has a new matching tag. Tags that
// exist when a repo is first seen are only remembered.
func (s *Server) checkTags(p *Project) error {
	var seenJSON string
	s.db.QueryRow(`SELECT seen_tags FROM projects WHERE org_id=? AND name=?`, org, p.Name).Scan(&seenJSON)
	old, seen := map[string][]string{}, map[string][]string{}
	json.Unmarshal([]byte(seenJSON), &old)
	matching, fresh := map[string]string{}, map[string]string{}
	for _, repo := range p.Repos {
		refs, err := s.lsRemote(repo)
		if err != nil {
			return err
		}
		key := repo.Name + " " + repo.Source
		before, known := old[key]
		seen[key] = refs.Tags
		for _, t := range refs.Tags { // highest version first
			if ok, _ := path.Match(p.AutoTags, t); !ok || !refRe.MatchString(t) {
				continue
			}
			if matching[repo.Name] == "" {
				matching[repo.Name] = t
			}
			if known && fresh[repo.Name] == "" && !slices.Contains(before, t) {
				fresh[repo.Name] = t
			}
		}
	}
	if len(fresh) > 0 {
		rels, err := s.loadReleases(p.Name)
		if err != nil {
			return err
		}
		// A repo with nothing to carry over starts at its latest tag.
		base := baseItems(rels)
		for _, repo := range p.Repos {
			if old, ok := base[repo.Name]; (!ok || old.Source != repo.Source) && fresh[repo.Name] == "" && matching[repo.Name] != "" {
				fresh[repo.Name] = matching[repo.Name]
			}
		}
		if _, _, err := s.createRelease(p, fresh, false, "auto"); err != nil {
			return err // seen_tags is unchanged, so this is tried again
		}
	}
	out, _ := json.Marshal(seen)
	_, err := s.db.Exec(`UPDATE projects SET seen_tags=? WHERE org_id=? AND name=?`, string(out), org, p.Name)
	return err
}
