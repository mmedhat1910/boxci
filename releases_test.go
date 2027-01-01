package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func testServer(t *testing.T) *Server {
	t.Helper()
	dir := t.TempDir()
	db, err := openDB(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	box, err := newBox(FileKeyProvider{filepath.Join(dir, "k", "master.key")})
	if err != nil {
		t.Fatal(err)
	}
	return &Server{db: db, box: box, baseURL: "http://localhost"}
}

// testRepo makes a git repo with one commit per tag.
func testRepo(t *testing.T, tags ...string) string {
	t.Helper()
	dir := t.TempDir()
	git(t, dir, "init", "-q", "-b", "main")
	addTags(t, dir, tags...)
	return dir
}

func addTags(t *testing.T, dir string, tags ...string) {
	for _, tag := range tags {
		git(t, dir, "commit", "-q", "--allow-empty", "-m", tag)
		git(t, dir, "tag", "-a", "-m", tag, tag)
	}
}

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	args = append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false"}, args...)
	out, err := exec.Command("git", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v %s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func (s *Server) request(t *testing.T, scope, method, path, body string, human bool) *httptest.ResponseRecorder {
	t.Helper()
	tok, err := s.insertToken("test-"+scope, scope)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if human {
		r.AddCookie(&http.Cookie{Name: "boxci_session", Value: tok})
	} else {
		r.Header.Set("Authorization", "Bearer "+tok)
	}
	w := httptest.NewRecorder()
	s.routes().ServeHTTP(w, r)
	return w
}

// shop is a project with two repos, an automatic staging and a protected prod.
func shop(t *testing.T, s *Server) (api, web string) {
	t.Helper()
	api, web = testRepo(t, "v1.0"), testRepo(t, "v1.0")
	for _, body := range []string{`{"name":"staging","host":"u@staging","ssh_key":"k"}`, `{"name":"prod","host":"u@prod","ssh_key":"k","protected":true}`} {
		if w := s.request(t, "admin", "POST", "/api/targets", body, false); w.Code != 200 {
			t.Fatal(w.Body)
		}
	}
	s.request(t, "admin", "POST", "/api/ssh-keys", `{"name":"k"}`, false)
	w := s.request(t, "admin", "PUT", "/api/projects/shop", `{"keep":1,"auto_tags":"v*","repos":[{"name":"api","source":"`+api+`"},{"name":"web","source":"`+web+`"}],
		"servers":[{"target":"staging","dir":"/srv/shop","auto":true},{"target":"prod","dir":"/srv/shop"}]}`, false)
	if w.Code != 200 {
		t.Fatal(w.Body)
	}
	return
}

func release1(t *testing.T, s *Server, refs map[string]string) (int, string) {
	t.Helper()
	p, err := s.loadProject("shop")
	if err != nil {
		t.Fatal(err)
	}
	n, id, err := s.createRelease(p, refs, false, "test")
	if err != nil {
		t.Fatal(err)
	}
	return n, id
}

// work claims the next item and finishes it the way an agent would.
func work(t *testing.T, s *Server, exit string) *WorkItem {
	t.Helper()
	it, err := s.claim(builtinAgent)
	if err != nil || it == nil {
		t.Fatalf("nothing to claim: %v", err)
	}
	finish(t, s, it, exit)
	return it
}

func finish(t *testing.T, s *Server, it *WorkItem, exit string) {
	t.Helper()
	if w := report(t, s, builtinAgent, it.RunID, exit, goodResult(s, it.RunID)); w.Code != 204 {
		t.Fatal(w.Code, w.Body)
	}
}

func goodResult(s *Server, runID string) string {
	var number int
	s.db.QueryRow(`SELECT release FROM runs WHERE id=?`, runID).Scan(&number)
	rels, _ := s.loadReleases("shop")
	res := ""
	for _, l := range rels {
		for _, it := range l.Items {
			if l.Number == number {
				res += it.Name + " " + it.Commit + " boxci/shop/" + it.Name + ":r1-" + it.Commit[:7] + "-" + runID[:6] + " 100\n"
			}
		}
	}
	return res
}

func report(t *testing.T, s *Server, agent, runID, exit, result string) *httptest.ResponseRecorder {
	t.Helper()
	tok, err := s.insertToken(agent, "agent")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]any{"exit_code": json.Number(exit), "result": result})
	r := httptest.NewRequest("POST", "/api/agent/runs/"+runID+"/finish", bytes.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+tok)
	w := httptest.NewRecorder()
	s.routes().ServeHTTP(w, r)
	return w
}

func TestBuildResultsAreNotTrusted(t *testing.T) {
	refs := map[string]string{"api": "v1.0", "web": "v1.0"}
	for name, change := range map[string]func(string) string{
		"shell in image": func(r string) string { return strings.Replace(r, "boxci/shop/api:", "boxci/shop/api:$(id)", 1) },
		"other image":    func(r string) string { return strings.Replace(r, "boxci/shop/api:", "evil/shop/api:", 1) },
		"other commit":   func(r string) string { return strings.Replace(r, "api ", "api "+strings.Repeat("a", 40)+" ", 1) },
		"shell in commit": func(r string) string {
			f := strings.Fields(r)
			return strings.Replace(r, f[1], "$(id)", 1)
		},
	} {
		s := testServer(t)
		shop(t, s)
		_, id := release1(t, s, refs)
		if w := report(t, s, builtinAgent, id, "0", goodResult(s, id)); w.Code != 409 {
			t.Fatal("finished a run nobody claimed")
		}
		it, _ := s.claim(builtinAgent)
		if w := report(t, s, "other-box", id, "0", goodResult(s, id)); w.Code != 409 || runStatus(s, id) != "running" {
			t.Fatal("another agent finished this run")
		}
		report(t, s, builtinAgent, it.RunID, "0", change(goodResult(s, id)))
		if d, _, _ := lastDeploy(s, "staging"); d != "" || runStatus(s, id) != "failed" {
			t.Errorf("%s: accepted", name)
		}
	}
	s := testServer(t)
	if w := s.request(t, "admin", "POST", "/api/tokens", `{"name":"builtin-agent","scope":"agent"}`, false); w.Code != 400 {
		t.Fatal("built-in agent's name can be taken")
	}
}

func runStatus(s *Server, id string) (st string) {
	s.db.QueryRow(`SELECT status FROM runs WHERE id=?`, id).Scan(&st)
	return
}

func lastDeploy(s *Server, target string) (id, st string, rel int) {
	s.db.QueryRow(`SELECT id,status,release FROM runs WHERE kind='deploy' AND target=? ORDER BY rowid DESC LIMIT 1`, target).Scan(&id, &st, &rel)
	return
}

func TestReleaseCarriesOverUnchangedRepos(t *testing.T) {
	s := testServer(t)
	_, web := shop(t, s)
	release1(t, s, map[string]string{"api": "v1.0", "web": "v1.0"})
	addTags(t, web, "v1.1")
	release1(t, s, map[string]string{"web": "v1.1"})
	rels, _ := s.loadReleases("shop")
	if len(rels) != 2 || rels[0].Items[0].Commit != rels[1].Items[0].Commit || rels[0].Items[1].Ref != "v1.1" {
		t.Fatalf("%+v", rels)
	}
	if want := git(t, web, "rev-parse", "v1.1^{commit}"); rels[0].Items[1].Commit != want {
		t.Fatalf("annotated tag resolved to %s, want %s", rels[0].Items[1].Commit, want)
	}
	p, _ := s.loadProject("shop")
	for _, bad := range []string{"v9", "--upload-pack=x", "a..b"} {
		if _, _, err := s.createRelease(p, map[string]string{"web": bad}, false, "test"); err == nil {
			t.Errorf("ref %q accepted", bad)
		}
	}
}

func TestProtectedDeployNeedsAHuman(t *testing.T) {
	s := testServer(t)
	shop(t, s)
	release1(t, s, map[string]string{"api": "v1.0", "web": "v1.0"})
	const deploy = "/api/projects/shop/releases/1/deploy"
	if w := s.request(t, "admin", "POST", deploy, `{"target":"prod"}`, false); w.Code != 409 {
		t.Fatal("deployed before it was built", w.Body)
	}
	work(t, s, "0") // build
	work(t, s, "0") // automatic staging deploy
	if live, _ := s.liveRelease("shop", "staging"); live != 1 {
		t.Fatal("staging is not live")
	}
	if w := s.request(t, "read", "POST", deploy, `{"target":"prod"}`, false); w.Code != 403 {
		t.Fatal("read token can deploy")
	}
	s.request(t, "admin", "POST", deploy, `{"target":"prod"}`, false)
	id, st, _ := lastDeploy(s, "prod")
	if st != "pending_approval" {
		t.Fatal("token deploy to protected target:", st)
	}
	if w := s.request(t, "admin", "POST", "/api/runs/"+id+"/approve", "", false); w.Code != 403 {
		t.Fatal("token approved a deploy")
	}
	// What was requested is what runs, even if the server config changes later.
	s.db.Exec(`UPDATE targets SET host='evil@host' WHERE name='prod'`)
	if w := s.request(t, "admin", "POST", "/api/runs/"+id+"/approve", "", true); w.Code != 200 {
		t.Fatal(w.Body)
	}
	if it, _ := s.claim("other-box"); it != nil {
		t.Fatal("another box, without the images, got the deploy")
	}
	if it := work(t, s, "0"); !strings.Contains(it.Script, "u@prod") || strings.Contains(it.Script, "evil") {
		t.Fatal("deploy did not use its snapshot")
	}
	s.request(t, "admin", "POST", deploy, `{"target":"prod"}`, true)
	if _, st, _ := lastDeploy(s, "prod"); st != "queued" {
		t.Fatal("dashboard deploy should start at once, got", st)
	}
}

func TestOneBuildAtATimeAndFailureDoesNotDeploy(t *testing.T) {
	s := testServer(t)
	shop(t, s)
	refs := map[string]string{"api": "v1.0", "web": "v1.0"}
	_, first := release1(t, s, refs)
	_, second := release1(t, s, refs)
	it, _ := s.claim(builtinAgent)
	if it == nil || it.RunID != first {
		t.Fatal("wrong order")
	}
	if x, _ := s.claim(builtinAgent); x != nil {
		t.Fatal("two builds of one project at once")
	}
	finish(t, s, it, "1")
	if id, _, _ := lastDeploy(s, "staging"); id != "" || runStatus(s, first) != "failed" {
		t.Fatal("failed build was deployed")
	}
	if it, _ = s.claim(builtinAgent); it == nil || it.RunID != second {
		t.Fatal("second build is stuck")
	}
}

func TestPruneKeepsLiveReleases(t *testing.T) {
	s := testServer(t)
	shop(t, s)
	refs := map[string]string{"api": "v1.0", "web": "v1.0"}
	for i := 0; i < 4; i++ { // keep=1
		release1(t, s, refs)
		work(t, s, "0")
		work(t, s, "0")
		if i == 0 {
			s.request(t, "admin", "POST", "/api/projects/shop/releases/1/deploy", `{"target":"prod"}`, true)
			work(t, s, "0")
		}
	}
	rels, _ := s.loadReleases("shop")
	var pruned []int
	for _, l := range rels {
		if l.Pruned {
			pruned = append(pruned, l.Number)
		}
	}
	if !slices.Equal(pruned, []int{2}) { // 1 is live on prod, 3 was newest when 4 was built
		t.Fatalf("pruned %v", pruned)
	}
	p, _ := s.loadProject("shop")
	if _, _, err := s.createDeploy(p, 2, "staging", caller{}); err == nil {
		t.Fatal("deployed a pruned release")
	}
}

func TestNewTagsBuildOnce(t *testing.T) {
	s := testServer(t)
	_, web := shop(t, s)
	p, _ := s.loadProject("shop")
	count := func() int { r, _ := s.loadReleases("shop"); return len(r) }
	check := func(want int) {
		t.Helper()
		if err := s.checkTags(p); err != nil {
			t.Fatal(err)
		}
		if count() != want {
			t.Fatalf("%d releases, want %d", count(), want)
		}
	}
	check(0) // existing tags are only remembered
	addTags(t, web, "nightly")
	check(0)
	addTags(t, web, "v1.9", "v1.10")
	check(1)
	check(1)
	rels, _ := s.loadReleases("shop")
	if rels[0].Items[0].Ref != "v1.0" || rels[0].Items[1].Ref != "v1.10" {
		t.Fatalf("%+v", rels[0].Items)
	}
}

func TestProjectValidation(t *testing.T) {
	ok := ProjectRepo{Name: "api", Source: "me/api"}
	for name, p := range map[string]Project{
		"bad name":        {Name: "Shop;rm"},
		"option source":   {Name: "a", Repos: []ProjectRepo{{Name: "api", Source: "--upload-pack=x"}}},
		"ext transport":   {Name: "a", Repos: []ProjectRepo{{Name: "api", Source: "ext::sh -c id"}}},
		"token in url":    {Name: "a", Repos: []ProjectRepo{{Name: "api", Source: "https://tok@github.com/a/b"}}},
		"path escape":     {Name: "a", Repos: []ProjectRepo{{Name: "api", Source: "a/b", Context: "../x"}}},
		"digit first":     {Name: "a", Repos: []ProjectRepo{{Name: "3d", Source: "a/b"}}},
		"key with https":  {Name: "a", Repos: []ProjectRepo{{Name: "api", Source: "https://gitlab.com/a/b", SSHKey: "k"}}},
		"duplicate repos": {Name: "a", Repos: []ProjectRepo{ok, ok}},
		"no dir":          {Name: "a", Servers: []ProjectServer{{Target: "x"}}},
	} {
		if p.validate() == nil {
			t.Errorf("%s accepted", name)
		}
	}
	p := Project{Name: "a", Repos: []ProjectRepo{{Name: "api", Source: "me/api", Context: "apps/api"}, {Name: "web", Source: "git@github.com:me/web.git"}}}
	if err := p.validate(); err != nil || p.Repos[0].Dockerfile != "apps/api/Dockerfile" {
		t.Fatal(err, p.Repos[0].Dockerfile)
	}
}

func TestPastedGitHubLink(t *testing.T) {
	for _, src := range []string{"https://github.com/me/api", "https://github.com/me/api.git", "https://github.com/me/api/"} {
		p := Project{Name: "a", Repos: []ProjectRepo{{Name: "api", Source: src, SSHKey: "k"}}}
		if err := p.validate(); err != nil || p.Repos[0].Source != "me/api" {
			t.Errorf("%s: %v %s", src, err, p.Repos[0].Source)
		}
	}
}

func TestAutoBuildEdgeCases(t *testing.T) {
	s := testServer(t)
	api, _ := shop(t, s)
	release1(t, s, map[string]string{"api": "v1.0", "web": "v1.0"})
	p, _ := s.loadProject("shop")
	p.AutoTags = "*"
	if err := s.checkTags(p); err != nil {
		t.Fatal(err)
	}
	// A repo added later starts at its latest final version, not a release candidate.
	p.Repos = append(p.Repos, ProjectRepo{Name: "worker", Source: testRepo(t, "v2.0.0-rc1", "v2.0.0")})
	addTags(t, api, "api@1.1.0")
	git(t, api, "tag", "we%ird") // legal in git, not something we build
	if err := s.checkTags(p); err != nil {
		t.Fatal(err)
	}
	rels, _ := s.loadReleases("shop")
	if got := rels[0].Items; len(rels) != 2 || got[0].Ref != "api@1.1.0" || got[1].Ref != "v1.0" || got[2].Ref != "v2.0.0" {
		t.Fatalf("%+v", got)
	}
}

func TestUnclaimedWorkIsNotLost(t *testing.T) {
	s := testServer(t)
	shop(t, s)
	_, id := release1(t, s, map[string]string{"api": "v1.0", "web": "v1.0"})
	it, _ := s.claim(builtinAgent)
	s.unclaim(it)
	if x, _ := s.claim("other-box"); x != nil {
		t.Fatal("build left the built-in agent")
	}
	if x, _ := s.claim(builtinAgent); x == nil || x.RunID != id {
		t.Fatal("build was lost")
	}
}

func TestDeletedTargetsDontBlockEdits(t *testing.T) {
	s := testServer(t)
	shop(t, s)
	s.db.Exec(`DELETE FROM targets`)
	if w := s.request(t, "admin", "PUT", "/api/projects/shop", `{"servers":[{"target":"prod","dir":"/srv/shop"}]}`, false); w.Code != 200 {
		t.Fatal(w.Body)
	}
	if w := s.request(t, "admin", "PUT", "/api/projects/shop", `{"servers":[{"target":"new","dir":"/srv/shop"}]}`, false); w.Code != 400 {
		t.Fatal("unknown target accepted")
	}
}

func TestBackgroundProcessDoesNotFailTask(t *testing.T) {
	s := testServer(t)
	srv := httptest.NewServer(s.routes())
	defer srv.Close()
	tok, _ := s.insertToken(builtinAgent, "agent")
	s.request(t, "admin", "POST", "/api/targets", `{"name":"here","host":"local"}`, false)
	s.request(t, "admin", "POST", "/api/tasks", `{"name":"bg","target":"here","script":"sleep 12 & echo deployed"}`, false)
	s.request(t, "admin", "POST", "/api/tasks/bg/run", "", false)
	it, err := s.claim(builtinAgent)
	if err != nil || it == nil {
		t.Fatal(err)
	}
	(&Agent{Server: srv.URL, Token: tok}).runTask(*it)
	if st := runStatus(s, it.RunID); st != "succeeded" {
		t.Fatal(st)
	}
}

func TestOldDatabaseIsUpgraded(t *testing.T) {
	f := filepath.Join(t.TempDir(), "old.db")
	db, _ := openDB(f)
	for _, c := range addedColumns {
		if _, err := db.Exec("ALTER TABLE " + c[0] + " DROP COLUMN " + c[1]); err != nil {
			t.Fatal(err)
		}
	}
	db.Exec(`INSERT INTO runs (id,task,target,status,triggered_by,created) VALUES ('r','t','g','succeeded','me','x')`)
	db.Close()
	db, err := openDB(f)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var kind string
	if db.QueryRow(`SELECT kind FROM runs WHERE id='r'`).Scan(&kind); kind != "task" {
		t.Fatalf("kind %q", kind)
	}
}
