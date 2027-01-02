package main

import (
	"bytes"
	"crypto"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

const ghAPI = "https://api.github.com"

var ghClient = &http.Client{Timeout: 15 * time.Second}

// ---- GitHub App manifest wizard ----

func (s *Server) githubStatus(w http.ResponseWriter, r *http.Request, c caller) {
	if id := s.setting("gh_app_id"); id != "" {
		writeJSON(w, 200, map[string]any{"configured": true, "app_id": id, "slug": s.setting("gh_slug"),
			"install_url": s.setting("gh_html_url") + "/installations/new"})
		return
	}
	state := newID()
	s.setSetting("gh_state", state)
	manifest := map[string]any{
		"name":         "boxci-" + newID()[:6],
		"url":          s.baseURL,
		"redirect_url": s.baseURL + "/github/callback",
		"public":       false,
		"default_permissions": map[string]string{
			"administration": "write", // repo-level JIT runner registration
			"actions":        "read",
			"metadata":       "read",
			"contents":       "read", // clone repos to build releases
		},
	}
	// GitHub rejects webhook URLs it can't reach. Local installs get an app
	// without a webhook and rely on `--poll` instead.
	if !isLocalURL(s.baseURL) {
		manifest["hook_attributes"] = map[string]any{"url": s.baseURL + "/github/webhook"}
		manifest["default_events"] = []string{"workflow_job"}
	}
	mj, _ := json.Marshal(manifest)
	writeJSON(w, 200, map[string]any{"configured": false, "manifest": string(mj), "state": state})
}

func isLocalURL(u string) bool {
	for _, h := range []string{"://localhost", "://127.", "://[::1]", "://0.0.0.0", "://192.168.", "://10."} {
		if strings.Contains(u, h) {
			return true
		}
	}
	return false
}

func (s *Server) githubCallback(w http.ResponseWriter, r *http.Request) {
	code, state := r.URL.Query().Get("code"), r.URL.Query().Get("state")
	if code == "" || state == "" || state != s.setting("gh_state") {
		http.Error(w, "invalid state", 400)
		return
	}
	var app struct {
		ID            int64  `json:"id"`
		Slug          string `json:"slug"`
		PEM           string `json:"pem"`
		WebhookSecret string `json:"webhook_secret"`
		HTMLURL       string `json:"html_url"`
	}
	if err := ghDo("POST", ghAPI+"/app-manifests/"+code+"/conversions", "", nil, &app); err != nil {
		http.Error(w, "GitHub conversion failed: "+err.Error(), 502)
		return
	}
	s.setSetting("gh_app_id", fmt.Sprint(app.ID))
	s.setSetting("gh_slug", app.Slug)
	s.setSetting("gh_html_url", app.HTMLURL)
	s.setSetting("gh_pem", s.box.Seal(app.PEM))
	s.setSetting("gh_webhook_secret", s.box.Seal(app.WebhookSecret))
	s.setSetting("gh_state", "")
	s.audit("dashboard", "github.app_created", app.Slug)
	http.Redirect(w, r, app.HTMLURL+"/installations/new", http.StatusFound)
}

// ---- GitHub API auth ----

func ghDo(method, url, auth string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, url, rd)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	resp, err := ghClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		return fmt.Errorf("%s %s: %d %s", method, url, resp.StatusCode, strings.TrimSpace(string(data)))
	}
	if out != nil {
		return json.Unmarshal(data, out)
	}
	return nil
}

func (s *Server) appJWT() (string, error) {
	ct := s.setting("gh_pem")
	if ct == "" {
		return "", errors.New("GitHub App not set up")
	}
	pemStr, err := s.box.Open(ct)
	if err != nil {
		return "", err
	}
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return "", errors.New("bad app key")
	}
	key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		return "", err
	}
	enc := base64.RawURLEncoding
	t := time.Now().Unix()
	head := enc.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	body := enc.EncodeToString([]byte(fmt.Sprintf(`{"iat":%d,"exp":%d,"iss":"%s"}`, t-60, t+540, s.setting("gh_app_id"))))
	sum := sha256.Sum256([]byte(head + "." + body))
	sig, err := rsa.SignPKCS1v15(nil, key, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return head + "." + body + "." + enc.EncodeToString(sig), nil
}

type cachedTok struct {
	tok string
	exp time.Time
}

var (
	tokMu    sync.Mutex
	tokCache = map[string]cachedTok{} // installation id -> token
	repoInst = map[string]string{}    // repo -> installation id
)

func (s *Server) installationToken(instID string) (string, error) {
	tokMu.Lock()
	defer tokMu.Unlock()
	if c, ok := tokCache[instID]; ok && time.Now().Before(c.exp) {
		return c.tok, nil
	}
	jwt, err := s.appJWT()
	if err != nil {
		return "", err
	}
	var out struct{ Token string }
	if err := ghDo("POST", ghAPI+"/app/installations/"+instID+"/access_tokens", "Bearer "+jwt, nil, &out); err != nil {
		return "", err
	}
	tokCache[instID] = cachedTok{out.Token, time.Now().Add(50 * time.Minute)}
	return out.Token, nil
}

func (s *Server) repoToken(repo string) (string, error) {
	tokMu.Lock()
	inst := repoInst[repo]
	tokMu.Unlock()
	if inst == "" {
		jwt, err := s.appJWT()
		if err != nil {
			return "", err
		}
		var out struct{ ID int64 }
		if err := ghDo("GET", ghAPI+"/repos/"+repo+"/installation", "Bearer "+jwt, nil, &out); err != nil {
			return "", err
		}
		inst = fmt.Sprint(out.ID)
		tokMu.Lock()
		repoInst[repo] = inst
		tokMu.Unlock()
	}
	return s.installationToken(inst)
}

func (s *Server) jitConfig(repo, pool, name string) (string, error) {
	if repo == "" {
		return "", errors.New("unknown repo")
	}
	tok, err := s.repoToken(repo)
	if err != nil {
		return "", err
	}
	var out struct {
		EncodedJITConfig string `json:"encoded_jit_config"`
	}
	err = ghDo("POST", ghAPI+"/repos/"+repo+"/actions/runners/generate-jitconfig", "Bearer "+tok,
		map[string]any{"name": name, "runner_group_id": 1, "labels": []string{"self-hosted", pool}, "work_folder": "_work"}, &out)
	return out.EncodedJITConfig, err
}

// ---- jobs: webhook + polling share handleJob ----

type ghJob struct {
	ID           int64    `json:"id"`
	RunID        int64    `json:"run_id"`
	Name         string   `json:"name"`
	WorkflowName string   `json:"workflow_name"`
	Labels       []string `json:"labels"`
	Status       string   `json:"status"`
	Conclusion   string   `json:"conclusion"`
	RunnerName   string   `json:"runner_name"`
	HTMLURL      string   `json:"html_url"`
	StartedAt    string   `json:"started_at"`
	CompletedAt  string   `json:"completed_at"`
}

func (s *Server) githubWebhook(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 5<<20))
	ct := s.setting("gh_webhook_secret")
	secret, err := s.box.Open(ct)
	if ct == "" || err != nil {
		http.Error(w, "not configured", 503)
		return
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	want := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(want), []byte(r.Header.Get("X-Hub-Signature-256"))) {
		http.Error(w, "bad signature", 401)
		return
	}
	if r.Header.Get("X-GitHub-Event") != "workflow_job" {
		w.WriteHeader(204)
		return
	}
	var ev struct {
		WorkflowJob ghJob `json:"workflow_job"`
		Repository  struct {
			FullName string `json:"full_name"`
		} `json:"repository"`
		Installation struct{ ID int64 } `json:"installation"`
	}
	if err := json.Unmarshal(body, &ev); err != nil {
		http.Error(w, "bad payload", 400)
		return
	}
	if ev.Installation.ID != 0 {
		tokMu.Lock()
		repoInst[ev.Repository.FullName] = fmt.Sprint(ev.Installation.ID)
		tokMu.Unlock()
	}
	s.handleJob(ev.Repository.FullName, ev.WorkflowJob)
	w.WriteHeader(204)
}

func (s *Server) handleJob(repo string, j ghJob) {
	id := fmt.Sprint(j.ID)
	if j.Status == "queued" {
		pool := s.matchPool(j.Labels)
		if pool == "" {
			return // not a boxci job
		}
		labels, _ := json.Marshal(j.Labels)
		res, _ := s.db.Exec(`INSERT INTO jobs (id,org_id,repo,name,workflow,run_id,labels,status,pool,url,created) VALUES (?,?,?,?,?,?,?,?,?,?,?)
			ON CONFLICT (id) DO NOTHING`, id, org, repo, j.Name, j.WorkflowName, fmt.Sprint(j.RunID), string(labels), "queued", pool, j.HTMLURL, now())
		if n, _ := res.RowsAffected(); n == 1 {
			s.db.Exec(`INSERT INTO work (id,org_id,kind,ref,pool,status,created) VALUES (?,?,'runner',?,?,'queued',?)`, newID(), org, id, pool, now())
		}
		return
	}
	s.db.Exec(`UPDATE jobs SET status=?, conclusion=?, runner=?, started=?, finished=? WHERE id=?`,
		j.Status, j.Conclusion, j.RunnerName, j.StartedAt, j.CompletedAt, id)
	if j.Status == "completed" {
		// job finished (e.g. cancelled) before a runner started: drop the pending runner
		s.db.Exec(`UPDATE work SET status='cancelled' WHERE kind='runner' AND ref=? AND status='queued'`, id)
	}
}

func (s *Server) matchPool(labels []string) string {
	rows, _ := s.queryMaps(`SELECT label FROM pools WHERE org_id=?`, org)
	for _, r := range rows {
		if slices.Contains(labels, r["label"].(string)) {
			return r["label"].(string)
		}
	}
	return ""
}

// poll is the fallback for boxes GitHub can't reach (behind NAT): it scans
// queued runs on every installed repo and refreshes unfinished jobs.
func (s *Server) poll(every time.Duration) {
	for ; ; time.Sleep(every) {
		if s.setting("gh_app_id") == "" {
			continue
		}
		if err := s.pollOnce(); err != nil {
			log.Printf("poll: %v", err)
		}
	}
}

func (s *Server) pollOnce() error {
	jwt, err := s.appJWT()
	if err != nil {
		return err
	}
	var insts []struct{ ID int64 }
	if err := ghDo("GET", ghAPI+"/app/installations", "Bearer "+jwt, nil, &insts); err != nil {
		return err
	}
	for _, inst := range insts {
		tok, err := s.installationToken(fmt.Sprint(inst.ID))
		if err != nil {
			return err
		}
		var repos struct {
			Repositories []struct {
				FullName string `json:"full_name"`
			}
		}
		if err := ghDo("GET", ghAPI+"/installation/repositories?per_page=100", "Bearer "+tok, nil, &repos); err != nil {
			return err
		}
		for _, rp := range repos.Repositories {
			tokMu.Lock()
			repoInst[rp.FullName] = fmt.Sprint(inst.ID)
			tokMu.Unlock()
			var runs struct {
				WorkflowRuns []struct{ ID int64 } `json:"workflow_runs"`
			}
			if err := ghDo("GET", ghAPI+"/repos/"+rp.FullName+"/actions/runs?status=queued&per_page=50", "Bearer "+tok, nil, &runs); err != nil {
				log.Printf("poll %s: %v", rp.FullName, err)
				continue
			}
			for _, run := range runs.WorkflowRuns {
				var jobs struct{ Jobs []ghJob }
				if err := ghDo("GET", fmt.Sprintf("%s/repos/%s/actions/runs/%d/jobs?per_page=100", ghAPI, rp.FullName, run.ID), "Bearer "+tok, nil, &jobs); err == nil {
					for _, j := range jobs.Jobs {
						s.handleJob(rp.FullName, j)
					}
				}
			}
		}
	}
	open, _ := s.queryMaps(`SELECT id, repo FROM jobs WHERE org_id=? AND status!='completed'`, org)
	for _, row := range open {
		repo := row["repo"].(string)
		tok, err := s.repoToken(repo)
		if err != nil {
			continue
		}
		var j ghJob
		if err := ghDo("GET", ghAPI+"/repos/"+repo+"/actions/jobs/"+row["id"].(string), "Bearer "+tok, nil, &j); err == nil {
			s.handleJob(repo, j)
		}
	}
	return nil
}
