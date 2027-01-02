package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Agent runs on each box and connects OUTBOUND to the control plane, so the
// control plane can live anywhere (same box today, cloud later).
type Agent struct {
	Server, Token, CacheDir string
	TmpDir                  string // per-run scratch space, may hold keys; "" = system default
	Capacity                int
}

func (a *Agent) call(method, path string, body any, out any) (int, error) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, a.Server+path, rd)
	req.Header.Set("Authorization", "Bearer "+a.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 40 * time.Second}).Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if out != nil && resp.StatusCode == 200 {
		return resp.StatusCode, json.NewDecoder(resp.Body).Decode(out)
	}
	return resp.StatusCode, nil
}

func (a *Agent) Run() {
	os.MkdirAll(a.CacheDir, 0o755)
	slots := make(chan struct{}, a.Capacity)
	log.Printf("agent: connected to %s (capacity %d)", a.Server, a.Capacity)
	for {
		slots <- struct{}{}
		var item WorkItem
		code, err := a.call("GET", "/api/agent/next", nil, &item)
		if err != nil || code != 200 {
			<-slots
			if err != nil || code != 204 {
				log.Printf("agent: poll failed (code %d): %v", code, err)
				time.Sleep(5 * time.Second)
			}
			continue
		}
		go func() {
			defer func() { <-slots }()
			if item.Kind == "runner" {
				a.runRunner(item)
			} else {
				a.runTask(item)
			}
		}()
	}
}

func (a *Agent) runRunner(it WorkItem) {
	// One cache dir per repo, so a job in one repo can't poison another repo's cache.
	cache := filepath.Join(a.CacheDir, safeName(it.Repo))
	os.MkdirAll(cache, 0o755)
	args := []string{"run", "--rm", "--name", "boxci-runner-" + it.ID, "--label", "boxci=runner",
		"-v", cache + ":/opt/boxci-cache", "-e", "BOXCI_CACHE=/opt/boxci-cache"}
	if it.CPUs != "" {
		args = append(args, "--cpus", it.CPUs)
	}
	if it.Memory != "" {
		args = append(args, "--memory", it.Memory)
	}
	args = append(args, it.Image, "./run.sh", "--jitconfig", it.JITConfig)
	log.Printf("agent: starting ephemeral runner %s (%s)", it.ID, it.Image)
	out, err := exec.Command("docker", args...).CombinedOutput()
	if err != nil {
		log.Printf("agent: runner %s exited: %v\n%s", it.ID, err, tail(string(out), 2000))
	}
	a.call("POST", "/api/agent/work/"+it.ID+"/done", nil, nil)
}

func safeName(s string) string {
	s = strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.' {
			return r
		}
		return '_'
	}, s)
	if s == "" || s == "." || s == ".." {
		return "_unknown"
	}
	return s
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// taskGroups holds the process groups of running tasks. They are outside our own
// group, so Ctrl+C or a service stop has to end them explicitly.
var taskGroups sync.Map

func killTasks() {
	taskGroups.Range(func(pid, _ any) bool {
		syscall.Kill(-pid.(int), syscall.SIGKILL)
		return true
	})
}

func (a *Agent) runTask(it WorkItem) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	defer cancel()
	var cmd *exec.Cmd
	tmp, err := os.MkdirTemp(a.TmpDir, "boxci-run-*") // 0700
	if err != nil {
		a.finish(it.RunID, "boxci: "+err.Error()+"\n", 1)
		return
	}
	defer os.RemoveAll(tmp)
	for name, content := range it.Files {
		if err := os.WriteFile(filepath.Join(tmp, safeName(name)), []byte(content), 0o600); err != nil {
			a.finish(it.RunID, "boxci: "+err.Error()+"\n", 1)
			return
		}
	}
	if it.Host == "local" {
		cmd = exec.CommandContext(ctx, "bash", "-c", it.Script)
		cmd.Env = append(os.Environ(), "BOXCI_TMP="+tmp, "BOXCI_WORK="+a.CacheDir)
		for k, v := range it.Env {
			cmd.Env = append(cmd.Env, k+"="+v)
		}
	} else {
		keyFile, err := os.CreateTemp("", "boxci-key-*")
		if err != nil {
			a.finish(it.RunID, "boxci: "+err.Error()+"\n", 1)
			return
		}
		defer os.Remove(keyFile.Name())
		keyFile.Chmod(0o600)
		keyFile.WriteString(it.SSHKey)
		keyFile.Close()
		host, port, _ := strings.Cut(it.Host, ":")
		if port == "" {
			port = "22"
		}
		var stdin strings.Builder
		for k, v := range it.Env {
			fmt.Fprintf(&stdin, "export %s=%s\n", k, shellQuote(v))
		}
		stdin.WriteString(it.Script)
		cmd = exec.CommandContext(ctx, "ssh", "-i", keyFile.Name(), "-p", port, "-o", "BatchMode=yes",
			"-o", "StrictHostKeyChecking=accept-new", "-o", "IdentitiesOnly=yes", host, "bash -s")
		cmd.Stdin = strings.NewReader(stdin.String())
	}

	// On timeout stop everything the script started, not just the shell.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 10 * time.Second

	// Redact secret values (longest first) from everything we send back.
	var secrets []string
	for _, v := range it.Env {
		if len(v) >= 3 {
			secrets = append(secrets, v)
		}
	}
	sort.Slice(secrets, func(i, j int) bool { return len(secrets[i]) > len(secrets[j]) })
	redact := func(s string) string {
		for _, v := range secrets {
			s = strings.ReplaceAll(s, v, "***")
		}
		return s
	}

	pr, pw := io.Pipe()
	cmd.Stdout, cmd.Stderr = pw, pw
	var mu sync.Mutex
	var buf strings.Builder
	done := make(chan struct{})
	go func() {
		sc := bufio.NewScanner(pr)
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		for sc.Scan() {
			mu.Lock()
			buf.WriteString(redact(sc.Text()) + "\n")
			mu.Unlock()
		}
		close(done)
	}()
	flush := func() {
		mu.Lock()
		chunk := buf.String()
		buf.Reset()
		mu.Unlock()
		if chunk != "" {
			a.call("POST", "/api/agent/runs/"+it.RunID+"/log", map[string]string{"chunk": chunk}, nil)
		}
	}
	ticker := time.NewTicker(time.Second)
	go func() {
		for {
			select {
			case <-ticker.C:
				flush()
			case <-done:
				return
			}
		}
	}()

	exit := 0
	if err := cmd.Start(); err != nil {
		pw.Close()
		<-done
		ticker.Stop()
		a.finish(it.RunID, "boxci: "+err.Error()+"\n", 127)
		return
	}
	taskGroups.Store(cmd.Process.Pid, true)
	err = cmd.Wait()
	taskGroups.Delete(cmd.Process.Pid)
	pw.Close()
	<-done
	ticker.Stop()
	if errors.Is(err, exec.ErrWaitDelay) { // the script itself succeeded
		err = nil
		mu.Lock()
		buf.WriteString("boxci: a background process is still running; its later output is not shown\n")
		mu.Unlock()
	}
	if err != nil {
		exit = 1
		if ee, ok := err.(*exec.ExitError); ok && ee.ExitCode() > 0 {
			exit = ee.ExitCode()
		}
		if ctx.Err() != nil {
			mu.Lock()
			buf.WriteString("boxci: task timed out after 1h\n")
			mu.Unlock()
		}
	}
	flush()
	result, _ := os.ReadFile(filepath.Join(tmp, "result")) // what a build produced
	a.call("POST", "/api/agent/runs/"+it.RunID+"/finish", map[string]any{"exit_code": exit, "result": string(result)}, nil)
}

func (a *Agent) finish(runID, msg string, code int) {
	if msg != "" {
		a.call("POST", "/api/agent/runs/"+runID+"/log", map[string]string{"chunk": msg}, nil)
	}
	a.call("POST", "/api/agent/runs/"+runID+"/finish", map[string]int{"exit_code": code}, nil)
}

func tail(s string, n int) string {
	if len(s) > n {
		return s[len(s)-n:]
	}
	return s
}
