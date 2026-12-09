# boxci

Your own GitHub Actions runners and deploys on boxes you own — one binary, a dashboard, and an MCP server so your agents can run it. Nothing leaves your machines.

## Run it

```bash
go build -o boxci .
./boxci server --url https://ci.example.com     # prints an admin token once
```

Open the URL, log in with the admin token, then:

1. **GitHub** tab → *Create GitHub App* → install it on your repos.
   Box not reachable from GitHub? Start with `--poll 20s` instead of webhooks.
2. **Pools** → create a pool, e.g. label `boxci-linux`. In workflows: `runs-on: [self-hosted, boxci-linux]`.
   Each queued job gets a fresh JIT, ephemeral Docker runner (needs Docker on the box).
3. **Secrets** → set secrets, generate SSH keys (add the public key to the target's `authorized_keys`).
4. **Targets** → `local` or `user@host[:port]` + SSH key. Mark prod as *protected* (runs need dashboard approval).
5. **Tasks** → script + target + secret names. Run from the dashboard, MCP, or a workflow:

```yaml
- uses: mmedhat1910/boxci/deploy@main        # deploy/action.yml in this repo
  with: { task: deploy-web, url: ${{ vars.BOXCI_URL }}, token: ${{ secrets.BOXCI_TOKEN }} }
```

## Pieces

| | |
|---|---|
| `boxci server` | control plane: REST API, dashboard, GitHub webhook/poller, SQLite. Runs a built-in local agent unless `--no-agent`. |
| `boxci agent --server URL --token T` | host agent for another box. Connects **outbound** (long-poll), runs runners and tasks. Create an `agent` token in *Tokens*. |
| `mcp/` | FastMCP server (Python), a thin client of the REST API. |
| `deploy/action.yml` | composite action that runs a task and waits for it. |

## MCP

```bash
cd mcp && BOXCI_URL=http://localhost:8080 BOXCI_TOKEN=bxc_... uvx --from . boxci-mcp            # stdio
```

Tools: `list_pools`, `scale_pool`, `list_jobs`, `get_job`, `list_tasks`, `run_task`, `get_task_logs`, `list_secrets`, `set_secret`, `get_metrics`.
Token scopes: `read` (default) < `operate` (run tasks, scale) < `admin` (config, secrets). Protected targets always need a human click in the dashboard; bearer tokens can never approve. Task logs are returned wrapped as untrusted content.

## Security model

- Secrets and SSH private keys are AES-256-GCM encrypted in the DB; the master key lives in `--master-key` (default `~/.config/boxci/master.key`), outside the data dir. `KeyProvider` is the seam for KMS later.
- Write-only: no API returns a secret value or private key. Values are injected only into the task process, redacted (`***`) from logs, and every use is written to the audit log.
- API tokens are stored as SHA-256 hashes. These are boxci deploy secrets, not a mirror of GitHub Actions secrets.

## Cloud-ready choices (no cloud in v1)

Agent ↔ control plane over HTTP even on one box · `org_id` on every table · TEXT ids/timestamps (Postgres-portable schema) · dashboard and MCP use only the REST API · no telemetry.

## Not in this version

- Cache server: runners only get a per-repo host dir at `/opt/boxci-cache` (`$BOXCI_CACHE`); the `actions/cache` protocol isn't implemented. Jobs from fork PRs in the same repo share it, so don't run untrusted forks on boxci pools.
- MCP over HTTP: stdio only for now (HTTP needs its own auth first).
- Built-in tunnel (use `--poll`), VM isolation, multi-host scheduling beyond "any agent claims work", rollbacks, GPU pools.
- If an agent dies mid-run, its work is marked lost on server restart (built-in agent only).
