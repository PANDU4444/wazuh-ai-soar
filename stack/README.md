# SOAR v2: laptop stack

| Component | Where | Address |
|---|---|---|
| n8n (image in `.env`: `N8N_IMAGE`, Postgres-backed) | Docker, container `soar-n8n` | UI: http://localhost:5678 (or `N8N_PORT` in `.env`) · from the Wazuh VM, once you [let it in](#let-other-machines-reach-n8n): `http://192.168.56.1:5678` |
| PostgreSQL + pgvector (`PG_IMAGE`) | Docker, container `soar-postgres` | `127.0.0.1:5432` (this laptop only) · from n8n: `postgres:5432` |
| Ollama | Native on Windows (tray app, starts at login) | from n8n: `http://host.docker.internal:11434` |

Counters, leases, the [alert buffer](#when-more-alerts-come-than-can-be-handled) and the pipeline's job queue live in Postgres. With workers (see [Capacity tuning](#capacity-tuning)) there is also `soar-redis`, n8n's own execution queue between main and its workers.

Nothing in `docker-compose.yml` or in the workflows carries its own value. The values live in three places:

- `.env`: secrets, images, ports, capacity, schedules and paths. Every setting is documented in `.env.example`.
- `soar2.config`: thresholds, lists, endpoints and timeouts.
- IANA data in `soar2.ip_registry`: what counts as a public IP.

## First start

**Easiest:** start the **SOAR Control Panel** (`control-panel`) and press **Deploy everything** on its page **Deploy**. It does the steps below, makes your n8n account and the API key, and tells you when it needs you.

By hand, from the folder that holds `stack` (any folder on any computer):

```
cd stack
node make-env.js       # secrets, once; picks free ports when 5678 or 5432 is taken
node tune.js           # capacity for THIS machine + any missing setting from .env.example
docker compose up -d
```

Open n8n (the address is in the output of `make-env.js`), create your owner account, then **Settings → n8n API → Create an API key**, and save it as `stack/.n8n-api-key`.

Then set up the pipeline database (can be repeated) and deploy the workflows. The deploy also loads the IANA address registries, and the first one switches the pipeline on:

```
cmd /c "type ..\sql\0*.sql 2>nul | docker exec -i soar-postgres psql -q -v ON_ERROR_STOP=1 -U soar -d soar"      (Windows)
cat ../sql/0*.sql | docker exec -i soar-postgres psql -q -v ON_ERROR_STOP=1 -U soar -d soar                        (Linux, macOS)
node ../workflows/deploy.js
```

Later updates: **SOAR Control Panel → Docker → Update the database**, then **Redeploy the workflows**. It applies the same files and skips the seed file, so nothing you removed comes back.

## Capacity tuning

**The rule:** `N8N_NODE_HEAP_MB + N8N_RUNNERS_HEAP_MB <= 70% of N8N_MEM_LIMIT`.

n8n runs two Node processes in one container: the main process and the task runner that executes Code nodes. Each has its own V8 heap, and neither heap setting counts the 150–300 MiB of non-heap memory each process also needs. If the two heaps together get close to the container limit, the kernel kills the container before V8 cleans up. The restart then looks like a crash with no error. `tune.js` refuses to write values that break this rule.

### Any size: give it the memory, it does the rest

The easiest way is the **SOAR Control Panel → Capacity**: pick a size (quick sizes: small office 4 GB, team 8 GB, company 16 GB, enterprise 32 GB, or "best for this computer"). It shows the plan and what changes, then applies it and restarts only the changed containers, keeping all data. From the command line:

```
node tune.js --budget=8192                 # 8 GiB for the stack
node tune.js --budget=32768 --mode=workers --workers=8 --cpus=16
node tune.js --json --budget=4096          # just the plan, as JSON; nothing changes
docker compose up -d                       # apply; volumes are kept
```

The stack takes one of two shapes, chosen by size (`--mode=auto`, the default), or as you say:

| Shape | When | What runs |
|---|---|---|
| **single** | under 6 GiB | one n8n container runs everything (`EXECUTIONS_MODE=regular`) |
| **workers** | 6 GiB and more | n8n main takes webhooks, schedules and the editor. `N8N_WORKERS` worker containers run the executions, coordinated through Redis (n8n queue mode, `COMPOSE_PROFILES=queue`). This uses every CPU core. |

Plans it produces:

| Memory | Cores | Shape | Runs at once |
|---|---|---|---|
| 2 GiB | 4 | one container, 1 GiB | 6 |
| 4 GiB | 4 | one container, 2 GiB | 8 |
| 8 GiB | 8 | main 1.25 GiB + 3 workers × 1.5 GiB | 33 |
| 16 GiB | 8 | main 1.9 GiB + 4 workers × 2.4 GiB | 80 |
| 32 GiB | 32 | main 3 GiB + 13 workers × 1.6 GiB | 156 |
| 64 GiB | 32 | main 3 GiB + 16 workers × 3 GiB | 432 |

Both shapes have run live on this laptop. With workers, 14.3 GiB / 22 cores gave main 1.7 GiB plus 5 workers of 1.6 GiB, 65 at once. Main only queued the work and the workers ran it, AI triage included.

Every n8n container keeps the 70% rule. The pipeline feed follows the parallel executions: `soar2.stage.max_inflight` for enrich, decide, Slack and Jira. As the reference puts it, the feed must match the concurrency or the slots sit idle. AI triage keeps its own pace on the GPU.

### How `tune.js` sizes the stack

With no `--budget`, it reads this machine: host RAM and CPUs, the Docker VM's memory and CPUs (`docker info`), how much memory the enabled Ollama models need (their size ×1.25), and whether the disk is an SSD.

1. **Budget:**
   - Start from Docker VM memory minus 1 GiB (the VM's kernel and `dockerd`).
   - It is never more than host RAM minus a Windows reserve (20%, at least 4 GiB), minus the local model.
2. **single:** Postgres 25% of the budget, n8n 50%.
   - The main heap gets 45% of n8n's limit and the runner heap 25% (together 70%).
   - Concurrency is the smaller of (memory − 350 MiB) / 100 MiB and 2 × CPUs.
3. **workers:**
   - Redis 4% (its `maxmemory` is 75% of that, with `noeviction`).
   - Postgres 20%, n8n main 12% (1.25–3 GiB). Main takes every alert, so its main heap gets 50% of that, and its runner, which has little to do there, 20%.
   - The rest, less 6% headroom, goes to the workers. Count: one per two cores and at least 1.5 GiB each, up to 16.
   - Each worker uses the 45% / 25% heap split; concurrency is (memory − 350 MiB) / 100 MiB, at most 32.
4. **Postgres details:**
   - `shared_buffers` is 25% of its memory and `effective_cache_size` 70%.
   - `max_connections` covers every n8n process's pool plus two per parallel execution.
   - Disk settings depend on SSD or HDD.

It writes only the block between `# >>> capacity` and `# <<< capacity` in `.env` (plus `REDIS_PASSWORD` once, never printed) and the pipeline feed in the database. Overrides: `--budget=MiB --cpus=N --mode=auto|single|workers --workers=N --host-reserve=MiB --vm-reserve=MiB --ollama=MiB`. Use `--dry-run` or `--json` to preview without writing.

**Data is never at risk:** applying is `docker compose up -d`, which recreates only the containers whose settings changed. Workflows, credentials, incidents and queued jobs live in the volumes `soar_pg`, `soar_n8n` and `soar_redis`, which are kept. Going back from workers to one container stops and removes the worker and Redis containers; their volume stays.

On this laptop on 2026-11-30 (31.4 GiB host, 15.3 GiB Docker VM, 8.4 GiB of local models) it produced:

- **n8n:** limit 7296 MiB, heaps 3264 + 1792 MiB (69%), concurrency 44.
- **Postgres:** 3648 MiB, `shared_buffers` 912 MB.

### What each setting controls

| Setting (`.env`) | Applies to | Caps | Raise it when |
|---|---|---|---|
| `N8N_MEM_LIMIT` / `PG_MEM_LIMIT` | `mem_limit` | the container's total memory, enforced by the kernel | never above the budget; this is the hard ceiling |
| `N8N_NODE_HEAP_MB` | `NODE_OPTIONS --max-old-space-size` | the main process heap (webhooks, workflow engine) | heap-limit crashes in the logs; the queue grows |
| `N8N_RUNNERS_HEAP_MB` | `N8N_RUNNERS_MAX_OLD_SPACE_SIZE` | the task-runner heap, where Code nodes run | "Node execution failed" or the runner disconnects mid-run |
| `N8N_CONCURRENCY` | `N8N_CONCURRENCY_PRODUCTION_LIMIT` | parallel production executions (more wait in a queue) | CPU is low and webhook executions queue up |
| `N8N_DB_POOL_SIZE` | `DB_POSTGRESDB_POOL_SIZE` | n8n's own database connections | n8n logs connection-pool timeouts |
| `PG_MAX_CONNECTIONS` | `postgres -c max_connections` | all database connections | "too many connections" |
| `PG_SHARED_BUFFERS`, `PG_WORK_MEM`, ... | `postgres -c ...` | Postgres caches and per-query memory | slow queries with plenty of free memory |
| `N8N_EXECUTIONS_MAX_COUNT` / `_MAX_AGE_HOURS` | execution pruning | how many execution rows are kept | lower them if the n8n database or UI gets slow |
| `SOAR_SWEEP_SECONDS` | dispatcher schedule (redeploy) | how often due jobs are picked up without a kick | lower for snappier retries; higher for less polling |
| `soar2.stage.batch_size` / `max_inflight` | database | how many jobs one run claims per stage (the feed rate) | a stage's queue keeps growing (`soar2.queue_status`) |

### When more alerts come than can be handled

Nothing to do, and nothing gets lost. Every alert is stored in the database first (table `soar2.buffer`), and the pipeline gets them from there in batches of 200, one batch at a time, critical ones first. A flood makes the line longer; the load on the pipeline stays the same. How it is built: [the alert buffer](../workflows/README.md#the-alert-buffer).

Measured on this laptop. "Lost" is 0 in every row, and n8n did not crash once:

| Memory for the stack | What came | Stored | All in the pipeline |
|---|---|---|---|
| 8 GiB, 3 workers | 9,000 alerts, each in a request of its own, from 100 senders at once | 44 a second | 2 s after the last one |
| 8 GiB, 3 workers | 9,000 alerts, 200 in each request | after 2.5 s | after 57 s |
| 8 GiB, 3 workers | 50,000 alerts, 250 in each request, n8n restarted in the middle | after 60 s | after 5 min 41 s |
| 4 GiB, one container | 2,000 alerts, each in a request of its own, from 100 senders at once | 18 a second | 2 s after the last one |
| 2 GiB, one container | 2,000 alerts, each in a request of its own, from 100 senders at once | 11 a second | 3 s after the last one |
| 2 GiB, one container | 9,000 alerts, 200 in each request | after 10 s | after 51 s |

"In the pipeline" means: every alert has its incident. Looking up addresses, scoring, Slack and Jira follow at their own pace, the important ones first; in a storm the pipeline posts one notice instead of hundreds.

- **One alert per request is the slow way in.** n8n itself takes 10 to 45 such requests a second on this laptop, depending on the memory it has. The script on the Wazuh manager therefore puts alerts that come fast into one request, see [`wazuh/README.md`](wazuh/README.md).
- **Watch it:** Control Panel, page **Wazuh**, card *Alert buffer*. It also has the batch size and a pause. Or `SELECT soar2.buffer_status();`.
- **Try it:** `node ../tests/flood.js --alerts=9000 --threads=100`. It counts every alert, keeps away from your Slack, Jira and incidents, and removes its data.

| Setting | Where | Standard |
|---|---|---|
| alerts per batch | Control Panel → Wazuh, or `soar2.stage.batch_size` of `buffer` | 200 |
| size of a batch at most | `soar2.config`: `buffer_batch_kb` | 1024 |
| how long handled alerts are kept for a look | `buffer_keep_days`, `buffer_keep_max` | 7 days, 200,000 |
| largest request a sender may make | `.env`: `N8N_PAYLOAD_SIZE_MAX_MB` | 16 |
| files somebody may send to a form or webhook | `.env`: `N8N_UPLOAD_SIZE_MAX_MB` | 0: none, see [Security](#security) |

### Symptoms and fixes

The quickest way is the **Health** and **Troubleshoot** pages of the SOAR Control Panel, or `python ..\control-panel\soar_control_panel.py --health`: they name the cause and the fix for these and many more.

| Symptom | Cause | Fix |
|---|---|---|
| A container restarts while the other stays up | out-of-memory kill: the heaps don't fit inside `mem_limit` | `node tune.js --audit`, then `node tune.js` and `docker compose up -d` |
| 403 at the webhook | wrong or missing `X-Wazuh-Secret` | `../stack/wazuh/README.md` |
| No Jira tickets, although the Jira account works | the space (project) key or the issue type is not set, so Jira is a dry run | Control Panel → Jira → *Save and check* |
| Jira or Slack calls fail with "Bad request" or "Authorization failed" | n8n's nodes hide the reason | Control Panel → Troubleshoot → *Test a connection*: it shows the service's own words |
| The Wazuh machine gets no answer at all, but this computer does | n8n answers only this computer, or the firewall is in the way | [Let other machines reach n8n](#let-other-machines-reach-n8n) |
| 404 at the webhook | the Path of the node "Alerts from Wazuh" is not the one in Wazuh's `hook_url`, or the workflow *Alert Buffer* is off | copy the node's Production URL into `hook_url`, or switch the workflow on |
| Alerts arrive late | more come than the pipeline handles at the moment, the buffer is paused, or the pipeline is off. They wait in the database, none is lost | Control Panel → Wazuh → *Alert buffer* says which it is |
| Jobs pile up in one stage | the feed rate is below the incoming rate | raise that stage's `batch_size` or `max_inflight` in `soar2.stage` |
| Nothing is ever "public" (no threat-intel lookups, no blocks) | the IANA registry is empty: `soar2.ip_class` returns `"registry": "missing"` | `node ..\workflows\registry-load.js` |
| AI verdicts fall behind | the local model is slower than the incident rate | `ai_triage_scope = worthy`, or a faster model in `soar2.ai_model` |

### Commands

```powershell
node tune.js --audit                    # limits vs .env, usage, restarts, OOM kills
docker stats --no-stream                # live memory and CPU
docker inspect --format "{{.Name}} RestartCount={{.RestartCount}} OOMKilled={{.State.OOMKilled}}" soar-n8n soar-postgres
docker compose config --quiet           # validate the YAML + .env before applying
docker compose up -d                    # apply: recreates only containers whose settings changed
```

To recreate a single service, use `docker compose up -d n8n`. Volumes, workflows and credentials are kept. Never run `down -v`: it deletes the volumes.

**Tune in this order:**

1. `tune.js`, so the heap rule holds.
2. `--audit` under load.
3. `soar2.stage` feed rates, watching `soar2.queue_status`.
4. Concurrency, only if the feed can saturate it.

## Security

What is open, what protects it, and what is yours to decide. The whole project was reviewed on 2026-12-03: [what was found and fixed](../../SOAR_v2_Redesign_Plan.md#912-security-review-2026-12-03).

### Who reaches what

| What | Who reaches it | What it asks for |
|---|---|---|
| n8n's editor and its API (port 5678) | this computer, and other machines once you [let them in](#let-other-machines-reach-n8n) | your n8n account, or the API key. Over plain `http`, signing in works on this computer only |
| Where alerts arrive (*Alerts from Wazuh*, *Wazuh alerts*), the API for verdicts, the API for reports | the same | the secret in the header `X-Wazuh-Secret` |
| The verdict form | the same | no sign-in. It takes a verdict only through the link in the Slack message or Jira ticket of that incident; the link carries a code that fits this incident alone |
| The report form | the same | no sign-in. Its address is random, at most 10 reports can wait, and the report goes to your Slack channel, not to the person who asked |
| PostgreSQL (port 5432) | this computer (`PG_BIND`) | the passwords in `.env` |
| Redis and the workers | only the containers | the password in `.env` |
| Ollama (port 11434) | this computer | nothing at all, so leave it like that: no `OLLAMA_HOST=0.0.0.0` |

### Let other machines reach n8n

A new installation answers this computer only (`N8N_BIND=127.0.0.1`). Wazuh on another machine or in a VM needs more:

1. **Create your account in n8n first.** Until there is one, whoever opens n8n first owns it, with everything in it.
2. Control Panel → **Wazuh** → **Let other machines reach n8n**. By hand: `N8N_BIND=0.0.0.0` in `.env`, then `docker compose up -d`.
3. **Let the firewall admit the Wazuh manager and nobody else.** On Windows, in an administrator PowerShell:

```powershell
New-NetFirewallRule -DisplayName "SOAR n8n from Wazuh" -Direction Inbound -Protocol TCP -LocalPort 5678 -RemoteAddress <address of the Wazuh manager> -Action Allow
```

If there is a rule for the port already, this shows it, and how much it lets in:

```powershell
Get-NetFirewallPortFilter | Where-Object LocalPort -eq 5678 | Get-NetFirewallRule | ForEach-Object { $_.DisplayName + ": " + ($_ | Get-NetFirewallAddressFilter).RemoteAddress }
```

```powershell
Set-NetFirewallRule -DisplayName "<its name>" -RemoteAddress <address of the Wazuh manager>
```

**On Linux**, Docker opens the port past the firewall, so a `ufw` rule keeps nobody out ([Docker's guide](https://docs.docker.com/engine/network/packet-filtering-firewalls/)). Docker's own chain `DOCKER-USER` does. Find the network card the Wazuh manager talks to (`ip route get <address of the Wazuh manager>` names it after `dev`), then:

```sh
sudo iptables -I DOCKER-USER -i <that card> -p tcp -m conntrack --ctorigdstport 5678 ! -s <address of the Wazuh manager> -j DROP
```

Use n8n's port from `.env` if it is not 5678. For more than one machine, give their network instead of one address (for example `192.168.56.0/24`). The rule closes the port on that card only: if this computer is in other networks too (Wi-Fi beside the network of the VM, say), add the line once more for each of their cards (`ip -br addr` lists them; `docker0`, `br-…` and `veth…` are Docker's own). The rules last until the computer restarts; `sudo apt install iptables-persistent` offers to keep them (later: `sudo netfilter-persistent save`). With Docker's experimental nftables setting there is no `DOCKER-USER`; the guide has the rule for that case.

Analysts who open verdict links on other computers need the port as well: add their addresses. n8n's own option *IP(s) Allowlist* (a redeploy keeps it) can tell machines apart on Linux only. With Docker Desktop on Windows and macOS, every caller seems to come from Docker's own address.

### A password for the forms, a secret of its own for a script

- **Forms:** open the node *Feedback form* or *Report form*, set *Authentication* to *Basic Auth*, and pick a credential with a name and a password. Everybody who opens the page has to enter them. Do this if people you do not know can reach the port.
- **APIs:** one secret, the credential *SOAR webhook auth*, opens four doors: the two addresses for alerts, the API for verdicts and the API for reports. Whoever has it can invent alerts, judge incidents and order reports. They cannot block an address, because that takes a person's approval in Slack, and they cannot read your incidents. If a script needs only one of these doors, make a second *Header Auth* credential and pick it in the node *Feedback API* or *Run Report Now*.

A redeploy keeps these choices.

### The files with the passwords

`.env` and `.n8n-api-key` hold every password of the installation. They are written so that only you, the system and the administrators of the computer can read them. Files from before 2026-12-03, and copies in another place, can be open to other accounts of the computer: the Health page says so and has the button **Only for me**. Both files are left out of git.

### Verdict links in the wrong hands

This makes every verdict link that was ever sent invalid:

```
docker exec soar-postgres psql -U soar -d soar -c "DELETE FROM soar2.state WHERE key = 'feedback:key'"
```

Then press **Update the database** on the page **Docker** (by hand: apply the SQL files as in [First start](#first-start)). Messages and tickets get new links when they are written or updated the next time.

### What leaves this computer

- **The AI** runs here. No alert goes to a cloud model.
- **Slack and Jira** get the messages and tickets you see there.
- **Threat-intel services** you have a key for are asked about public IP addresses, file hashes, domain names and web addresses. A web address goes out without login, `?…` and `#…`, because passwords and tokens can stand there. Nothing is asked about names of your own network: enter your own domains on the page **Networks**, for example `mycompany.com`.
- **CISA and FIRST** are asked about CVE numbers.

### Between Wazuh and the SOAR

Alerts and the secret travel over plain `http`. Between a VM and the computer it runs on, that is fine. Across a real network, put a proxy with `https` in front of n8n and enter its address as `hook_url` in Wazuh and as `WEBHOOK_URL` here. `custom-soar` checks the certificate. It also follows no redirects, so that alerts and secret go to the address you entered and nowhere else: enter the final address, not one that forwards.

The Wazuh API and the Wazuh Indexer use certificates they made themselves, and the pipeline accepts any certificate from them. Keep this computer and Wazuh in a network you trust, or connect them with a VPN.

### The containers

n8n runs without any of root's special rights, no container can gain rights while it runs, and n8n takes no files from anybody (`N8N_UPLOAD_SIZE_MAX_MB=0`): the forms have no sign-in, and n8n would accept 200 MB from each visitor and, with workers, keep them for good. An installation from before gets all this with `docker compose up -d`. That takes about a minute, and the alerts of that minute wait on the Wazuh manager.

If you have other workflows in the same n8n that take files, set `N8N_UPLOAD_SIZE_MAX_MB` to what they need and give the two forms a password.

## n8n credentials (in the n8n UI)

`SOAR Postgres` and `SOAR webhook auth` are created by the deploy. The "(set me)" placeholders are explained in `../workflows/README.md`.

## Ollama (Windows)

The setup on this laptop:

- Ollama is installed with winget. Its tray app starts at login.
- The user environment variable `OLLAMA_IGPU_ENABLE=1` puts the models on the Arc iGPU through Vulkan. Ollama skips integrated GPUs by default.
- Ollama listens on localhost only; Docker Desktop forwards `host.docker.internal` to it.

To restart Ollama from a script, launch the tray app through Explorer: `explorer.exe "$env:LOCALAPPDATA\Programs\Ollama\ollama app.exe"`.

## Day to day

| Task | Command |
|---|---|
| Stop / start | `docker compose stop` · `docker compose start` |
| Logs | `docker compose logs -f n8n` |
| SQL shell | `docker exec -it soar-postgres psql -U soar -d soar` |
| Is everything working? | `python ..\control-panel\soar_control_panel.py --health` (exit code 0 fine, 1 look, 2 broken; `--json` for other tools) |
| Queue health | `docker exec soar-postgres psql -U soar -d soar -c "select * from soar2.queue_status"` |
| Would a flood lose anything? | `node ..\tests\flood.js` |
| Refresh the IP registry now | `node ..\workflows\registry-load.js` |
| Backup | `docker exec soar-postgres pg_dumpall -U postgres > backup.sql` |

`docker compose down` keeps the data volumes. `docker compose down -v` deletes them, and with them all workflows, credentials and SOAR data.
