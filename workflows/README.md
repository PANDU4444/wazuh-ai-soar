# SOAR v2 workflows

There are four n8n workflows, all built from code. Don't edit their nodes in the n8n UI, because the next deploy overwrites them. The exception is everything you fill in, which lives in the workflow itself and survives a redeploy: credentials, the webhook and form paths, the Slack channel, the Jira space (project) and issue type, the Wazuh manager address, and the times of the automatic reports. See [First-time setup](#first-time-setup); the same steps are on the **⚙ START HERE** note in the workflow.

| Workflow | Contains |
|---|---|
| **Wazuh SOAR Pipeline · Alert Buffer** | Takes every alert from Wazuh, stores it in the database, and hands the alerts to the pipeline in batches. See [The alert buffer](#the-alert-buffer) |
| **Wazuh SOAR Pipeline** | ① Ingest and housekeeping · ② Dispatch · ③ Decide · ④ Slack · ⑤ Jira · ⑥ Threat intel & scoring · ⑦ Containment · ⑧ Connection check · analyst feedback (form and API) |
| **Wazuh SOAR Pipeline · AI** | AI triage on the local Ollama model, with the LLM gateway inline · model health check every 2 min |
| **SOAR - 24h SOC Report Engine** | ① Ask (schedules, form, API, Slack) · ② Claim · ③ Collect & chunk · ④ Read · ⑤ Write · ⑥ Slack. See [SOC reports](#soc-reports) |

Every installation has workflow IDs of its own. `deploy.js` finds the workflows by the IDs the pipeline database remembers, else by their names, and creates them when there are none. A different workflow of yours with the same name is saved to `../backup/` before it is replaced.

| Path | What it is |
|---|---|
| `lib/*.lib.js` | All workflow logic as plain JavaScript with no I/O: `normalize`, `ti`, `ipreg`, `score`, `decide`, `render`, `sync`, `check`, `gateway`, `triage`, and for the reports `period`, `chunk`, `report`, `reportview`, `docx`. Every Code node ends with `whole`: it takes half an emoji (a text shortened in the middle of one) and the character NUL out of the result, because the database would refuse the whole step |
| `deploy.js`, `buffer.workflow.js`, `report.workflow.js` | Builds the workflows from the libs, then creates, updates and publishes them through the n8n API |
| `export/buffer.json`, `core.json`, `ai.json`, `report.json` | The workflows exactly as deployed (written by every deploy) |
| `../sql/` | Schema, functions and config migrations (`001`–`016`), plus SQL tests in `../sql/tests/` |
| `../tests/` | `run-libs.js` (the logic run against real SQL output), `e2e.js` (the fixtures sent through the live workflows), `burst.js` (330 alerts of one attack: are they one incident and one page?), `flood.js` (thousands of alerts at once: is every one there?), `live.js` (what those three share), `connections.js` (the Jira section and the connection checks inside n8n, against a mock Jira, Slack and Wazuh), `health-test.py` (the Control Panel's diagnosis with simulated failures), `panel-test.py` (its window and buttons against a made-up installation), `chunk-test.js` (the chunker against the Python script), `report-test.js` (the report's logic), `report-live.js` (a real report through the live workflow, only recorded) and `ai-eval.js` (model comparison) |

## The alert buffer

Wazuh does not talk to the pipeline itself. It sends every alert to a small workflow of its own:

| Part | Nodes | What it does |
|---|---|---|
| Take | `Alerts from Wazuh → Store alert → Answer Wazuh` | Stores what arrives in `soar2.buffer`, as it is, one alert or an array of them. Only then it answers `200`. If storing fails, the sender gets an error and sends it again, so nothing is accepted that is not kept |
| Hand over | `Next batch → Anything waiting? → Send batch → Note the result → More waiting?` | Posts up to 200 alerts to **Wazuh alerts** in the main workflow, waits until they are in the pipeline, notes what became of each one, and takes the next batch |

There is never more than one batch on its way. Storing an alert starts the handing over when nobody is at it, so a single alert is in the pipeline within a second; a sweep every 15 seconds makes sure of it. Critical alerts go first.

**Why a workflow of its own?** n8n puts a copy of the whole workflow into every execution. The main workflow has 110 nodes and 1.3 MB, and it used to run once per alert: a dozen alerts a second used up n8n's memory within seconds, it crashed, and the alerts it was holding were gone. The buffer has 7.5 KB, so taking an alert costs next to nothing, and the main workflow runs once for 200 alerts.

| When | What happens |
|---|---|
| The pipeline is off, restarts or is too slow | The alerts wait. It is tried again after 2 seconds, then less and less often, at least once a minute |
| A message is no alert | It is set aside with the reason, the others go on |
| One alert breaks the pipeline | The batches get smaller until it is found. It steps behind the others and is tried again on its own, after 1, 2, 5 and 10 minutes. If the others got through meanwhile, it is set aside with the reason. If not, it is the pipeline that has a problem, and the alert is tried every 30 minutes for a day |
| The same request arrives twice, because the sender got no answer | With the header `X-Soar-Batch` (the script on the Wazuh manager sends it) it is stored once |
| The sender goes away in the middle of a batch | Every alert has a number. What is in the pipeline already is noted, not processed a second time |

Alerts that were set aside raise a problem on the Health page and stay until somebody has looked at them. Handled ones are kept for 7 days.

```sql
SELECT soar2.buffer_status();                                                -- how many wait, how far behind, what went wrong
SELECT id, received_at, error, alert FROM soar2.buffer WHERE result = 'failed';   -- set aside
SELECT soar2.buffer_retry();                                                 -- try those again
UPDATE soar2.stage SET enabled = false WHERE stage = 'buffer';               -- pause: alerts are stored and wait
UPDATE soar2.stage SET batch_size = 500 WHERE stage = 'buffer';              -- alerts per batch, 25 to 500
```

The Control Panel has all of it on the page **Wazuh**. What was measured: [stack guide](../stack/README.md#when-more-alerts-come-than-can-be-handled).

## The main workflow, section by section

The alert buffer posts its batches to `Wazuh alerts`. `Wazuh alerts → Normalize → Ingest` writes alerts and queues jobs. `Kick / Sweep every 15 s → Dispatch → Has work? → Load job context → Route by stage` claims the due jobs and sends each one to its section.

| Section | Nodes | Run when |
|---|---|---|
| ③ Decide & route | `Decide & route → Save decision` | an incident was scored or changed |
| ④ Slack | `Plan Slack messages → Slack op →` *post message* / *reply in thread* / *update message* `→ Check Slack response → Save Slack result`, then `Finish Slack sync` | an incident has timeline events to post |
| ⑤ Jira | `Plan Jira sync → Jira op →` *create issue* (its key is saved first; after the first ticket also `→ Jira: get issue → Learn Jira settings`) / *update issue* / *set priority* / *add comment* / *look up status → Pick done transition → close issue*, `→ Check Jira response → Save Jira result`, then `Finish Jira sync`. All Jira nodes are n8n's **Jira Software** node | the ticket must be created, updated, commented or closed |
| IP registry | `Registry sources → IANA registry → Parse registry → Save registry` | every `SOAR_IP_REGISTRY_DAYS` days (the deploy loads it too) |
| ⑥ Threat intel & scoring | `Plan TI lookups → TI provider →` *AbuseIPDB* / *AlienVault OTX* / *MaxMind GeoIP* / *ThreatFox* / *URLhaus* / *CISA KEV* / *FIRST EPSS* `→ Read TI results → Save TI results`, then `Reload context → Score & route → Save score` | a new or changed incident needs a risk score |
| ⑦ Containment | `Plan containment → Save proposal → Approval needed? → Slack: approve block? → Approved? → Wazuh: get token → Wazuh: block IP → Record block result` (when denied or timed out: `Record decision`) `→ Save block result` | a BLOCK-band incident has a blockable public source IP |
| ⑧ Connection check | `Plan connection check → Which connection? →` *Jira: newest ticket → Plan Jira questions → Jira: ask the site → Read Jira answers* / *Slack: ask → Read Slack answers* / *Wazuh: ask → Read Wazuh answer* `→ Save check result` | you press a test in the Control Panel, a call failed, or `health_check_minutes` have passed. See [Health](#health-the-pipeline-checks-itself) |

n8n runs sibling branches from top to bottom, so the canvas position is the run order:

- **Sections run in order of urgency.** A slow threat-intel lookup never delays a page, and containment goes last because its Slack approval pauses the run.
- **Each section's lowest branch is the "finish" step.** It runs after every call in that section and commits the job through `soar2.apply()`.

**Failure handling:**

- A failed Slack or Jira call hands back only its own job, through `soar2.fail`, which retries with backoff and marks the job dead after 5 attempts.
- The same failure starts a connection check, which asks the service why (at most every 5 minutes). When the service works again, the jobs that waited or were given up are sent by themselves.
- That job's finish step is then skipped (`require_running`), so its cursor doesn't move and nothing is lost.
- Threat-intel failures are cached for 10 minutes as `error` and never block scoring.

**Dry run:** a section that is not set up yet makes no calls. Slack waits for a channel, Jira for a space (project), containment for a Wazuh manager address. Its plan is written to the incident timeline instead, as `case_dry_run`, `notify_dry_run` or `block_proposed (dry run)`, with a `why` that says what to set up. Nothing is held back for later, so setting a section up never floods you with old alerts. Open incidents that missed their ticket get it with their next change, or all at once with a button on the Jira page of the Control Panel (`soar2.ticket_catch_up`). `soar2.stage.dry_run` forces a dry run even when everything is set up; `e2e.js` and `burst.js` use it for their runs, so tests never reach your Slack or Jira.

## First-time setup

**Easiest: the SOAR Control Panel.** Double-click `control-panel/Start SOAR Control Panel.bat`. It is one window for every setting below and more (networks, AI, pipeline tuning, Docker and `.env`), with tests and a live checklist. See `../control-panel/README.md`.

By hand: everything you fill in lives in the workflow. Nothing goes into the database by hand. The **⚙ START HERE** note at the top of the canvas lists the same steps, and each node you need to touch says so under its name.

**1. Credentials** (open a node and click ✏ next to its credential, or **Overview → Credentials**):

| Credential | n8n type | Used by | What to paste |
|---|---|---|---|
| SOAR webhook auth | Header auth | Alerts from Wazuh, Wazuh alerts, Feedback API, Run Report Now | The secret Wazuh sends in `X-Wazuh-Secret`. Use the same value in Wazuh's `ossec.conf` and in `WAZUH_WEBHOOK_SECRET` in `stack/.env`, which the tests use |
| Slack bot token (set me) | Slack API | the Slack nodes | Bot User OAuth Token `xoxb-…`, bot scope `chat:write`. Also `channels:read` to pick the channel from a list, `files:write` for the Word file of a report, and `channels:history` (private channel: `groups:history`) so that people can ask for reports in Slack |
| Jira Cloud (set me) | Jira SW Cloud API | the Jira nodes | Account e-mail, API token and **your site URL** (`https://<site>.atlassian.net`) |
| Wazuh API (set me) | Basic auth | Wazuh: get token | Wazuh API user + password (only for blocking) |
| AbuseIPDB (set me) | Header auth | AbuseIPDB | Header `Key` = API key |
| AlienVault (set me) | AlienVault API | AlienVault OTX | Your OTX key |
| MaxMind GeoLite (set me) | Basic auth | MaxMind GeoIP | Account ID + license key |
| abuse.ch (set me) | Header auth | ThreatFox, URLhaus | Header `Auth-Key` = abuse.ch auth key |
| Wazuh Indexer (set me) | Basic auth | Wazuh Indexer Search | Optional, for the reports: indexer user + password |

**2. Slack: post message** → *Channel*: your alerts channel, either **From list** or typed **By Name** or **By ID**. Add the app to that channel in Slack: `/invite @your-app`.

**3. Jira: create issue** → pick the **Project** (Jira now calls it a *space*) and **Issue Type** (*work type*) from the lists. The lists load once the Jira credential works. In the Control Panel you can also type the space key, like `KAN`. There is no transition ID to fill in.

**4. Wazuh: get token** (only for blocking) → *URL*: replace `<your-wazuh-manager>` with your manager's address. **Wazuh: block IP** uses the same address.

**5. Alerts from Wazuh**, in the workflow *Wazuh SOAR Pipeline · Alert Buffer* → copy its **Production URL** into Wazuh's `ossec.conf` (see `../stack/wazuh/README.md`).

Each section goes live as soon as it is set up: there is no switch to flip. Threat-intel providers work the same way. Every one is used as soon as its key works, and a rejected key (HTTP 401/403) parks that provider for `ti_auth_retry_sec` (1 hour). Its cached result then says "key rejected: set this provider's credential in n8n". CISA KEV and FIRST EPSS need no key.

A redeploy keeps every credential and every choice above. It recognises a credential by its ID, so you may rename it, as the Control Panel does when it fills one in. If you attach a different credential to one node of a service, the next deploy uses it for every node of that service. Each deploy prints what is still to do. Secrets never go through the deploy script or this repository.

The older **Jira (set me)** and **AlienVault OTX (set me)** credentials belong to the HTTP design and are no longer used. Copy their keys into the two new ones, then delete them.

## n8n's own nodes, and where HTTP Request stays

Every service that has a node of its own in n8n uses it, as listed in the node panel:

| Service | Node |
|---|---|
| Slack | **Slack** (post, reply, update, send-and-wait approval; for the reports: read the channel, upload the file) |
| Jira | **Jira Software** (create, update, set priority, comment, look up status and transitions, close, find the newest ticket) |
| AlienVault OTX | **AlienVault**: in n8n this is a credential-only node, an HTTP Request with the AlienVault credential attached. The canvas shows it as HTTP Request, because n8n's public API drops the marker that gives it the AlienVault icon |
| PostgreSQL | **Postgres** |

The others have no node in n8n, so they stay on **HTTP Request**: AbuseIPDB, MaxMind, ThreatFox and URLhaus (abuse.ch), CISA KEV, FIRST EPSS, the IANA registry download, the Wazuh API and the Wazuh Indexer. The connection checks use HTTP Request with the Jira and Slack credentials attached, because n8n's own nodes hide the reason when a service refuses something (they only say "Bad request - please check your parameters").

The local model is the exception. n8n has an **Ollama** node, but in this n8n version it puts `format` and `keep_alive` inside `options`, where Ollama ignores them, and it has no request timeout. The triage depends on JSON-schema-constrained output and on a hard timeout (the AI deadline), so **Call model**, the health **Ping** and the two questions of the report engine (**AI: read part**, **AI Report**) stay on HTTP Request.

## Jira

Nothing to look up and nothing in `soar2.config`:

- **Site:** the domain in the **Jira Cloud** credential.
- **Space (project) and issue type:** the Jira page of the Control Panel, or the lists in the **Jira: create issue** node. A redeploy keeps your choice. Until it is set, Jira is a dry run: the tickets it would create go to the incident timeline. **If no tickets appear although the account works, this is the reason.**
- **Priority:** learned from the first ticket (`Jira: get issue` with `editmeta`), which gives your project's own priority scheme. BLOCK maps to the top of it, and every ticket gets its band's priority right after it is created.
- **Links in Slack:** the site URL, learned from the same ticket.
- **Closing (the transition ID):** there is none to configure, because every ticket has its own transitions with their own IDs. Right before closing, `Jira: look up status` reads the ticket's status and transitions in one call, and the one into a "done" status is used, avoiding names like "Won't Do" (`jira_done_avoid_re`). A ticket somebody already closed by hand needs nothing and is no failure. Creating tickets never uses a transition.
- **More tickets than the hourly budget allows:** the incident is remembered (`ticket_deferred`), and housekeeping creates its ticket as soon as there is room, while the incident is open.
- **A ticket is refused:** n8n's node only passes on a general sentence. The connection check repeats the request without a title, so Jira checks everything else and names the reason without creating anything.

To see what was learned:

```sql
SELECT key, value FROM soar2.state WHERE key IN ('jira:site', 'jira:meta', 'jira:meta_error', 'check:jira');
```

## Slack

New incidents go to the channel you pick in **Slack: post message**. Replies and updates go to each incident's own thread, using the channel Slack returned for its first message, so **Slack: reply in thread** and **Slack: update message** need nothing from you. Block approvals go to the same channel, unless you pick another one in **Slack: approve block?**. Until a channel is picked, Slack is a dry run.

## Health: the pipeline checks itself

Section **⑧ Connection check** (logic in `lib/check.lib.js`, database part in `../sql/013_health.sql`) answers one question per service: does it accept what the pipeline sends? It asks with the accounts saved in n8n, so no secret leaves n8n, and it creates and posts nothing.

| Service | What is asked |
|---|---|
| Jira | Sign-in, space, issue type, permissions, a rehearsed ticket without a title (Jira checks everything else and then refuses it), the ticket form, and how a ticket can be closed. The site address comes from the newest ticket, which n8n's own Jira node finds |
| Slack | Sign-in, the app's scopes, the alerts and approvals channels, and a message without text (Slack judges the channel first and then says `no_text`) |
| Wazuh API | Sign-in, only when the manager address is set |

A check runs when the Control Panel asks (`soar2.check_request`), right after a failed call (`soar2.check_auto`), every `health_check_minutes`, and every `health_recheck_minutes` while a connection is broken. The verdict is kept in `soar2.state` (`check:jira`, `check:slack`, `check:wazuh`): the state, every step, the service's own words and how to fix it.

`soar2.health_watch()` turns verdicts and other signals into problems (`soar2.health_log`): a broken connection, work given up, work nobody picks up, an AI model that is away, or a silent Wazuh. New and fixed problems are announced once in the Slack alerts channel; critical ones are repeated after `health_repeat_hours`. Switch that off with `health_notify = false`, or on the Health page.

```sql
SELECT problem, title, detail, fix, opened_at, fixed_at FROM soar2.health_log ORDER BY id DESC LIMIT 20;
SELECT soar2.check_request('jira');                      -- check now; the answer is in soar2.state 'check:jira' a few seconds later
SELECT soar2.requeue('case');                            -- try failed ticket jobs again (they also restart by themselves when Jira is back)
```

## Verdicts from analysts

A verdict (true positive, false positive, benign, reopen, escalate) closes, reopens or raises an incident, goes to Slack and Jira, and is what the AI and the rules are measured by. Every way ends in `soar2.feedback_apply()`:

| Way | How | Who can |
|---|---|---|
| Control Panel | **Troubleshoot → One incident → Give a verdict** | whoever uses this computer |
| Slack, Jira | the link in the message or ticket opens **Feedback form** | whoever can read the message or the ticket |
| API | `POST` to the *Production URL* of **Feedback API** with the header `X-Wazuh-Secret`: `{"incident": "INC-12", "verdict": "false_positive", "analyst": "Ana", "notes": "our own scanner"}` | whoever has the secret |

The form has no sign-in, and incident numbers are easy to guess. So the link carries a code, made from the incident and a key that only the database knows (`soar2.feedback_code()`). Without the right code the form changes nothing, and its answer is always the same, so it does not tell which incidents exist.

Both forms, this one and **Report form**, answer in the same request through **Respond to Webhook**. `deploy.js` uses version 2.1 of n8n's form node on purpose. Newer versions can answer only with an *n8n Form* page, and the run then waits until somebody opens that page in a browser. n8n never clears runs that wait, so whoever sends the form with a script would leave one behind for good, with a copy of the workflow in it.

How to give the forms a password, or make old links invalid: [Security](../stack/README.md#security).

## SOC reports

**SOAR - 24h SOC Report Engine** makes a SOC report for any period and posts it in Slack. Every way to ask ends in `soar2.report_request()`, which checks the period and queues one report:

| Way | How |
|---|---|
| Control Panel | page **Reports** |
| Slack | `report yesterday` · `report last 8 hours` · `report 2026-12-01 08:00 to 17:00` · `report 1 Dec 8am to 2 Dec 5pm` · `report last week` · `shift handover`, written in the alerts channel. The channel is read about once a minute (`report_ask_seconds`) |
| Browser | the *Production URL* of **Report form** |
| API | `POST` to the *Production URL* of **Run Report Now** (every deploy prints it), see below |
| Schedule | **Daily 24h Report** (07:00) and **Shift Handover 12h** (07:00 and 19:00). Change the times in the nodes or on the page **Reports**; a redeploy keeps them |

```
curl -X POST "<Production URL of Run Report Now>" -H "X-Wazuh-Secret: <your secret>" -H "Content-Type: application/json" \
     -d '{"from": "2026-12-01 08:00", "to": "2026-12-01 17:00", "by": "SOC manager"}'
```

Instead of `from` and `to` you can send `{"hours": 8}` or `{"period": "yesterday"}`; `"type": "shift_handover"` makes it a handover. The answer is 202 with the number of the report, or 400 with what is wrong. The secret is the one of the Wazuh webhook (credential *SOAR webhook auth*).

**What happens then**

| Step | What it does |
|---|---|
| ② Claim | One report at a time, through the same job bus as everything else. One that somebody waits for goes before a scheduled one |
| ③ Collect & chunk | `soar2.report_facts()` counts every figure for the whole period, and the one before it. `lib/chunk.lib.js` packs the alerts into at most `report_max_chunks` (6) parts of `report_chunk_tokens` (5,000) tokens, and then reads the parts back to prove that every alert is in them |
| ④ Read | One question per part to the model of the role `fast`. It writes one to four notes and names the LOGs each is about; hosts, addresses, times and counts are computed from those |
| ⑤ Write | One question to the model of the role `deep`: the figures, the notes and the open incidents go in, the findings, a headline and a summary come out. `lib/report.lib.js` checks all of it, and `lib/docx.lib.js` makes the Word file |
| ⑥ Slack | The report in the channel; details and Word file in its thread |

**Chunking.** `lib/chunk.lib.js` is `chunk_logs_for_ai.py` (a copy is in `../tests/reference/`) in JavaScript: the same categories, LOGs, variants and summaries, and the same text byte for byte, which `chunk-test.js` proves. One thing is added. The script splits as much as it needs, and a busy day can give hundreds of chunks, which would take a local model hours. So the field that costs the most and repeats the least is summarised first, then the next one, until everything fits into the parts the model may read. Alerts are never left out for that. The most important ones come first.

**What the AI may not do.** It never counts, and it cannot invent evidence: the answer's schema only allows LOGs that are in the part. A sentence with a number (also one written as a word), address, CVE or incident that is not in the data is taken out. What the pipeline knows for sure (a login after failed attempts, an address known as malicious, a changed critical file, a vulnerability on CISA's list of exploited ones) is in the report whether the model saw it or not. For an account that was taken over, the next step is fixed as well: end its sessions, change the password, check what was done. The rating of the period, and the answer to "did an attack work?", follow fixed rules. Log text that talks to the AI is removed before it reads, and becomes a finding.

**What is put right in its sentences.** A small model writes smooth sentences that say more than the alerts show. `lib/report.lib.js` checks each one:

| The AI writes | What becomes of it |
|---|---|
| something was harmless, a false alarm, normal maintenance or only noise | That part is left out. Only a person gives an all-clear. What an analyst cleared in the pipeline no longer counts as a sign of an attack |
| nobody got in, all attempts failed, or an attack did work | Left out when it contradicts the answer to "did an attack work?". For a finding, its own incidents decide. Where only one word is too much ("launched successful attacks"), only that word goes |
| nothing about a login that worked after failed ones, or only "SSH logins succeeded" | Headline and summary start with it. It is also the first finding, has a title that says it ("A login worked after failed attempts"), and is critical while its incident is open |
| a web attack failed, although the web server answered some of its requests with success | The outcome is called unknown, and the evidence says how many requests that were |
| a vulnerability was exploited here, or was not | Left out: alerts about old software show neither. That one was exploited stays when a Wazuh rule says so. The figures say how many are on CISA's list of exploited ones |
| the vulnerabilities were patched | Left out, unless an alert of the period says that one was solved |
| all incidents are closed | Left out while some are open |
| "external" about an address of your own network, or "block it" | It is called internal, and the next step is to find out which machine it is: a scanner of your own, a proxy or load balancer that hides the real sender, or a machine somebody else controls. Private addresses are internal, and so is what you enter on the Control Panel's page **Networks** |
| about other hosts or accounts than the ones in the alerts under it, or about requests above alerts that have none | It took the wrong note. The words of the note about these alerts are used instead |
| one text for two groups of alerts, when one of them already has a finding of its own | The other group gets the words of its own note. Two attacks become one finding only when at least half of their incidents or addresses are the same |
| that something worked ("some with success"), above attempts that were all refused | The words of the note about these alerts are used instead. In headline and summary that part is left out when nothing in the period worked |
| that failed logins are a "change" | They count as attempts to get in, so the report says whether one of them worked |
| "the hosts in LOG L12" | The number is removed: only the AI has it |
| a number in a point to watch | Removed. The model mixes up what was counted |
| a text that was cut off at the maximum length | It ends at the last whole sentence, item or word |

When nothing is left of a finding's text, the words of its note are used, and if those do not hold either, the descriptions of its Wazuh rules ("Wazuh reports: …"). The last lines of the Word file say how many sentences were taken out or shortened.

**What the rules cannot see.** They know many ways to say something wrong, not all of them. And a small model sometimes mixes up who did what, or uses a real number for something else. The line under each finding (alerts, hosts, addresses, rules, incidents) is counted by the pipeline, so when a sentence and that line disagree, the line is right.

**When something fails.** Each step is saved, so a run that breaks off goes on where it stopped: parts that were read are not read again, and a finished report that Slack refused is only posted again. After three tries it is marked as failed, with the reason. If no model answers, the report is written by the rules alone and says so (`status = degraded`).

**Optional: everything Wazuh stores.** Put your indexer's address into the URL of **Wazuh Indexer Search** and set its credential (or use the page **Reports**). Reports then also say how many alerts Wazuh stored in total, from which agents, and how many were below the level that is sent to the pipeline.

```sql
SELECT soar2.report_request('{"hours": 8, "by": "me"}');                          -- order one
SELECT id, report_type, window_start, window_end, status, error FROM soar2.report ORDER BY id DESC LIMIT 10;
UPDATE soar2.stage SET dry_run = true WHERE stage = 'report';                      -- make them, but post nothing
UPDATE soar2.stage SET enabled = false WHERE stage = 'report';                     -- switch reports off
SELECT name, value, note FROM soar2.config WHERE name LIKE 'report%' ORDER BY name;
```

## Where values live (nothing is hardcoded in the flows)

| Kind | Where | Examples |
|---|---|---|
| What is a private or public IP | IANA registries in `soar2.ip_registry`, refreshed automatically; your networks in `soar2.internal_network` (Wazuh agent addresses are learned) | 10/8, fc00::/7 and multicast all come from the registry data |
| Classification at intake | `soar2.config.intake_rules` | rule groups per category, critical file paths, severity levels |
| Risk scoring and AI policy | `soar2.config.risk_model` | band cut-offs, weights, floors, AI escalation confidence |
| Threat intel | `soar2.config.ti_settings`, `*_daily_cap`, `ti_auth_retry_sec` | endpoints, cache lifetimes, scoring (every provider with a working key is on) |
| Alert buffer | `soar2.stage` (`buffer`: on or off, alerts per batch), `soar2.config` (`buffer_*`) | `buffer_batch_kb`, `buffer_keep_days` |
| Timeouts, containment tuning | `soar2.config` | `http_timeout_ms`, `wazuh_ar_command`, `containment_approval_wait_min` |
| SOC reports | `soar2.config` (`report_*`); the times, the channel and the indexer in the nodes of the report workflow | `report_max_hours`, `report_max_chunks`, `report_attach_file` |
| **What you fill in** | **the workflow**: credentials, Slack channel, Jira space and issue type, Wazuh manager address | see [First-time setup](#first-time-setup) |
| AI models and sampling | `soar2.ai_model`, `ai_sampling`, `ai_injection_patterns` | model per role, temperature, injection patterns |
| Webhook and form paths | **the n8n nodes themselves** ("Alerts from Wazuh", "Feedback form", "Feedback API" → Path). A redeploy keeps your path, webhook id, authentication, credential and *IP(s) Allowlist*, and mirrors the paths into `soar2.config` for the feedback links and tests | change the Path in the node, then redeploy |
| Schedules, execution timeouts, capacity | `stack/.env` (documented in `.env.example`) | `SOAR_SWEEP_SECONDS`, `N8N_MEM_LIMIT` |

A missing setting stops the step with a message naming the key; nothing falls back to a value hidden in code.
`run-libs.js` checks that every key the code reads exists in `soar2.config`, and that no private range is written in a library.

What stays in code is protocol, not tuning:

- API paths and response field names;
- the job-priority classes of the internal queue;
- the AI prompts, versioned as `triage-v3` and `report-v2`.

## Go live

1. Do the [first-time setup](#first-time-setup). Each section goes live as soon as it is set up.
2. Point Wazuh at the pipeline (integration script and `ossec.conf` block in `../stack/wazuh/README.md`).
   If the manager was set up for v1, it still posts to the old path `/webhook/wazuh-alerts`.
3. Optional: to watch a section before it acts, force a dry run with `UPDATE soar2.stage SET dry_run = true WHERE stage = 'notify';` (or `'case'`, `'respond'`), and set it back to `false` afterwards.

## Change something

1. Edit a lib file. For a change in `../sql/*.sql`, try it first in a database you can throw away (below), then apply it as well (see `../stack/README.md`).
2. Run `node tests/run-libs.js`.
3. Run `node workflows/deploy.js`. It updates the workflows in place, so they keep their IDs and URLs.
4. Run `node tests/burst.js` after changes to ingest, dedup, correlation or storm handling. It sends 330 alerts through the webhook and checks that they collapse to 1 page. Run `node tests/flood.js` after changes to the alert buffer or to the sizes of the containers.
5. Run `node tests/connections.js` after changes to the Jira section or the connection checks. It runs those nodes inside n8n against mock services that enforce the real rules, with a temporary workflow and made-up accounts that it deletes again.
6. Run `node tests/chunk-test.js`, `report-test.js` and `report-live.js` after changes to the reports.
7. Run `node tests/e2e.js`. It posts the fixtures to the live webhook and removes its test data afterwards. AI routing is switched off for that run, so it checks the deterministic pipeline in about 15 s; add `--ai` to include the model.
   - These three belong to a tenant of their own while they run, so they never join your incidents, and exactly their own data is removed. `--keep` leaves it in place, closed.

**New SQL goes into a throwaway database first.** Every file in `../sql` ends with its own `COMMIT`. Whatever follows it in the same session is therefore not rolled back, not even a test, and lands among your real incidents. From the folder that holds `v2`:

```
docker run -d --name soar-try --network none -e POSTGRES_PASSWORD=try pgvector/pgvector:0.8.7-pg18        (the image in .env: PG_IMAGE; give it ten seconds)
docker exec soar-try psql -q -U postgres -c "CREATE ROLE soar LOGIN" -c "CREATE DATABASE soar OWNER soar"
cat sql/0*.sql | docker exec -i soar-try psql -q -v ON_ERROR_STOP=1 -U soar -d soar                    (cat: Git Bash, Linux, macOS)
cat sql/tests/feedback_test.sql | docker exec -i soar-try psql -q -U soar -d soar
docker rm -fv soar-try
```

The tests in `../sql/tests` roll themselves back. Give each one a session of its own.

## AI triage (local model)

Ollama runs natively on Windows as a tray app that starts at login.

- **Graphics:** it uses the Intel Arc graphics through Vulkan, enabled with the user environment variable `OLLAMA_IGPU_ENABLE=1`. This is about 2× faster than the CPU.
- **Network:** it listens on localhost only. n8n reaches it at `http://host.docker.internal:11434`, so nothing is exposed to the network.
- **Health check:** "Wazuh SOAR Pipeline · AI" checks every model every 2 minutes. If a model keeps failing, its circuit breaker opens and queued triage falls back to deterministic routing.

Triage is **on for every incident** (`ai_triage_scope = all`):

- AI-worthy incidents (REVIEW, BLOCK, privilege, system change) are triaged before their first page.
- All others are decided straight away and triaged in the background at low priority.
- During a storm, triage waits until the storm is over.
- Exact repeats and same-attacker alerts are merged first, so the model sees each distinct activity once.
- **A busy model never holds a page** (`soar2.ai_deadline`, run by every dispatch). An incident still waiting for its first verdict after `v2_ai_max_wait_sec` (300 s) is decided without the AI, and its triage continues in the background at `ai_background_priority`. Background triage older than `ai_background_max_age_min` (120 min) is dropped. Without this, a 4,150-alert flood left hundreds of incidents undecided for hours, so nothing could page or ticket.

It runs **in shadow mode**:

- Verdicts are recorded and go to the incident's timeline, Slack thread and Jira ticket.
- They never change a band, with one exception: a detected prompt injection lifts the incident to REVIEW.
- **The model sees related incidents.** These are other incidents on the same host, user or source IP within `ai_related_window_min` (240 min), up to `ai_related_max` (6). So it can recognise one attack that correlation split into several incidents.
- **Two deterministic guards override the model:**
  - Text in the logs that addresses the AI forces "needs review".
  - So does a "benign" verdict on what an account did after it logged in following failed attempts.
  - The model's own answer is kept as `model_verdict`.
- Which model each role uses is set in `soar2.ai_model`: **triage** uses `qwen3:8b` (the Phase 0 eval winner). **fast** reads the alerts of a SOC report and **deep** writes it, both with `qwen3.5:4b`: measured on real alerts it is more than twice as fast as `qwen3:8b` and wrote the better report. A role whose model is not installed is taken over by another one.

```sql
UPDATE soar2.ai_model SET model = 'qwen3:8b' WHERE role = 'triage';   -- switch model (any model pulled into Ollama)
UPDATE soar2.stage SET enabled = false WHERE stage = 'triage';         -- AI off: routing is fully deterministic
UPDATE soar2.config SET value = 'worthy' WHERE name = 'ai_triage_scope';  -- AI only where it is worth the time (for heavy load)
UPDATE soar2.config SET value = 'escalate' WHERE name = 'v2_ai_mode';  -- let the AI raise a band (only once the eval supports it)
SELECT * FROM soar2.queue_status;                                      -- watch the queue
```

There are two ways to test it:

- `node tests/ai-eval.js [model ...]` sends the 10 fixture incidents through the real triage prompt to each model.
  - It scores schema validity, the must-get-right cases (including a prompt injection), label agreement and speed.
  - Results go to `tests/results/`.
  - `--limit=2` gives a quick speed check.
- `node tests/e2e.js --ai` runs the full path through n8n with the configured model.

Successful executions are not saved, because the sweeps run every 15 s; errors are. To watch a run in the n8n UI, turn on "Save successful production executions" in that workflow's settings.
