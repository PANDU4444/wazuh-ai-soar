# SOAR Control Panel

A desktop app for setting up, watching and repairing the Wazuh SOAR pipeline, with no code, SQL or n8n knowledge. Run it on the computer where the pipeline is installed (n8n and its database in Docker).

- **Windows:** double-click **Start SOAR Control Panel.bat**.
- **Linux or macOS:** run `sh start-control-panel.sh`.

It needs Python 3.9 or newer. On Windows, when the computer has none, **Start SOAR Control Panel.bat** offers to install it (Python 3.13, with winget, for your user only). On Ubuntu and Debian, run `sudo apt install python3-venv libxcb-cursor0` once before the first start; if Qt lacks anything else (on a computer without a desktop of its own), the first start names it, with the line that installs it. Without a screen (a server, or a terminal over SSH) the app says so, and points to `--health` and the steps by hand. The first start gets the window toolkit (Qt, about 80 MB) into a folder of its own for your user; nothing else on the computer changes. No browser and no web page are involved. Starting it again while it is open brings the open window to the front.

| Tickets | Re-sync tickets |
|---|---|
| ![Tickets](docs/tickets.png) | ![Re-sync tickets](docs/resync.png) |

| Reports | One report |
|---|---|
| ![Reports](docs/reports.png) | ![One report](docs/report.png) |

## Pages

| Page | What you do there |
|---|---|
| **Health** | Is everything working? A live map of the way an alert takes, with the state of every part, looked at every 30 seconds. Each open problem says why it happened, what the service answered and what to do, and has buttons that do it. Alerts over time by what became of them, the latest incidents, and the history of what broke. |
| **Tickets** | Every incident that has a Jira ticket or should have one, with the reason when it failed. See [below](#tickets-that-failed-are-missing-or-were-deleted). |
| **Reports** | A SOC report for any period, posted in Slack. Order one, read the finished ones, and set when they come by themselves. See [below](#soc-reports). |
| **Troubleshoot** | **Test a connection** goes through Jira, Slack, the alerts from Wazuh, blocking, threat intel or the AI model step by step. **One incident** tells its story: why it got its message and ticket, or why not, and takes your verdict. See [below](#your-verdict-on-an-incident). **What went wrong** groups every error with its meaning. **Explain an error** explains a pasted message. A diagnostic report for somebody who helps you; passwords, tokens and keys are taken out of it, also where they stand in a log line. |
| **Deploy** | The whole installation with one button: the programs it needs, the containers, the database, your n8n account, the workflows and the AI. Later the same button installs updates and repairs what is missing. See [below](#a-new-computer). |
| **Overview** | A live checklist of everything that is set up or missing, a test incident, and a backup of all settings. |
| **Wazuh** | The alert buffer: how many alerts wait, how fast they are worked off. See [below](#when-alerts-come-faster-than-they-can-be-handled). The webhook secret and the ready-made `ossec.conf` block to copy. **Let other machines reach n8n**: a new installation answers only this computer. Optional blocking through the Wazuh API. |
| **Slack** | Bot token, alerts channel (from a list or typed), approvals channel, alerts per hour. |
| **Jira** | **Connect** tests and saves the account and lists your spaces. **Space key** (like `KAN` in `KAN-12`; Jira used to call a space a project) and **issue type**. **Save and check** tries the choice with Jira first, without creating a ticket. Ticket rules. |
| **Threat intel** | Keys for AbuseIPDB, AlienVault OTX, MaxMind GeoLite and abuse.ch, each with a live status, a test and a daily limit. |
| **Networks** | Your internal networks, addresses that must never be blocked, important hosts, lab mode. **Your own domain names**: threat-intel services are never asked about them. |
| **AI** | AI triage on or off, what it may do, which incidents it reads. The Ollama address, and a model per role (triage, report reader, report writer) picked from the installed ones. |
| **Pipeline** | Storms and floods, how alerts become incidents, how long history is kept, and "record only" for Slack, Jira and blocking. |
| **All settings** | Every pipeline setting with its meaning. Each value is checked before it is saved. |
| **Capacity** | One number in, how much memory the stack may use, and every container's size out. It shows the plan and what changes, then applies it and keeps all data. |
| **Docker** | Containers (start, restart, logs), the workflows, the pipeline database, the n8n API key, the stack settings (`.env`). |
| **This computer** | Where the installation is and which programs the app uses. Found by itself; pick something else here if needed. |

**Ctrl+K** searches pages, actions and incidents. The moon in the top right corner switches between dark, light and the setting of your computer.

## A new computer

The app opens on the page **Deploy**. Type the e-mail address and the password for your account in n8n (the program the workflows run in; the app makes the account, on this computer only), choose the AI, and press **Deploy everything**. The page shows each step with its progress, and **Show the record** has every line the programs said.

- **It needs you** only where the computer asks for permission: an administrator's yes, a restart of Windows after WSL was switched on, or Docker Desktop's question about its terms. The page says what to do and goes on by itself when it is done.
- **When something fails**, it is tried again first. If it stays, the page says why and what to do, with the buttons that do it. **Try again** goes on from there; what is done stays.
- **Stop** ends it cleanly. You can close the app at any time: the next start offers to go on. Your password is never written down, so you type it again then.
- **Docker still has the data of an earlier SOAR**, but this folder has no key for it (a new clone, for example)? Then the page asks you to sign in with that n8n account, and keeps its incidents, settings and accounts. While its containers are still there, their ports stay the same, too: Wazuh sends its alerts to that of n8n.
- **An update:** after a `git pull`, the page says **An update is ready**. **Update now** says what it will do, then does it. Your settings, accounts and incidents stay.

Until the first run is done, the other pages say so and point here. **Docker**, **Health** and **This computer** show what they can already.

## When alerts come faster than they can be handled

Nothing to do: every alert is stored in the database first and handed to the pipeline in batches. **Wazuh → Alert buffer** shows it while it happens.

![The alert buffer on the Wazuh page](docs/wazuh.png)

| You see | It means |
|---|---|
| **Waiting** | Stored, but not in the pipeline yet. How long the oldest one has been waiting, and when all will be done |
| **Received today**, **Processed today** | Every single alert, repeats included. The pipeline itself counts repeats on the incident instead of keeping them one by one, so its own numbers are lower |
| **Could not be processed** | Messages that are no Wazuh alerts, or that the pipeline refused several times. **Show them** has the reason and the whole text, and you can try them again or delete them |
| **Pause** | Alerts are stored and wait until you press **Go on**. For example while you change something |
| **200 per batch** | How many alerts the pipeline gets at once. More is faster in a flood and takes more memory; 200 is right for most |

When alerts wait for long, or some could not be processed, the Health page says why.

## Tickets that failed, are missing or were deleted

**Tickets → Re-sync tickets** first asks Jira which of the pipeline's tickets exist, and changes nothing while doing so. Then you tick what should be done:

| Choice | What it does |
|---|---|
| Try the failed ones again | Creating or updating them did not work. They start again with fresh tries. |
| Create the missing ones | Open REVIEW and BLOCK incidents without a ticket, for example from before Jira was set up. All of them, or only those of the last 24 hours. Not ticked by itself when there are many. |
| Create the deleted ones again | Somebody deleted the ticket in Jira, but the incident is still open. |
| Close the leftovers | The incident is closed, its ticket is still open. |
| Send the latest details again | Title, description, priority and labels of the existing tickets. |

You see the progress, the new ticket numbers, and the reason for each one that did not work. Every line of the list also has its own button: **Retry to create**, **Create**, **Recreate** or **Close it**. A ticket that exists in Jira but was lost here is found again instead of being created twice.

### No Jira tickets at all?

1. Open **Jira**. If the space key is empty, that is the reason. Set it and press **Save and check**.
2. If a step shows a red cross, it names what Jira refuses, in Jira's own words, and how to fix it.
3. Everything green, but one incident has no ticket? **Troubleshoot → One incident**. Low-risk incidents (INFO) get none on purpose.

There is **no transition ID** to set up. Creating a ticket does not use one, and for closing, every ticket has its own: the pipeline looks it up right before it closes the ticket.

## Your verdict on an incident

Was it an attack or not? Your answer closes or reopens the incident, updates Slack and Jira, and is what the AI and the rules are measured by. There are two ways to give it:

- **Here:** find the incident (**Ctrl+K**, its number, or **Troubleshoot → One incident**) and press **Give a verdict**.
- **In Slack or Jira:** open the link in the message or ticket. It works only for that incident and only as it is: the form refuses a number that somebody types in. Links from before 2026-12-03 no longer work; use the button here.

## SOC reports

**Reports → New report**: pick a period (the last hours or days, yesterday, or **From … to …** with any two times), the kind, and who asks for it. The line below says how many alerts that is and about how long it takes. Press **Create report**, and follow it while it is made. You can close the app; the report is made by the pipeline and posted in Slack when it is ready.

| Kind | What it is |
|---|---|
| **SOC report** | What happened in the period and how serious it is, the findings with what to do about each one, the incidents, the key figures against the period before |
| **Shift handover** | The same for a shift, with everything that is still open, also from before |

The list keeps every report: **Read** it here, open it in **Word**, save it, post it in Slack again, or make it again. A report that could not be made says why.

Under **Automatic, and for others** you choose:

- **Daily report** and **Shift handover**: on or off, and at what times (`07:00`, or `07:00, 19:00`).
- **Asked for in Slack**: anybody in the alerts channel writes `report yesterday`, `report last 8 hours`, `report 2026-12-01 08:00 to 17:00` or `shift handover`, and gets an answer in the thread within about a minute. The Slack app needs the permission `channels:history` for it (`groups:history` for a private channel).
- **Word file in the thread**: the full report, attached. The Slack app needs `files:write`.
- **Post reports in**: your alerts channel, or another one.
- **Request form**: a page for a browser on this computer. Colleagues on other computers can use it when `WEBHOOK_URL` (page **Docker**) is this computer's address; asking in Slack works from anywhere.
- **Wazuh Indexer (optional)**: its address and account. Reports then also say how many alerts Wazuh stored in total, including the ones below the level that is sent to the pipeline.

**Is the text reliable?** The AI only writes sentences. Every figure is counted in the database. A number, address, CVE or incident in the AI's text that is not in the data is taken out. So is every all-clear, such as "harmless" or "a false alarm": only a person can give one, with a verdict on the incident. The rating, and the answer to "did an attack work?", follow fixed rules. If somebody got in after failed logins, the report says so first, whatever the AI writes about. Addresses of your own network are not called external, and the report does not advise to block them. Private addresses are recognised by themselves; if your network uses others, enter them on the page **Networks**. The last part of each report says what the AI read and what was summarised. If no model answers, the report comes anyway, written by fixed rules, and says so.

## How you are told when something breaks

- **In the window:** the sign at the top and the Health entry show how many problems are open, and a message appears in the corner, whatever page you are on.
- **On the desktop:** a notification, for a critical problem always, for a smaller one when the window is not in front.
- **In Slack:** the pipeline itself announces new and fixed problems in your alerts channel, also while this app is closed.

**Health → Alerts** sets all of this. There you can also let the app go on watching in the corner of the taskbar when you close its window.

## Where it saves what

| You set | It goes to |
|---|---|
| Tokens, keys and passwords | n8n's encrypted credential store, through n8n's API. They are never shown again, logged or written anywhere else. The webhook secret also goes to `WAZUH_WEBHOOK_SECRET` in `stack/.env`, which the tests use. |
| Slack channel, Jira space and issue type, Wazuh manager address, webhook path | The matching fields of the nodes in "Wazuh SOAR Pipeline" (the webhook path: in "Wazuh SOAR Pipeline · Alert Buffer"), through n8n's API. |
| Times of the automatic reports, their channel, the Wazuh Indexer | The matching nodes of "SOAR - 24h SOC Report Engine". |
| Networks, AI models, pipeline settings | The pipeline database (`soar2` schema). |
| Stack settings | `stack/.env`; applying them runs `docker compose up -d`. |
| How you like the window, a folder or program you picked, the history of what broke | A folder of this app for your user: `%LOCALAPPDATA%\SOAR Control Panel` on Windows, `~/Library/Application Support/SOAR Control Panel` on macOS, `~/.local/state/soar-control-panel` on Linux. Nothing about your computer is written into the project. |

The two files with passwords, `stack/.env` and `stack/.n8n-api-key`, are written so that only you, the system and the administrators of the computer can read them. If others can (an older file, or a copy), Health says so, and **Only for me** puts it right.

The connection checks never need a secret in this app: the pipeline asks Jira, Slack and the Wazuh API itself, with the accounts saved in n8n, and hands back only the answers.

## Any folder, any computer

The app looks for the installation next to itself, so you can clone, move or copy the project wherever you like. Docker, Node.js and Ollama are found on the PATH or where they are normally installed. To use another one, pick it on the page **This computer**, or start the app with `--home FOLDER` or the environment variable `SOAR_HOME`.

## Without a window

```
python soar_control_panel.py --health          # is everything working, what is wrong, how to fix it
python soar_control_panel.py --health --json   # the same for another monitoring tool; exit code 0 = fine, 1 = have a look, 2 = broken
python soar_control_panel.py --selftest        # the setup checklist, then every page is built and filled once (nothing is changed)
```

`--health` needs nothing but Python.

## The code

| File | What it is |
|---|---|
| `soar_control_panel.py` | the start, the first-start preparation, the command line |
| `soar_core.py` | talks to n8n, the database, Docker and the services |
| `soar_health.py` | the diagnosis: known errors and their fixes (`KB`), what is judged a problem (`judge`), the story of an incident |
| `soar_paths.py` | finds the installation and the programs |
| `window/frame.py` | the window: navigation, search, work in the background, the watcher |
| `window/kit.py`, `look.py`, `live.py` | the building blocks, the colours and icons, the map and the chart |
| `window/monitor.py`, `reports.py`, `setup.py`, `tune.py`, `system.py` | the pages |

The design follows the component style of 21st.dev and shadcn/ui, drawn natively with Qt. The fonts (Geist, Open Font License) and icons (Lucide, ISC License) are in `window/assets`.

After changing something, run `python ../tests/panel-test.py` and `python ../tests/health-test.py`. To teach the app a new error, add a `Cause` to `KB` in `soar_health.py` and a line to `health-test.py`.
