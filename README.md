# AI-Assisted SOC Alert Analysis and Reporting Workflow

Alerts from Wazuh become incidents: looked up in threat intelligence, read by a local AI model, rated, posted in Slack, followed in Jira, and, if you want, blocked on the host after somebody approved it. Whenever an analyst or manager needs a SOC report for some period, it writes one and posts it in Slack. Every alert is stored before anything else happens with it and then handled in batches, so a flood makes the line longer, but nothing crashes and no alert is lost. It runs on n8n and PostgreSQL in Docker, on one computer. Everything is set up, watched and repaired in one desktop app, the **SOAR Control Panel**.

![The Health page of the Control Panel](control-panel/docs/health.png)

**New here?** The [setup guide](docs/SETUP_GUIDE.md) goes from an empty computer to alerts in Slack and Jira, every step with a screenshot. The [final report](docs/FINAL_REPORT.pdf) explains how it works and how it was evaluated.

![How the parts fit together](docs/images/architecture.svg)

## Install it

It works from any folder. All the computer needs is [Python](https://www.python.org/downloads/) 3.9 or newer, and on Windows not even that: the file that starts the app offers to install it. On Ubuntu and Debian, run `sudo apt install python3-venv libxcb-cursor0` once first: the app's own Python environment and Qt's windows need them. The app is a window, so a server without a desktop is set up [by hand](stack/README.md#first-start).

1. Get the project with git, or download and unpack it.
2. Start the Control Panel in the `control-panel` folder: double-click **Start SOAR Control Panel.bat** on Windows, or run `sh start-control-panel.sh` on Linux and macOS. The first start gets the window toolkit by itself (about 80 MB).
3. On the page **Deploy**, type the e-mail address and the password for your n8n account, choose the AI, and press **Deploy everything**.
4. Go through **Wazuh**, **Slack** and **Jira** and, if you like, **Threat intel**. Until Slack and Jira are set up, the pipeline only writes down what it would send.

![The page Deploy on a new computer](control-panel/docs/deploy.png)

The button does all of it. Most of the time goes into the downloads: about 1.5 GB for the containers, 8.5 GB for both AI models, and Docker Desktop if it is missing. The page shows how far each one is.

| Step | What happens |
|---|---|
| Docker and Node.js | What is missing comes from its maker, and is checked before it runs: on Windows Docker Desktop and WSL, which it runs in; everywhere a copy of Node.js for this app alone. On Linux and macOS the page shows how to install Docker, and goes on when it is there. |
| Passwords and keys | Random passwords for the database, n8n and the queue. Nobody needs to know them. They stay in `stack/.env`, which only you can read. |
| Size | How much memory each container gets, and how many workers, for this computer. |
| Containers | n8n, PostgreSQL and Redis start, and the page waits until they answer. |
| Your account | Your account in n8n, and the API key the app works with. |
| Database | The tables and functions of the pipeline. |
| Workflows | The four workflows are built and switched on. |
| Test | Made-up alerts go the whole way through, and are removed again. |
| AI | [Ollama](https://ollama.com) and the models you chose, checked from inside n8n. They run on your computer; nothing goes to a cloud model. |

It goes on by itself until it needs you, for example for an administrator's yes or a restart of Windows. Then the page says what to do, and goes on where it stopped, also after the app was closed. Until the first run is done, the other pages wait for it; **Docker**, **Health** and **This computer** already show what they can.

What is there already is not done again. So the same button repairs an installation, and after a `git pull` the page says **An update is ready**. If n8n's usual port (5678) or PostgreSQL's (5432) is taken, the installation uses the next free one. The app knows which.

## SOC reports

Anybody can ask for a report of any period, up to 31 days:

| Where | How |
|---|---|
| Control Panel | the page **Reports**: pick the time, press **Create report** |
| Slack | write `report yesterday`, `report last 8 hours`, `report 2026-12-01 08:00 to 17:00` or `shift handover` in the alerts channel |
| Browser | the request form; the page **Reports** has its address |
| Script | one `POST`; see [the workflows](workflows/README.md#soc-reports) |

A few minutes later the report is in Slack: what happened, how serious it is, the findings with what to do about each one, and the key figures. The details and the full report as a Word file are in its thread. A daily report (07:00) and a shift handover (07:00 and 19:00) come by themselves; the times are yours to change or switch off.

A day can have thousands of alerts, and a local model reads only a few pages at once. So the alerts are packed into a few parts first: same kinds of alerts become one pattern with counts, as in `chunk_logs_for_ai.py`. The AI reads part by part and then writes. It never counts: every figure comes from the database, and a number, address or incident in its text that is not in the data is taken out. It gives no all-clear either: whether something was harmless is for a person to say.

![The Reports page of the Control Panel](control-panel/docs/reports.png)

## What is where

| Folder | What it is |
|---|---|
| [`control-panel/`](control-panel/README.md) | the desktop app |
| [`stack/`](stack/README.md) | Docker Compose, sizing, and the script for the Wazuh manager |
| [`workflows/`](workflows/README.md) | the four n8n workflows (alert buffer, pipeline, AI triage, SOC reports), built from code by `deploy.js` |
| `sql/` | the pipeline database |
| `tests/` | tests of all of it |
| [`docs/`](docs/SETUP_GUIDE.md) | the setup guide, step by step with screenshots, and the [final report](docs/FINAL_REPORT.pdf) |

Nothing in it depends on a folder, a user or a computer. The app finds the project next to itself, Docker, Node.js and Ollama where they are installed, and the workflows in n8n by what they are. The page **This computer** shows what it found and lets you pick something else.

## Security

- **A new installation answers this computer only.** Wazuh on another machine or in a VM needs to be let in: once the page **Deploy** has made your n8n account, press **Let other machines reach n8n** on the page **Wazuh**, and let the firewall admit the Wazuh manager and nobody else.
- **What brings something in needs a secret.** The two exceptions are web forms: one takes a verdict only through the link in the message or ticket of that incident, the other orders a report that goes to your own Slack channel. Both can get a password.
- **Text from outside stays text.** Log lines, user names, web addresses and what the AI writes about them are shown letter for letter in Slack, Jira, the Word file and the app. They call nobody, open nothing and run nothing. Text in a log that speaks to the AI makes the incident "needs review".
- **Nothing is blocked without a person's yes**, and never an address of your own networks.
- **Passwords and keys** are in n8n's encrypted store and in two files that only you can read. They are never shown again, and are taken out of the diagnostic report.

Who can reach what, what leaves your computer, and what you can tighten: [Security](stack/README.md#security).

## Put it on git

`.gitignore` already leaves out what must stay with you: `stack/.env` (passwords and the key that encrypts n8n's credentials), `stack/.n8n-api-key`, and the copies of your own workflows in `workflows/export/` and `backup/`. Everybody who clones the project gets passwords of their own when they install it.

If the folder was uploaded before that file existed, check that `stack/.env` and `stack/.n8n-api-key` are not in the repository or its history. If they are, create a new n8n API key, delete the old one, and treat the passwords as known.

## Tests

| Command | What it tests | Needs |
|---|---|---|
| `python tests/setup-test.py` | **Deploy everything**, on made-up computers: new, half done, with a SOAR from before, or with an update. The power goes, and one answer fails, at every single point of the way | nothing |
| `python tests/panel-test.py` | the windows and buttons of the Control Panel, against a made-up installation; the page Deploy with the real setup behind it | the app started once |
| `python tests/health-test.py` | the diagnosis, with simulated failures | nothing |
| `node tests/chunk-test.js` | packing alerts for the AI, compared with the original script value by value; add CSV exports of your own | Python |
| `node tests/report-test.js` | the SOC report: which period is meant, the checks of the AI's text, the Slack message, the Word file | nothing |
| `node tests/stack-test.js` | the files of the stack: who may read the passwords, what is open, what the containers may do | nothing |
| `python tests/sender-test.py` | the script for the Wazuh manager: alerts and secret go to the address you entered and nowhere else | nothing |
| `node tests/run-libs.js` | the logic of the workflows against the real SQL functions | the stack running |
| `node tests/connections.js` | Jira, Slack and the checks inside n8n, against a mock | the stack running |
| `python control-panel/soar_control_panel.py --selftest` | your installation, and every page of the app | the stack running |
| `node tests/e2e.js` | alerts through the live pipeline; Slack, Jira and blocking only record while it runs, your own incidents are not touched, and the test data is removed | the stack running |
| `node tests/flood.js` | 1,000 alerts at once (`--alerts=9000 --threads=100` for more), and then a count: is every single one there? As careful as the one above | the stack running |
| `node tests/report-live.js` | a real report of the last hours, made by the live workflow with the local model; only recorded, not posted, and removed again. `--show` prints its text, for example to judge another model | the stack running |

## Authors

- Harshini Reddy Bandi ([harshinireddy1003-spec](https://github.com/harshinireddy1003-spec))
- Pandu Ranga Bobba ([PANDU4444](https://github.com/PANDU4444))
