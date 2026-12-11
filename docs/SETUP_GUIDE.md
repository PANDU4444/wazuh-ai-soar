# Setup guide

This guide takes you from an empty computer to a running SOAR: Wazuh alerts in, incidents rated by threat intelligence and a local AI, posted in Slack, followed in Jira, and SOC reports on request. You click through one desktop app, the **SOAR Control Panel**. You need no code, SQL or n8n knowledge.

> [!NOTE]
> All screenshots come from a demo installation, so no real host, channel, account or key is in them. Fields that hold secrets (passwords, tokens, API keys, the webhook secret) are pixelated, as they would be on your screen. Addresses like `203.0.113.9` and `198.51.100.7` are documentation addresses (RFC 5737), and `you@example.com` is a placeholder.

![How the parts fit together](images/architecture.svg)

**Contents:** [What you need](#1-what-you-need) · [Get the project](#2-get-the-project) · [Start the Control Panel](#3-start-the-control-panel) · [Deploy everything](#4-deploy-everything) · [Connect Wazuh](#5-connect-wazuh) · [Connect Slack](#6-connect-slack) · [Connect Jira](#7-connect-jira) · [Threat intelligence](#8-threat-intelligence-keys) · [Check that it works](#9-check-that-everything-works) · [Day to day](#10-day-to-day) · [Update, move, remove](#11-update-move-or-remove-it) · [Troubleshooting](#12-troubleshooting) · [Security](#13-security-what-stays-private)

---

## 1. What you need

| | Minimum | Recommended |
|---|---|---|
| Operating system | Windows 10 or 11 (64-bit), macOS, or Linux with a desktop (Ubuntu 24.04 was tested) | Windows 11 or Ubuntu 24.04 |
| Memory | 8 GB without AI, 12 GB with one small model | 24 GB or more for both AI models |
| Free disk space | 10 GB without AI | 25 GB or more with both AI models (Docker, the containers, the models, the database) |
| Internet | for the downloads during the first deploy (up to 12.7 GB) | |
| Python | 3.9 or newer. On Windows the start file offers to install it | |

You also need, or can add later:

- **A Wazuh manager** (a VM or a server) that can reach this computer. Until it is connected, you can try everything with the built-in test alerts.
- **Slack** (optional): a workspace where you may create an app.
- **Jira Cloud** (optional): a site and an account that may create tickets.
- **Free threat-intelligence keys** (optional): AbuseIPDB, AlienVault OTX, MaxMind GeoLite and abuse.ch.

Each of these is a section of its own. A section that is not set up only writes down what it would have done, so nothing breaks while you go step by step.

## 2. Get the project

Either clone it:

```bash
git clone https://github.com/<your-account>/<this-repository>.git
```

or press **Code → Download ZIP** on GitHub and unpack it. Any folder works, also one with spaces in its name. The app finds the project next to itself, so nothing has to be edited.

## 3. Start the Control Panel

| System | What to do |
|---|---|
| **Windows** | Open the folder `control-panel` and double-click **Start SOAR Control Panel.bat**. If Python is missing, it offers to install it (Python 3.13 with winget, for your user only). |
| **macOS** | In a terminal: `sh control-panel/start-control-panel.sh` |
| **Ubuntu, Debian** | Once: `sudo apt install python3-venv libxcb-cursor0`. Then: `sh control-panel/start-control-panel.sh` |

The first start downloads the window toolkit (Qt, about 80 MB) into a folder of the app's own. Nothing else on the computer changes. The app opens on the page **Deploy**.

> [!TIP]
> On Linux the app needs a desktop session. Over SSH or on a server without a screen it says so and points to `python3 control-panel/soar_control_panel.py --health` and to the [steps by hand](../stack/README.md#first-start).

## 4. Deploy everything

![The page Deploy before the first run](images/deploy-start.png)

1. **Your account in n8n.** Type an e-mail address and a password (at least 8 characters, with a capital letter and a number), or press **Generate**. n8n is the program the workflows run in. The app makes this account on this computer only; it is not an online account. Keep the password: you need it only to open n8n's editor.
2. **AI triage.** Choose what suits the computer's memory. The page marks the best choice for this computer.
   - **Two models**: `qwen3:8b` reads the incidents and `qwen3.5:4b` writes the SOC reports. Needs 24 GB of memory or more.
   - **One small model**: `qwen3.5:4b` does both. From 12 GB.
   - **Without AI**: rules and threat intelligence rate the incidents. You can add the AI later on the same page.
   - Later, once the SOAR runs, you can switch to a model trained for cybersecurity: see [below](#suggested-a-model-trained-for-cybersecurity).
3. **Docker Desktop** (Windows and macOS, only when it is missing): read the terms and switch on **I accept the terms of Docker Desktop**. It is free for personal use, education and small companies.
4. Press **Deploy everything**.

![Deploy at work](images/deploy-running.png)

The page shows eleven steps: Docker and Node.js, starting Docker, passwords and keys, the size for this computer, downloading the containers, starting them, your n8n account, the pipeline database, the four workflows, a test with made-up alerts, and the AI. It takes 15 to 40 minutes, mostly for the downloads.

- **It asks you only when the computer needs your permission:** an administrator's "yes" on Windows, a restart of Windows after WSL was switched on, or, on Linux, a command to paste into a terminal (for example Docker's own installer). The page says exactly what to do and goes on by itself afterwards.
- **You can press Stop, or close the app, at any time.** The next start offers to go on where it stopped. The password is never written down, so you type it again then.
- **When a step fails**, it is tried again first. If it keeps failing, the page says why and shows buttons for the fix. **Try again** goes on from there.
- **Ports in use?** If n8n's port (5678) or PostgreSQL's (5432) is taken, the installation uses the next free one. The app always knows which.

When it is done, the page says **The SOAR is ready** and lists what comes next:

![The end of the first deploy](images/deploy-done.png)

### Suggested: a model trained for cybersecurity

Cisco's [Foundation-Sec-8B](https://huggingface.co/fdtn-ai/Foundation-Sec-8B) is made for security work. It is Llama 3.1 8B, trained further on cybersecurity text such as threat-intelligence reports, vulnerability databases, incident-response documentation and security standards; the models above are general-purpose. In the authors' tests it worked well for triage and for the SOC reports. To use it:

1. In a terminal: `ollama pull FenkoHQ/Foundation-Sec-8B`. This is a community copy of Cisco's model for Ollama, at full precision: a 16 GB download, and it needs about as much free memory.
2. On the page **AI**, under **The model**, press **Test and list models**.
3. Choose `FenkoHQ/Foundation-Sec-8B:latest` as **Triage model**, **Report reader** and **Report writer**, and press **Save**.

Cisco also publishes an instruction-tuned version (Foundation-Sec-8B-Instruct) and smaller builds on Hugging Face; they were not tried with this project.

## 5. Connect Wazuh

Open the page **Wazuh** in the Control Panel.

![The page Wazuh](images/wazuh.png)

**In the Control Panel:**

1. **This computer, as Wazuh sees it:** pick the address of this computer on the network the Wazuh manager is on. For a VirtualBox host-only network that is usually `192.168.56.1`.
2. **Webhook secret:** press **Generate**, then **Save secret**. The app saves it in n8n's encrypted store and in `stack/.env`. It is never shown again.
3. **The block for the Wazuh manager:** press **Copy the block**.
4. **Wazuh on another machine?** A new installation answers only this computer. Press **Let other machines reach n8n**, and then let your firewall admit the Wazuh manager and nobody else (see [the firewall step below](#firewall)).

**On the Wazuh manager** (as root, or with `sudo`):

1. Copy the script `stack/wazuh/custom-soar` of this project to the manager, then:

   ```bash
   sudo cp custom-soar /var/ossec/integrations/custom-soar
   sudo chown root:wazuh /var/ossec/integrations/custom-soar
   sudo chmod 750 /var/ossec/integrations/custom-soar
   ```

2. Paste the copied block into `/var/ossec/etc/ossec.conf`, inside `<ossec_config>`. It looks like this, with your address and your secret:

   ```xml
   <integration>
     <name>custom-soar</name>
     <hook_url>http://192.168.56.1:5678/webhook/wazuh-alerts-v2</hook_url>
     <api_key>PASTE-THE-WEBHOOK-SECRET-HERE</api_key>
     <level>3</level>
     <alert_format>json</alert_format>
   </integration>
   ```

3. Restart the manager: `sudo systemctl restart wazuh-manager`

The script keeps every alert on the manager until the SOAR has confirmed it, so a restart of either side loses nothing. Details: [stack/wazuh/README.md](../stack/wazuh/README.md).

**Test the way in:** press **Test the way in** on the page Wazuh, or run this on the manager:

```bash
curl -s -o /dev/null -w '%{http_code}\n' -X POST http://<this computer>:5678/webhook/<path> \
  -H 'Content-Type: application/json' -H 'X-Wazuh-Secret: <the secret>' \
  -d '{"rule":{"id":"1002","level":3,"description":"SOAR connectivity test"},"agent":{"id":"000","name":"wazuh-manager"}}'
```

`200` means it works. `403` means the secret differs. `404` means the path is another one. `000`, or a timeout, means the firewall or "Let other machines reach n8n" (step 4 above).

<a id="firewall"></a>**Firewall.** Let in the Wazuh manager alone:

- **Windows** (PowerShell as administrator):

  ```powershell
  New-NetFirewallRule -DisplayName "SOAR n8n from Wazuh" -Direction Inbound -Protocol TCP -LocalPort 5678 -RemoteAddress <address of the Wazuh manager> -Action Allow
  ```

- **Linux:** Docker opens its ports past `ufw`, so the rule belongs into Docker's own `DOCKER-USER` chain. The exact commands are in [stack/README.md](../stack/README.md#let-other-machines-reach-n8n).

**Blocking attackers (optional):** in part 3 of the page, enter the manager's address and a Wazuh API account. Without it, blocks are only proposed. With it, a BLOCK incident asks for approval in Slack, and only a person's "yes" runs Wazuh's active response.

## 6. Connect Slack

![The page Slack](images/slack.png)

1. Open [api.slack.com/apps](https://api.slack.com/apps), press **Create New App**, then **From scratch**, and pick your workspace.
2. Under **OAuth & Permissions**, add these **Bot Token Scopes**:

   | Scope | What for |
   |---|---|
   | `chat:write` | post incidents, updates and approvals |
   | `channels:read` | list your channels on the page |
   | `channels:history` | answer `report yesterday` and similar messages (`groups:history` for a private channel) |
   | `files:write` | attach the SOC report as a Word file |

3. Press **Install to Workspace** and copy the **Bot User OAuth Token** (it starts with `xoxb-`).
4. In the Control Panel: paste it into **Bot token** and press **Save token**.
5. In Slack, open the channel for the alerts and type `/invite @your-app-name`.
6. Back in the Control Panel: **Load my channels**, pick the channel, **Save channels**, then **Send a test message**.

From now on, each incident rated REVIEW or BLOCK gets one message, and its updates go into that message's thread. INFO incidents are only recorded: they show in the Control Panel and in the SOC reports.

## 7. Connect Jira

![The page Jira](images/jira.png)

1. Create an API token at [id.atlassian.com → Security → API tokens](https://id.atlassian.com/manage-profile/security/api-tokens). Use the plain **Create API token** button; a token "with scopes" does not work here.
2. In the Control Panel, type the **Site address** (`https://your-site.atlassian.net`), your **E-mail** and the **API token**, and press **Connect**. The app tests the account, saves it in n8n and lists your spaces.
3. Pick the **Space key** (the letters in front of your ticket numbers, like `SOC` in `SOC-12`; Jira used to call a space a project) and the **Issue type** (for example *Incident* or *Task*).
4. Press **Save and check**. Jira is asked whether it accepts such a ticket, without creating one.

REVIEW and BLOCK incidents now get a ticket that follows the incident and closes when it closes. There is no transition ID to set up. The page **Tickets** retries failed tickets and creates missing ones.

## 8. Threat-intelligence keys

![The page Threat intel](images/threat-intel.png)

Free keys make the ratings much better. Each service is used as soon as its key works, and a daily limit keeps you inside the free plan.

| Service | Where to get the key | What it adds |
|---|---|---|
| AbuseIPDB | [abuseipdb.com/account/api](https://www.abuseipdb.com/account/api) | reputation of attacker addresses |
| AlienVault OTX | [otx.alienvault.com](https://otx.alienvault.com) (account → API key) | threat pulses for addresses, domains, URLs and file hashes |
| MaxMind GeoLite | [maxmind.com → GeoLite](https://www.maxmind.com/en/geolite2/signup) (account ID and license key) | country and network owner of an address |
| abuse.ch | [auth.abuse.ch](https://auth.abuse.ch/) (Auth-Key) | known malware servers and URLs (ThreatFox, URLhaus) |
| CISA KEV, FIRST EPSS | no key needed | which CVEs are exploited in the wild, and how likely |

Paste each key, press **Save**, then **Test**.

## 9. Check that everything works

![The page Health](images/health.png)

- **Health** shows the way an alert takes, with the state of every part. It looks again every 30 seconds. Every problem says why it happened and what to do, with buttons that do it.
- **Overview** has a live checklist and a button that sends a labelled test incident through the whole pipeline.
- **Troubleshoot → Test a connection** goes through Jira, Slack, the alerts from Wazuh, blocking, threat intelligence and the AI model, step by step. Nothing is created or posted.

![Troubleshoot](images/troubleshoot.png)

### The workflows in n8n (optional)

You never have to open n8n, but you may: press **n8n** at the top of the Control Panel (or go to `http://localhost:5678`; the app uses the right port if that one was taken) and sign in with the account of [step 4](#4-deploy-everything). The four workflows are switched on, and each starts with a note **START HERE** that says what can be changed in it.

| Workflow | What it does |
|---|---|
| **Wazuh SOAR Pipeline · Alert Buffer** | takes the alerts from Wazuh, stores each one before answering, and hands them on in batches |
| **Wazuh SOAR Pipeline** | the main workflow: incidents, threat intelligence, rating, Slack, Jira, blocking after approval |
| **Wazuh SOAR Pipeline · AI** | the local AI model reads each incident and gives a verdict |
| **SOAR - 24h SOC Report Engine** | the daily report, the shift handover and reports on request |

![The alert buffer in n8n](images/n8n-alert-buffer.png)

![The main workflow in n8n: each coloured area is one stage](images/n8n-pipeline.png)

Your settings live in these workflows (in their nodes and credentials), so a redeploy or an update keeps them.

## 10. Day to day

- **Incidents** rated REVIEW or BLOCK arrive in Slack, and the AI's verdict follows in the thread. INFO incidents are recorded and counted in the reports. Nothing is blocked without a person's approval.
- **Your verdict** (attack or not) goes through the link in the Slack message or the Jira ticket, or **Give a verdict** in the app. It closes or reopens the incident, and the AI and the rules are measured by it.
- **Tickets** shows every incident with a Jira ticket, or one that should have one. **Re-sync tickets** repairs what failed or was deleted.

  ![Tickets](images/tickets.png)

- **SOC reports** for any period: on the page **Reports**, or by writing `report yesterday`, `report last 8 hours` or `shift handover` in the Slack channel. A daily report (07:00) and a shift handover (07:00 and 19:00) come by themselves. The AI only writes sentences: every figure is counted in the database, and fixed rules check each sentence.

  ![Reports](images/reports.png)

  ![One SOC report](images/report.png)

- **Without the window:** `python control-panel/soar_control_panel.py --health` prints the state; add `--json` for a monitoring tool (exit code 0 = fine, 1 = have a look, 2 = broken).

## 11. Update, move or remove it

**Update.** Run `git pull` in the project folder, or unpack a newer download over it. The page **Deploy** then says **An update is ready**. **Update now** says what it will do, then does it. Your settings, accounts and incidents stay.

**Move the folder.** Nothing to do: the app finds the project next to itself.

**Keep these safe:** `stack/.env` holds the key that encrypts n8n's credentials. Without it, the saved Slack, Jira and threat-intel keys cannot be read. **Overview → Save a backup…** saves all pipeline settings in one file.

**Remove it.** This deletes the containers **and all incidents and settings**:

```bash
cd stack
docker compose down -v
```

Then delete the project folder and the app's own folder: `%LOCALAPPDATA%\SOAR Control Panel` on Windows, `~/Library/Application Support/SOAR Control Panel` on macOS, `~/.local/state/soar-control-panel` on Linux. The AI models go with `ollama rm qwen3:8b qwen3.5:4b`.

## 12. Troubleshooting

Start with **Health** and **Troubleshoot**: most problems are named there with their fix. **Troubleshoot → Save report** writes a diagnostic report for somebody who helps you; passwords, tokens and keys are taken out of it.

| What you see | What to do |
|---|---|
| Windows: "Python was not found" | Let **Start SOAR Control Panel.bat** install it, or install Python 3.9+ from [python.org](https://www.python.org/downloads/) with "Add python.exe to PATH" ticked. |
| Linux: the window does not open and the app names missing libraries | Run the `sudo apt install …` line it prints, then start again. |
| Linux: "No module named pip" or "venv" | `sudo apt install python3-venv`, then start again. The half-made environment is made anew. |
| Linux: "This user may not use Docker yet" | `sudo usermod -aG docker $USER`, sign out and in again, then **Try again**. |
| Deploy waits at "Starting Docker" | Start Docker Desktop once by hand and accept its terms; after WSL was switched on, restart Windows. The page goes on by itself. |
| "Not enough memory" for the AI | On the page **Deploy**, choose **One small model** or **Without AI**. The page **Capacity** shows how the memory is shared. |
| No alerts from Wazuh | **Troubleshoot → Alerts from Wazuh**, then the `curl` test of [step 5](#5-connect-wazuh): `403` secret, `404` path, `000` firewall or "Let other machines reach n8n". |
| Slack says `not_in_channel` | Type `/invite @your-app-name` in the channel. |
| No Jira tickets | On the page **Jira**, set the space key and press **Save and check**. INFO incidents get no ticket on purpose. |
| No AI verdicts | Page **AI**: is triage on and a model picked? **Troubleshoot → AI model** asks the model a short question. On Linux the page shows one command that lets the containers reach Ollama. |
| "Mismatching encryption keys" after a new clone | Docker still has the data of an earlier installation. The page **Deploy** asks you to sign in with that n8n account and keeps everything. |
| Anything else | Open an issue with the diagnostic report from **Troubleshoot → Save report**. |

## 13. Security: what stays private

- **No secret is in this repository.** `.gitignore` leaves out `stack/.env` (passwords and the encryption key), `stack/.n8n-api-key`, and copies of your own workflows and results (`workflows/export/`, `backup/`, `tests/results/`). Everybody who installs the project gets passwords of their own.
- **Secrets go straight into n8n's encrypted store** and are never shown again, logged or written anywhere else. The two files with passwords are readable by you alone; **Health** warns if that changes, and **Only for me** puts it right.
- **A new installation answers this computer only.** Other machines get in only after you press **Let other machines reach n8n**, and your firewall should then admit the Wazuh manager alone.
- **The AI runs on your computer.** Ollama listens on this computer only; no alert goes to a cloud model.
- **Nothing is blocked without a person's yes,** and never an address of your own networks.
- **Text from logs stays text** in Slack, Jira, the Word file and the app. Instructions hidden in a log line for the AI make the incident "needs review".

More: [Security](../stack/README.md#security) in the stack guide.
