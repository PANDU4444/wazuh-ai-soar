# Send Wazuh alerts to the SOAR

```
Wazuh ─► custom-soar ─► "Alerts from Wazuh" in n8n ─► soar2.buffer (database) ─► batches ─► the pipeline
         keeps it until                               stored before n8n
         it has arrived                               answers "200 OK"
```

Every alert is written down twice before anything is done with it: on the Wazuh manager until it has arrived, and in the SOAR's database until it is handled. A flood makes these two lines longer; it does not make the load on the pipeline higher.

The address is the **Production URL of the node "Alerts from Wazuh"** in the workflow **Wazuh SOAR Pipeline · Alert Buffer**. You can change its Path there or in the Control Panel (page Wazuh); a redeploy keeps it. Each request must carry the header `X-Wazuh-Secret` with the secret in the n8n credential **SOAR webhook auth**. `WAZUH_WEBHOOK_SECRET` in `stack/.env` must have the same value; the Control Panel sets both.

**Updating?** The address stays the same. Copy `custom-soar` to the manager again (step 1): since 2026-12-03 it keeps alerts while n8n is away, and it sends them and the secret only to the address in `hook_url`, never to one it is redirected to.

## 1. On the Wazuh manager (the VM)

Copy `custom-soar` from this folder to `/var/ossec/integrations/custom-soar`, then:

```bash
sudo chown root:wazuh /var/ossec/integrations/custom-soar
sudo chmod 750 /var/ossec/integrations/custom-soar
```

Add this block to `/var/ossec/etc/ossec.conf`, inside `<ossec_config>`. The Wazuh page of the Control Panel writes it for you, with the right address:

```xml
<integration>
  <name>custom-soar</name>
  <hook_url>PASTE THE PRODUCTION URL OF THE NODE "Alerts from Wazuh" (with this computer's address as the manager sees it, e.g. http://192.168.56.1:5678/webhook/...)</hook_url>
  <api_key>PASTE THE SECRET FROM THE n8n CREDENTIAL "SOAR webhook auth"</api_key>
  <level>3</level>
  <alert_format>json</alert_format>
</integration>
```

- **`hook_url` must be the final address.** Redirects are not followed, for example from `http` to `https`.
- `192.168.56.1` is this computer on a VirtualBox host-only network. Check yours with `ipconfig`; look for the host-only adapter.
- `<level>3</level>` sends alerts of level 3 and above. Raise it if you want less traffic. Repeats, floods and storms are already handled on the SOAR side.

Then restart the manager:

```bash
sudo systemctl restart wazuh-manager
```

## 2. Check the way from the VM to the SOAR

Run this on the VM:

```bash
curl -s -o /dev/null -w '%{http_code}\n' -X POST http://192.168.56.1:5678/webhook/<path from the node> \
  -H 'Content-Type: application/json' -H 'X-Wazuh-Secret: <the secret>' -d '{"rule":{"id":"1002","level":3,"description":"SOAR connectivity test"},"agent":{"id":"000","name":"wazuh-manager"}}'
```

- **`200`** means it works. The test creates one low-risk incident.
- **`403`** means the secret is wrong.
- **`404`** means nothing listens there: the Alert Buffer workflow is off, or the path is another one.
- **No connection** (`000`, "connection refused" or a timeout) has one of two reasons:
  1. n8n answers only the computer it runs on. That is how a new installation starts. Control Panel → **Wazuh** → **Let other machines reach n8n**, after you have created your n8n account.
  2. The firewall of that computer blocks port 5678. On Windows, in an administrator PowerShell, let in the manager and nobody else:

```powershell
New-NetFirewallRule -DisplayName "SOAR n8n from Wazuh" -Direction Inbound -Protocol TCP -LocalPort 5678 -RemoteAddress <address of the Wazuh manager> -Action Allow
```

More about who can reach what: [Security](../README.md#security).

## 3. When alerts come faster than they can be handled

Nothing to do; this is what happens:

| Where | What it does | You see it |
|---|---|---|
| On the manager | Wazuh calls `custom-soar` once per alert. It adds the alert to a file and is done after about 40 ms. One sender in the background delivers what is there, up to 500 alerts per request, and deletes only what the SOAR has confirmed. | `/var/ossec/logs/soar-spool/` |
| SOAR away, restarting, wrong secret | The alerts stay in that folder. The sender tries again every 2 to 30 seconds until they are through. | one line in `/var/ossec/logs/integrations.log`, then one per hour |
| In the SOAR | Every alert is stored in the database, then handed to the pipeline in batches of 200, one batch at a time, critical ones first. | Control Panel, page **Wazuh**, card *Alert buffer* |
| An alert that cannot be read | It is put aside with the reason and never holds up the others. | the same card, *Show them* |

Limits worth knowing:

- Wazuh itself calls the script one alert at a time, which makes about 20 to 25 alerts a second on a small VM. More than that waits in Wazuh's own `alerts.json`, not in memory.
- If the **manager** is restarted in the middle of a flood, Wazuh goes on at the end of `alerts.json`: what it had not yet given to the script is not sent any more. Those alerts are still in `alerts.json` and in the Wazuh Indexer.
- The script stops writing to its folder when less than 200 MB of the manager's disk are free, and sends directly instead.

**Another sender than this script?** Post one alert, or a JSON array of them, and send it again unless the answer is `200`. If you send arrays, add a header `X-Soar-Batch` with a name that is different for every array: one that arrives twice is then stored once. A request may be up to `N8N_PAYLOAD_SIZE_MAX_MB` large (see `../.env.example`).

To see for yourself that nothing gets lost, on the computer the SOAR runs on:

```
node tests/flood.js --alerts=9000 --threads=100
```

## 4. Blocking an attacker (optional)

Blocking an address uses the Wazuh API (port 55000). Enter the manager's address and the API user on the Wazuh page of the Control Panel, or in n8n: the credential **Wazuh API (set me)**, and the address in the URL of the node **Wazuh: get token** (for example `https://192.168.56.10:55000/security/user/authenticate`). Until then, blocks are only proposed.
