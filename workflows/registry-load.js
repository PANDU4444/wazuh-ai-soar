// Loads the IANA address registries into soar2.ip_registry (what soar2.ip_class uses to decide "public").
//   node v2/workflows/registry-load.js        fetch every source in soar2.config "ip_registry_sources", parse, load
// deploy.js runs it on every deploy (bootstrap); the "IP registry" section of the main workflow refreshes it on schedule.
// A source that fails to download keeps its previous rows (soar2.ip_registry_load never empties a source).
const path = require('path');
const { execFileSync } = require('child_process');
const P = require(path.join(__dirname, 'lib', 'ipreg.lib.js'));

function psql(sql) {
  return execFileSync('docker', ['exec', '-i', 'soar-postgres', 'psql', '-v', 'ON_ERROR_STOP=1', '-U', 'soar', '-d', 'soar', '-At', '-q'],
    { input: sql, encoding: 'utf8', maxBuffer: 16 * 1024 * 1024, timeout: 180000, killSignal: 'SIGKILL' }).trim();
}
const lit = (o) => '$j$' + JSON.stringify(o) + '$j$::jsonb';

async function loadIpRegistry(log) {
  const say = log || console.log;
  const sources = JSON.parse(psql("SELECT value FROM soar2.config WHERE name = 'ip_registry_sources'") || '[]');
  const timeout = Number(psql("SELECT value FROM soar2.config WHERE name = 'http_timeout_slow_ms'"));
  if (!sources.length) throw new Error('soar2.config "ip_registry_sources" is empty');
  if (!Number.isFinite(timeout) || timeout <= 0) throw new Error('soar2.config "http_timeout_slow_ms" is not set');
  const out = [];
  for (const s of sources) {
    try {
      const r = await fetch(s.url, { signal: AbortSignal.timeout(timeout) });
      if (!r.ok) throw new Error('HTTP ' + r.status);
      const rows = P.rowsFrom(s, await r.text());
      const res = JSON.parse(psql('SELECT soar2.ip_registry_load(' + "'" + s.source.replace(/'/g, "''") + "', " + lit(rows) + ')'));
      out.push(s.source + ' ' + res.loaded);
    } catch (e) {
      out.push(s.source + ' FAILED (' + e.message + '; previous rows kept)');
    }
  }
  say('IP registry: ' + out.join(' · '));
  return out;
}

if (require.main === module) loadIpRegistry().catch((e) => { console.error('registry load failed: ' + e.message); process.exit(1); });
module.exports = { loadIpRegistry };
