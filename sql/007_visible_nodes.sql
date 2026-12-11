-- SOAR v2 · 007 visible-node pipeline: TI provider defaults for existing installs. Idempotent.
BEGIN;
UPDATE soar2.config SET value = 'kev,epss', updated_at = now()
 WHERE name = 'ti_providers' AND btrim(value) = '';
INSERT INTO soar2.config (name, value, note) VALUES
  ('otx_daily_cap',     '2000', ''),
  ('geoip_daily_cap',   '900',  'MaxMind GeoLite web service allows 1000/day'),
  ('abusech_daily_cap', '3000', 'ThreatFox + URLhaus combined')
ON CONFLICT (name) DO NOTHING;
COMMIT;
