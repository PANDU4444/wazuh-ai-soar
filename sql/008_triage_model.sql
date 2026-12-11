-- SOAR v2 · 008 triage model: the Phase 0 eval (plan §6.10) picked qwen3:8b for triage and deep analysis
-- (4/4 must-get-right vs 3/4, 8/9 label agreement vs 6/9). notmythos stays on the "fast" role.
-- Only replaces the old default, so a model you chose yourself is never overwritten. Idempotent.
BEGIN;
UPDATE soar2.ai_model SET model = 'qwen3:8b'
 WHERE role IN ('triage', 'deep') AND model = 'CyberCrew/notmythos-8b:latest';
COMMIT;
