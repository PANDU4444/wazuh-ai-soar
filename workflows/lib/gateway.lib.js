// gateway.lib.js: provider-agnostic structured LLM call (v2 plan §6.6). Pure (no I/O).
// buildRequest -> (HTTP Request node) -> parseResponse. Ollama native (/api/chat with a JSON-schema "format",
// i.e. constrained decoding) or any OpenAI-compatible server (/v1/chat/completions with response_format).

// The model row (soar2.ai_model: base_url, model, num_ctx, max_tokens, timeout_ms, keep_alive) plus two soar2.config
// values the workflow attaches to it (sampling = "ai_sampling", thinking_pattern = "ai_thinking_model_pattern") decide
// every request parameter; nothing here has a value of its own.
function need(m, k) {
  if (m[k] === undefined || m[k] === null || m[k] === '') throw new Error('model setting "' + k + '" is missing (soar2.ai_model / soar2.config)');
  return m[k];
}
function buildRequest(input, model) {
  const m = model || {};
  const s = typeof m.sampling === 'string' ? JSON.parse(m.sampling) : (m.sampling || {});
  const base = String(need(m, 'base_url')).replace(/\/+$/, '');
  const maxTokens = Number(input.max_tokens || need(m, 'max_tokens'));
  const temperature = input.temperature != null ? Number(input.temperature) : Number(need(s, 'temperature'));
  const messages = [{ role: 'system', content: String(input.system || '') }, { role: 'user', content: String(input.prompt || '') }];
  let url;
  let body;
  if (m.provider === 'openai') {
    url = base + '/v1/chat/completions';
    body = { model: m.model, temperature, seed: Number(need(s, 'seed')), max_tokens: maxTokens, messages,
      response_format: { type: 'json_schema', json_schema: { name: String(input.task || 'result').replace(/[^a-zA-Z0-9_-]/g, '_'), strict: true, schema: input.schema } } };
  } else {
    url = base + '/api/chat';
    body = { model: m.model, stream: false, keep_alive: need(m, 'keep_alive'), format: input.schema, messages,
      options: { num_ctx: Number(need(m, 'num_ctx')), num_predict: maxTokens, temperature,
        repeat_penalty: Number(need(s, 'repeat_penalty')), seed: Number(need(s, 'seed')) } };
    // reasoning models get think=false for triage (faster, schema-friendly); which models those are is configuration
    if (m.think === true || (m.thinking_pattern && new RegExp(m.thinking_pattern, 'i').test(String(m.model || '')))) body.think = m.think === true;
  }
  return { url, body, timeout_ms: Number(need(m, 'timeout_ms')), provider: m.provider || 'ollama', model: m.model || '' };
}

// minimal JSON-schema check + coercion (type, enum, required, min/max, maxLength, maxItems)
function validate(schema, value, path) {
  const errors = [];
  const p = path || '$';
  const s = schema || {};
  if (s.enum && !s.enum.includes(value)) { errors.push(p + ' must be one of ' + s.enum.join('|')); return { value, errors }; }
  switch (s.type) {
    case 'object': {
      if (!value || typeof value !== 'object' || Array.isArray(value)) return { value, errors: [p + ' must be an object'] };
      const out = {};
      for (const k of (s.required || [])) if (!(k in value)) errors.push(p + '.' + k + ' is required');
      for (const [k, sub] of Object.entries(s.properties || {})) {
        if (!(k in value)) continue;
        const r = validate(sub, value[k], p + '.' + k);
        out[k] = r.value;
        errors.push(...r.errors);
      }
      return { value: out, errors };
    }
    case 'array': {
      if (!Array.isArray(value)) return { value, errors: [p + ' must be an array'] };
      const items = value.slice(0, s.maxItems || value.length).map((v, i) => { const r = validate(s.items || {}, v, p + '[' + i + ']'); errors.push(...r.errors); return r.value; });
      return { value: items, errors };
    }
    case 'string': {
      if (typeof value !== 'string') return { value, errors: [p + ' must be a string'] };
      return { value: s.maxLength ? value.slice(0, s.maxLength) : value, errors };
    }
    case 'integer': case 'number': {
      let n = Number(value);
      if (!Number.isFinite(n)) return { value, errors: [p + ' must be a number'] };
      if (s.type === 'integer') n = Math.round(n);
      if (s.minimum != null) n = Math.max(s.minimum, n);
      if (s.maximum != null) n = Math.min(s.maximum, n);
      return { value: n, errors };
    }
    case 'boolean': return typeof value === 'boolean' ? { value, errors } : { value, errors: [p + ' must be a boolean'] };
    default: return { value, errors };
  }
}

function extractJson(text) {
  let t = String(text || '').trim();
  t = t.replace(/<think>[\s\S]*?<\/think>/gi, '').trim();
  const fence = /```(?:json)?\s*([\s\S]*?)```/i.exec(t);
  if (fence) t = fence[1].trim();
  const a = t.indexOf('{');
  const b = t.lastIndexOf('}');
  if (a > 0 || (b !== -1 && b < t.length - 1)) t = t.slice(a, b + 1);
  return JSON.parse(t);
}

// http = output of an HTTP Request node with fullResponse + neverError (or an n8n error item)
function parseResponse(req, http, schema, startedAt) {
  const res = { ok: false, status: 'error', data: null, error: '', provider: req.provider, model: req.model,
    latency_ms: startedAt ? Date.now() - startedAt : null, tokens_in: null, tokens_out: null, load_ms: null, schema_valid: false };
  if (!http || http.error) {
    const msg = http && http.error ? (http.error.message || JSON.stringify(http.error)) : 'no response';
    res.status = /timeout|ETIMEDOUT|aborted/i.test(msg) ? 'timeout' : 'error';
    res.error = String(msg).slice(0, 500);
    return res;
  }
  const code = Number(http.statusCode || 200);
  let body = http.body !== undefined ? http.body : http;
  if (typeof body === 'string') { try { body = JSON.parse(body); } catch (e) { /* keep text */ } }
  if (code >= 400) { res.error = 'HTTP ' + code + ': ' + String(typeof body === 'string' ? body : JSON.stringify(body)).slice(0, 400); return res; }
  let content;
  if (req.provider === 'openai') {
    content = (((body || {}).choices || [])[0] || {}).message;
    content = content && content.content;
    const u = (body || {}).usage || {};
    res.tokens_in = u.prompt_tokens == null ? null : u.prompt_tokens;
    res.tokens_out = u.completion_tokens == null ? null : u.completion_tokens;
  } else {
    content = ((body || {}).message || {}).content;
    res.tokens_in = body && body.prompt_eval_count != null ? body.prompt_eval_count : null;
    res.tokens_out = body && body.eval_count != null ? body.eval_count : null;
    res.load_ms = body && body.load_duration ? Math.round(body.load_duration / 1e6) : null;
  }
  let parsed;
  try { parsed = extractJson(content); } catch (e) { res.status = 'invalid'; res.error = 'not JSON: ' + String(content).slice(0, 300); return res; }
  const v = validate(schema, parsed);
  if (v.errors.length) { res.status = 'invalid'; res.error = v.errors.slice(0, 5).join('; '); res.data = v.value; return res; }
  return { ...res, ok: true, status: 'ok', data: v.value, schema_valid: true };
}

/* @export */ module.exports = { buildRequest, parseResponse, validate, extractJson };
