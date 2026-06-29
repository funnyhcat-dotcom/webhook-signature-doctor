import fs from 'node:fs';

export function loadJson(file) {
  const raw = file === '-' ? fs.readFileSync(0, 'utf8') : fs.readFileSync(file, 'utf8');
  try { return JSON.parse(raw); } catch (error) { throw new Error(`${file}: invalid JSON: ${error.message}`); }
}

const isObj = x => x && typeof x === 'object' && !Array.isArray(x);
const arr = x => Array.isArray(x) ? x : [];
const str = x => typeof x === 'string' ? x.trim() : '';
const bool = x => x === true;
const num = x => typeof x === 'number' && Number.isFinite(x) ? x : Number(x);

function providers(cfg) {
  if (!isObj(cfg)) return [];
  if (Array.isArray(cfg.providers)) return cfg.providers;
  if (Array.isArray(cfg.webhooks)) return cfg.webhooks;
  return [cfg];
}

function parseSeconds(value) {
  if (typeof value === 'number' && Number.isFinite(value)) return value;
  const s = str(value).toLowerCase();
  const m = s.match(/^(\d+(?:\.\d+)?)\s*(s|sec|second|seconds|m|min|minute|minutes)$/);
  if (!m) return NaN;
  return Number(m[1]) * (m[2].startsWith('m') ? 60 : 1);
}

function usesRawBody(p) {
  return bool(p.rawBody) || bool(p.raw_body) || /raw/i.test(str(p.bodyMode || p.payloadMode || p.verificationBody));
}

export function auditWebhookSignatures(config, options = {}) {
  const profile = options.profile || 'basic';
  const errors = [];
  const warnings = [];
  const notes = [];
  if (!isObj(config)) errors.push('Config must be a JSON object.');
  const list = providers(config);
  if (!list.length) errors.push('No webhook providers found. Use providers[] or webhooks[].');

  const seen = new Set();
  for (const [index, p] of list.entries()) {
    const label = str(p.name || p.provider || p.service) || `provider[${index}]`;
    if (seen.has(label)) warnings.push(`Duplicate provider name: ${label}`);
    seen.add(label);

    const algorithm = str(p.algorithm || p.alg || p.signatureAlgorithm).toLowerCase();
    const signatureHeader = str(p.signatureHeader || p.signature_header || p.header);
    const timestampHeader = str(p.timestampHeader || p.timestamp_header || p.dateHeader);
    const tolerance = parseSeconds(p.toleranceSeconds ?? p.timestampToleranceSeconds ?? p.clockSkewSeconds ?? p.tolerance);
    const secret = str(p.secretEnv || p.secret_env || p.secret || p.secretName);

    if (!signatureHeader) errors.push(`${label}: missing signatureHeader.`);
    if (!algorithm) errors.push(`${label}: missing HMAC algorithm.`);
    else if (!/^hmac-?sha(256|384|512)$/.test(algorithm)) errors.push(`${label}: weak or unsupported algorithm '${algorithm}'. Prefer hmac-sha256 or stronger.`);
    if (/sha1|md5/i.test(algorithm)) errors.push(`${label}: ${algorithm} is not acceptable for new webhook verification.`);
    if (!secret) errors.push(`${label}: missing secretEnv/secretName.`);
    if (secret && !/^[A-Z][A-Z0-9_]*$/.test(secret)) warnings.push(`${label}: secret should reference an environment variable name, not an inline secret value.`);

    if (!usesRawBody(p)) errors.push(`${label}: verification must use the exact raw request body before JSON parsing.`);
    if (!timestampHeader) warnings.push(`${label}: missing timestamp header; replay protection is weaker.`);
    if (!Number.isFinite(tolerance)) warnings.push(`${label}: missing timestamp tolerance, e.g. 300 seconds.`);
    else {
      if (tolerance <= 0) errors.push(`${label}: timestamp tolerance must be positive.`);
      if (tolerance > 600) warnings.push(`${label}: timestamp tolerance above 10 minutes increases replay risk.`);
      if (tolerance < 30) notes.push(`${label}: tolerance below 30 seconds may fail with clock skew.`);
    }

    if (!bool(p.constantTimeCompare) && !bool(p.timingSafeEqual)) errors.push(`${label}: use constant-time comparison for signatures.`);
    if (!bool(p.replayProtection) && !p.nonceStore && !p.eventIdStore) warnings.push(`${label}: add replay protection using timestamp plus event id/nonce storage.`);
    if (!bool(p.secretRotation) && !arr(p.acceptedSecrets).length) warnings.push(`${label}: document secret rotation or support multiple active secrets during rotation.`);
    if (p.skipVerification === true || p.verify === false) errors.push(`${label}: signature verification is disabled.`);
    if (p.allowUnsigned === true) errors.push(`${label}: allowUnsigned=true is unsafe outside local development.`);

    if (profile === 'strict') {
      if (!p.failureStatus && !config.failureStatus) warnings.push(`${label}: strict profile expects failureStatus, usually 400 or 401.`);
      if (!p.maxBodyBytes && !config.maxBodyBytes) warnings.push(`${label}: strict profile expects maxBodyBytes to limit abuse.`);
      if (!p.testVector && !arr(p.testVectors).length) warnings.push(`${label}: strict profile expects at least one signature test vector.`);
      if (!p.owner && !config.owner && !p.team && !config.team) warnings.push(`${label}: strict profile expects owner/team.`);
    }
  }

  if (profile === 'strict') {
    if (!config.localDevelopmentPolicy) notes.push('Document how local development handles webhook verification without normalizing unsafe production bypasses.');
    if (!config.loggingPolicy) notes.push('Document loggingPolicy to avoid logging signatures or secrets.');
  }

  const score = Math.max(0, Math.min(100, 100 - errors.length * 16 - warnings.length * 5));
  const grade = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F';
  return { ok: errors.length === 0 && (!options.failOnWarning || warnings.length === 0), profile, grade, score, providers: list.length, errors, warnings, notes };
}

export function formatReport(report, format = 'text') {
  if (format === 'json') return JSON.stringify(report, null, 2);
  if (format === 'markdown') return [
    '# Webhook Signature Doctor Report', '',
    `**Grade:** ${report.grade} (${report.score}/100)`,
    `**Providers:** ${report.providers}`, '',
    '## Errors', ...(report.errors.length ? report.errors : ['None']).map(x => `- ${x}`), '',
    '## Warnings', ...(report.warnings.length ? report.warnings : ['None']).map(x => `- ${x}`), '',
    '## Notes', ...(report.notes.length ? report.notes : ['None']).map(x => `- ${x}`)
  ].join('\n');
  return [
    `Webhook Signature Doctor: ${report.errors.length ? 'needs work' : 'ok'}`,
    `Profile: ${report.profile}`,
    `Grade: ${report.grade}`,
    `Score: ${report.score}/100`,
    `Providers: ${report.providers}`,
    `Errors: ${report.errors.length}`,
    ...report.errors.map(x => `  ✖ ${x}`),
    `Warnings: ${report.warnings.length}`,
    ...report.warnings.map(x => `  ⚠ ${x}`),
    ...report.notes.map(x => `  ℹ ${x}`)
  ].join('\n');
}
