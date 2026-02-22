const http = require('http');
const fs = require('fs');
const path = require('path');
const os = require('os');
const crypto = require('crypto');

function parseDotEnvLine(line) {
  const trimmed = line.trim();
  if (!trimmed || trimmed.startsWith('#')) return null;
  const withoutExport = trimmed.startsWith('export ') ? trimmed.slice(7).trim() : trimmed;
  const eqIdx = withoutExport.indexOf('=');
  if (eqIdx <= 0) return null;
  const key = withoutExport.slice(0, eqIdx).trim();
  let value = withoutExport.slice(eqIdx + 1).trim();
  if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) {
    value = value.slice(1, -1);
  }
  return { key, value };
}

function loadDotEnvFile(filePath) {
  if (!fs.existsSync(filePath)) return;
  const text = fs.readFileSync(filePath, 'utf8');
  text.split(/\r?\n/).forEach((line) => {
    const parsed = parseDotEnvLine(line);
    if (!parsed) return;
    if (process.env[parsed.key] === undefined) {
      process.env[parsed.key] = parsed.value;
    }
  });
}

function loadEnv() {
  const cwd = process.cwd();
  loadDotEnvFile(path.join(cwd, '.env'));
  loadDotEnvFile(path.join(cwd, '.env.local'));
}

loadEnv();

const PORT = Number(process.env.PORT || 8080);
const HOST = process.env.HOST || '0.0.0.0';
const SESSION_COOKIE = 'sid';
const SESSION_MAX_AGE_SEC = 60 * 60 * 24 * 30;
const XAI_API_KEY = process.env.XAI_API_KEY || '';
const XAI_MANAGEMENT_API_KEY = process.env.XAI_MANAGEMENT_API_KEY || '';
const XAI_TEAM_ID = process.env.XAI_TEAM_ID || '';
const ADMIN_LOGIN = process.env.ADMIN_LOGIN || '';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '';
const XAI_BASE = 'https://api.x.ai';
const XAI_MANAGEMENT_BASE = 'https://management-api.x.ai';
const DEFAULT_DB_PATH = process.env.VERCEL ? '/tmp/auth-db.json' : path.join(process.cwd(), 'data', 'auth-db.json');
const DB_PATH = process.env.DB_PATH || DEFAULT_DB_PATH;

const inFlightByUser = new Map();
const rateLimitStore = new Map();

function nowIso() {
  return new Date().toISOString();
}

function sendJson(res, status, data, headers = {}) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    ...headers
  });
  res.end(body);
}

function sendHtml(res, html) {
  res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
  res.end(html);
}

function redirect(res, location) {
  res.writeHead(302, { Location: location });
  res.end();
}

function parseCookies(req) {
  const header = req.headers.cookie || '';
  const out = {};
  header.split(';').forEach((part) => {
    const idx = part.indexOf('=');
    if (idx <= 0) return;
    const key = part.slice(0, idx).trim();
    const value = decodeURIComponent(part.slice(idx + 1).trim());
    out[key] = value;
  });
  return out;
}

function setSessionCookie(res, sid) {
  const attrs = [
    `${SESSION_COOKIE}=${encodeURIComponent(sid)}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Lax',
    `Max-Age=${SESSION_MAX_AGE_SEC}`
  ];
  if (process.env.NODE_ENV === 'production') attrs.push('Secure');
  res.setHeader('Set-Cookie', attrs.join('; '));
}

function clearSessionCookie(res) {
  const attrs = [
    `${SESSION_COOKIE}=`,
    'Path=/',
    'HttpOnly',
    'SameSite=Lax',
    'Max-Age=0'
  ];
  if (process.env.NODE_ENV === 'production') attrs.push('Secure');
  res.setHeader('Set-Cookie', attrs.join('; '));
}

async function readJsonBody(req) {
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  if (!chunks.length) return {};
  const text = Buffer.concat(chunks).toString('utf8');
  if (!text.trim()) return {};
  try {
    return JSON.parse(text);
  } catch {
    throw new Error('Invalid JSON body');
  }
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function getIp(req) {
  const xff = req.headers['x-forwarded-for'];
  if (typeof xff === 'string' && xff) return xff.split(',')[0].trim();
  return req.socket?.remoteAddress || '';
}

function getUserAgent(req) {
  return String(req.headers['user-agent'] || '').slice(0, 300);
}

function parseNullableInt(value) {
  if (value === null || value === undefined || value === '') return null;
  const n = Number(value);
  if (!Number.isFinite(n) || n < 0) return null;
  return Math.floor(n);
}

function createToken(bytes = 24) {
  return crypto.randomBytes(bytes).toString('hex');
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return `scrypt:${salt}:${hash}`;
}

function verifyPassword(password, encoded) {
  try {
    const [algo, salt, hash] = String(encoded || '').split(':');
    if (algo !== 'scrypt' || !salt || !hash) return false;
    const candidate = crypto.scryptSync(password, salt, 64).toString('hex');
    return crypto.timingSafeEqual(Buffer.from(candidate, 'hex'), Buffer.from(hash, 'hex'));
  } catch {
    return false;
  }
}

function generatePassword() {
  return crypto.randomBytes(9).toString('base64url');
}

function checkRateLimit(key, limit, windowMs) {
  const now = Date.now();
  const row = rateLimitStore.get(key);
  if (!row || row.resetAt <= now) {
    rateLimitStore.set(key, { count: 1, resetAt: now + windowMs });
    return { allowed: true, remaining: limit - 1 };
  }
  if (row.count >= limit) {
    return { allowed: false, retryAfterSec: Math.ceil((row.resetAt - now) / 1000) };
  }
  row.count += 1;
  return { allowed: true, remaining: limit - row.count };
}

function ensureDbDir() {
  fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });
}

function initialDb() {
  return {
    counters: { user: 0, usage: 0 },
    users: [],
    sessions: [],
    usage: []
  };
}

ensureDbDir();
let db = initialDb();
if (fs.existsSync(DB_PATH)) {
  try {
    db = JSON.parse(fs.readFileSync(DB_PATH, 'utf8'));
  } catch {
    db = initialDb();
  }
}
if (!db.counters) db.counters = { user: 0, usage: 0 };
if (!Array.isArray(db.users)) db.users = [];
if (!Array.isArray(db.sessions)) db.sessions = [];
if (!Array.isArray(db.usage)) db.usage = [];

function persistDb() {
  const tmp = `${DB_PATH}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(db, null, 2));
  fs.renameSync(tmp, DB_PATH);
}

function nextCounter(key) {
  db.counters[key] = (db.counters[key] || 0) + 1;
  return db.counters[key];
}

function sanitizeUser(user) {
  return {
    id: user.id,
    login: user.login,
    role: user.role,
    blocked: !!user.blocked,
    daily_limit: user.daily_limit ?? null,
    session_limit: user.session_limit ?? null,
    image_limit_daily: user.image_limit_daily ?? null,
    video_limit_daily: user.video_limit_daily ?? null,
    created_at: user.created_at,
    updated_at: user.updated_at,
    last_seen_at: user.last_seen_at || null
  };
}

function findUserByLogin(login) {
  return db.users.find((u) => u.login === login) || null;
}

function findUserById(id) {
  return db.users.find((u) => u.id === id) || null;
}

function findSessionById(id) {
  return db.sessions.find((s) => s.id === id) || null;
}

function getStartOfDay() {
  const d = new Date();
  d.setHours(0, 0, 0, 0);
  return d;
}

function countUsage({ userId = null, sessionId = null, type = null, status = 'success', since = null }) {
  return db.usage.reduce((acc, row) => {
    if (userId !== null && row.user_id !== userId) return acc;
    if (sessionId !== null && row.session_id !== sessionId) return acc;
    if (type !== null && row.type !== type) return acc;
    if (status !== null && row.status !== status) return acc;
    if (since && new Date(row.created_at) < since) return acc;
    return acc + 1;
  }, 0);
}

function sessionStatus(session) {
  const last = new Date(session.last_seen_at).getTime();
  return session.active && Date.now() - last <= 30_000 ? 'online' : 'offline';
}

function getAuthContext(req) {
  const cookies = parseCookies(req);
  const sid = cookies[SESSION_COOKIE];
  if (!sid) return null;
  const session = findSessionById(sid);
  if (!session || !session.active) return null;
  const user = findUserById(session.user_id);
  if (!user) return null;
  return { session, user };
}

function touchSession(ctx, req) {
  const now = nowIso();
  ctx.session.last_seen_at = now;
  ctx.session.ip = getIp(req);
  ctx.session.user_agent = getUserAgent(req);
  ctx.user.last_seen_at = now;
  persistDb();
}

function requireAuth(req, res, { touch = true } = {}) {
  const ctx = getAuthContext(req);
  if (!ctx) {
    sendJson(res, 401, { error: 'Unauthorized' });
    return null;
  }
  if (touch) touchSession(ctx, req);
  return ctx;
}

function requireAdmin(req, res) {
  const ctx = requireAuth(req, res);
  if (!ctx) return null;
  if (ctx.user.role !== 'ADMIN') {
    sendJson(res, 403, { error: 'Forbidden' });
    return null;
  }
  return ctx;
}

function createSessionForUser(user, req) {
  const now = nowIso();
  const session = {
    id: createToken(24),
    user_id: user.id,
    created_at: now,
    last_seen_at: now,
    ip: getIp(req),
    user_agent: getUserAgent(req),
    active: true,
    session_limit_override: null
  };
  db.sessions.push(session);
  user.last_seen_at = now;
  persistDb();
  return session;
}

function invalidateUserSessions(userId) {
  db.sessions.forEach((s) => {
    if (s.user_id === userId) s.active = false;
  });
  persistDb();
}

function checkGenerationLimits(user, session, type) {
  if (user.blocked) {
    return { ok: false, message: 'Пользователь заблокирован администратором.' };
  }

  const sessionLimit = session.session_limit_override ?? user.session_limit ?? null;
  const dayStart = getStartOfDay();
  const generatedSession = countUsage({ sessionId: session.id, status: 'success' });
  const generatedToday = countUsage({ userId: user.id, status: 'success', since: dayStart });
  const generatedTypeToday = countUsage({ userId: user.id, status: 'success', type, since: dayStart });

  if (sessionLimit !== null && generatedSession >= sessionLimit) {
    return { ok: false, message: 'Лимит исчерпан, обратитесь к администратору.' };
  }
  if (user.daily_limit !== null && user.daily_limit !== undefined && generatedToday >= user.daily_limit) {
    return { ok: false, message: 'Лимит исчерпан, обратитесь к администратору.' };
  }

  const typeLimit = type === 'image' ? user.image_limit_daily : user.video_limit_daily;
  if (typeLimit !== null && typeLimit !== undefined && generatedTypeToday >= typeLimit) {
    return { ok: false, message: 'Лимит исчерпан, обратитесь к администратору.' };
  }

  return { ok: true };
}

async function withUserConcurrency(user, fn) {
  const max = user.role === 'ADMIN' ? 2 : 1;
  const current = inFlightByUser.get(user.id) || 0;
  if (current >= max) {
    throw new Error('Параллельный лимит исчерпан. Дождитесь завершения текущей генерации.');
  }
  inFlightByUser.set(user.id, current + 1);
  try {
    return await fn();
  } finally {
    const left = (inFlightByUser.get(user.id) || 1) - 1;
    if (left <= 0) inFlightByUser.delete(user.id);
    else inFlightByUser.set(user.id, left);
  }
}

function recordUsage({ userId, sessionId, type, status, durationMs, errorMessage = null }) {
  db.usage.push({
    id: nextCounter('usage'),
    user_id: userId,
    session_id: sessionId,
    type,
    status,
    created_at: nowIso(),
    duration_ms: durationMs,
    error_message: errorMessage
  });
  persistDb();
}

async function callXai(pathname, { method = 'GET', body = null } = {}) {
  const headers = { Authorization: `Bearer ${XAI_API_KEY}` };
  if (body !== null) headers['Content-Type'] = 'application/json';
  const res = await fetch(`${XAI_BASE}${pathname}`, {
    method,
    headers,
    body: body !== null ? JSON.stringify(body) : undefined
  });
  const text = await res.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    json = null;
  }
  return { res, text, json };
}

function classifyApiError(status, payload, rawText) {
  const msg = payload?.error?.message || payload?.message || rawText || '';
  const full = String(msg).toLowerCase();
  if (status === 401 || status === 403) return 'Неверный ключ API или нет доступа.';
  if (status === 429) return 'Лимит запросов/квота исчерпаны. Попробуйте позже.';
  if (full.includes('moderation') || full.includes('safety') || full.includes('policy')) return 'Контент заблокирован модерацией.';
  if (status >= 500) return 'Сервер xAI временно недоступен.';
  return msg || `Ошибка API (${status}).`;
}

async function handleGenerateImage(req, res, ctx) {
  if (!XAI_API_KEY) return sendJson(res, 500, { error: 'XAI_API_KEY missing on server.' });

  let body;
  try {
    body = await readJsonBody(req);
  } catch (e) {
    return sendJson(res, 400, { error: e.message });
  }

  const limitCheck = checkGenerationLimits(ctx.user, ctx.session, 'image');
  if (!limitCheck.ok) return sendJson(res, 403, { message: limitCheck.message });

  const payload = body?.payload || {};
  const hasReference = !!body?.hasReference || !!payload?.image || (Array.isArray(payload?.images) && payload.images.length > 0);
  const started = Date.now();

  try {
    const result = await withUserConcurrency(ctx.user, async () => {
      const attempts = hasReference
        ? ['/v1/images/edits', '/v1/image/edits']
        : ['/v1/image/generations', '/v1/images/generations'];

      let lastErr = null;
      for (const route of attempts) {
        const { res: upstreamRes, text, json } = await callXai(route, { method: 'POST', body: payload });
        if (upstreamRes.status === 404 || upstreamRes.status === 405) continue;
        if (!upstreamRes.ok) {
          lastErr = new Error(classifyApiError(upstreamRes.status, json, text));
          continue;
        }
        return json || {};
      }

      if (hasReference) {
        throw new Error('Референс-режим для изображений недоступен для вашего аккаунта/API (edits endpoint).');
      }
      throw lastErr || new Error('Не удалось выполнить генерацию изображения.');
    });

    recordUsage({
      userId: ctx.user.id,
      sessionId: ctx.session.id,
      type: 'image',
      status: 'success',
      durationMs: Date.now() - started
    });
    return sendJson(res, 200, { result });
  } catch (e) {
    recordUsage({
      userId: ctx.user.id,
      sessionId: ctx.session.id,
      type: 'image',
      status: 'failed',
      durationMs: Date.now() - started,
      errorMessage: String(e.message || e)
    });
    return sendJson(res, 500, { message: String(e.message || 'Image generation failed') });
  }
}

async function handleGenerateVideo(req, res, ctx) {
  if (!XAI_API_KEY) return sendJson(res, 500, { error: 'XAI_API_KEY missing on server.' });

  let body;
  try {
    body = await readJsonBody(req);
  } catch (e) {
    return sendJson(res, 400, { error: e.message });
  }

  const limitCheck = checkGenerationLimits(ctx.user, ctx.session, 'video');
  if (!limitCheck.ok) return sendJson(res, 403, { message: limitCheck.message });

  const payload = body?.payload || {};
  const started = Date.now();

  try {
    const result = await withUserConcurrency(ctx.user, async () => {
      const create = await callXai('/v1/videos/generations', { method: 'POST', body: payload });
      if (!create.res.ok) {
        throw new Error(classifyApiError(create.res.status, create.json, create.text));
      }
      const requestId = create.json?.request_id || create.json?.id;
      if (!requestId) throw new Error('API не вернул request_id для видео.');

      const timeoutMs = 8 * 60 * 1000;
      const pollStart = Date.now();
      while (true) {
        const poll = await callXai(`/v1/videos/${encodeURIComponent(requestId)}`, { method: 'GET' });
        if (poll.res.status === 202) {
          if (Date.now() - pollStart > timeoutMs) {
            throw new Error('Таймаут ожидания результата видео.');
          }
          await sleep(3000);
          continue;
        }
        if (!poll.res.ok) {
          throw new Error(classifyApiError(poll.res.status, poll.json, poll.text));
        }

        const videoUrl = poll.json?.video?.url || poll.json?.url;
        if (!videoUrl || poll.json?.respect_moderation === false) {
          throw new Error('Видео заблокировано модерацией или не вернулось из API.');
        }
        return poll.json || {};
      }
    });

    recordUsage({
      userId: ctx.user.id,
      sessionId: ctx.session.id,
      type: 'video',
      status: 'success',
      durationMs: Date.now() - started
    });
    return sendJson(res, 200, { result });
  } catch (e) {
    recordUsage({
      userId: ctx.user.id,
      sessionId: ctx.session.id,
      type: 'video',
      status: 'failed',
      durationMs: Date.now() - started,
      errorMessage: String(e.message || e)
    });
    return sendJson(res, 500, { message: String(e.message || 'Video generation failed') });
  }
}

function findFirstNumber(value) {
  if (typeof value === 'number' && Number.isFinite(value)) return value;
  if (typeof value === 'string') {
    const n = Number(value);
    if (Number.isFinite(n)) return n;
  }
  if (value && typeof value === 'object') return findFirstNumber(value.val);
  return null;
}

function normalizeCurrencyAmount(n) {
  if (Number.isInteger(n)) return n / 100;
  return n;
}

function extractBalance(payload) {
  const totalNum = findFirstNumber(payload?.total);
  if (totalNum !== null) return normalizeCurrencyAmount(Math.abs(totalNum));

  const directCandidates = [
    payload?.balance,
    payload?.current_balance,
    payload?.available_balance,
    payload?.prepaid_balance,
    payload?.data?.balance,
    payload?.data?.current_balance,
    payload?.data?.available_balance,
    payload?.data?.prepaid_balance
  ];
  for (const candidate of directCandidates) {
    const num = findFirstNumber(candidate);
    if (num !== null) return normalizeCurrencyAmount(num);
  }
  return null;
}

function extractCurrency(payload) {
  return payload?.currency || payload?.data?.currency || 'USD';
}

async function handleBillingBalance(res) {
  if (!XAI_MANAGEMENT_API_KEY || !XAI_TEAM_ID) {
    return sendJson(res, 503, {
      configured: false,
      error: 'XAI_MANAGEMENT_API_KEY or XAI_TEAM_ID is missing on server.'
    });
  }

  const url = `${XAI_MANAGEMENT_BASE}/v1/billing/teams/${encodeURIComponent(XAI_TEAM_ID)}/prepaid/balance`;
  try {
    const upstream = await fetch(url, {
      method: 'GET',
      headers: { Authorization: `Bearer ${XAI_MANAGEMENT_API_KEY}` }
    });

    const text = await upstream.text();
    let payload = null;
    try {
      payload = JSON.parse(text);
    } catch {
      payload = { raw: text };
    }

    if (!upstream.ok) {
      return sendJson(res, upstream.status, {
        configured: true,
        error: payload?.error?.message || payload?.message || `Management API error (${upstream.status})`
      });
    }

    return sendJson(
      res,
      200,
      {
        configured: true,
        balance: extractBalance(payload),
        currency: extractCurrency(payload),
        team_id: XAI_TEAM_ID,
        raw_total_val: payload?.total?.val ?? null,
        fetched_at: nowIso()
      },
      { 'Cache-Control': 'no-store' }
    );
  } catch (e) {
    return sendJson(res, 502, { configured: true, error: `Management API fetch failed: ${e.message}` });
  }
}

function parsePath(urlStr) {
  try {
    const u = new URL(urlStr, 'http://localhost');
    return { pathname: u.pathname, searchParams: u.searchParams };
  } catch {
    return { pathname: '/', searchParams: new URLSearchParams() };
  }
}

function findUserByParamId(idParam) {
  const id = Number(idParam);
  if (!Number.isFinite(id)) return null;
  return findUserById(id);
}

async function handleAdminUsers(req, res) {
  const ctx = requireAdmin(req, res);
  if (!ctx) return;

  if (req.method === 'GET') {
    const dayStart = getStartOfDay();
    const guests = db.users
      .filter((u) => u.role === 'GUEST')
      .map((u) => ({
        ...sanitizeUser(u),
        generations_today: countUsage({ userId: u.id, status: 'success', since: dayStart }),
        total_generations: countUsage({ userId: u.id, status: 'success' }),
        last_seen: u.last_seen_at || null
      }))
      .sort((a, b) => String(b.created_at).localeCompare(String(a.created_at)));
    return sendJson(res, 200, { users: guests });
  }

  if (req.method === 'POST') {
    let body;
    try {
      body = await readJsonBody(req);
    } catch (e) {
      return sendJson(res, 400, { error: e.message });
    }

    let login = String(body.login || '').trim();
    let generatedPassword = null;
    if (!login) {
      do {
        login = `guest-${createToken(3)}`;
      } while (findUserByLogin(login));
    }
    if (findUserByLogin(login)) return sendJson(res, 409, { error: 'Login already exists.' });

    let password = String(body.password || '').trim();
    if (!password) {
      password = generatePassword();
      generatedPassword = password;
    }

    const now = nowIso();
    const user = {
      id: nextCounter('user'),
      login,
      password_hash: hashPassword(password),
      role: 'GUEST',
      blocked: false,
      daily_limit: parseNullableInt(body.daily_limit),
      session_limit: parseNullableInt(body.session_limit),
      image_limit_daily: parseNullableInt(body.image_limit_daily),
      video_limit_daily: parseNullableInt(body.video_limit_daily),
      created_at: now,
      updated_at: now,
      last_seen_at: null
    };
    db.users.push(user);
    persistDb();
    return sendJson(res, 201, { user: sanitizeUser(user), generated_password: generatedPassword });
  }

  return sendJson(res, 405, { error: 'Method not allowed' });
}

async function handleAdminUserAction(req, res, pathname) {
  const ctx = requireAdmin(req, res);
  if (!ctx) return;

  let m = pathname.match(/^\/api\/admin\/users\/(\d+)\/reset-password$/);
  if (m && req.method === 'POST') {
    const user = findUserByParamId(m[1]);
    if (!user || user.role !== 'GUEST') return sendJson(res, 404, { error: 'User not found' });
    const password = generatePassword();
    user.password_hash = hashPassword(password);
    user.updated_at = nowIso();
    persistDb();
    return sendJson(res, 200, { password });
  }

  m = pathname.match(/^\/api\/admin\/users\/(\d+)\/block$/);
  if (m && req.method === 'POST') {
    const user = findUserByParamId(m[1]);
    if (!user || user.role !== 'GUEST') return sendJson(res, 404, { error: 'User not found' });
    const body = await readJsonBody(req).catch(() => ({}));
    user.blocked = !!body.blocked;
    user.updated_at = nowIso();
    if (user.blocked) invalidateUserSessions(user.id);
    persistDb();
    return sendJson(res, 200, { user: sanitizeUser(user) });
  }

  m = pathname.match(/^\/api\/admin\/users\/(\d+)\/limits$/);
  if (m && req.method === 'POST') {
    const user = findUserByParamId(m[1]);
    if (!user || user.role !== 'GUEST') return sendJson(res, 404, { error: 'User not found' });
    const body = await readJsonBody(req).catch(() => ({}));
    user.daily_limit = parseNullableInt(body.daily_limit);
    user.session_limit = parseNullableInt(body.session_limit);
    user.image_limit_daily = parseNullableInt(body.image_limit_daily);
    user.video_limit_daily = parseNullableInt(body.video_limit_daily);
    user.updated_at = nowIso();
    persistDb();
    return sendJson(res, 200, { user: sanitizeUser(user) });
  }

  m = pathname.match(/^\/api\/admin\/users\/(\d+)\/invalidate-sessions$/);
  if (m && req.method === 'POST') {
    const user = findUserByParamId(m[1]);
    if (!user || user.role !== 'GUEST') return sendJson(res, 404, { error: 'User not found' });
    invalidateUserSessions(user.id);
    return sendJson(res, 200, { ok: true });
  }

  m = pathname.match(/^\/api\/admin\/users\/(\d+)$/);
  if (m && req.method === 'DELETE') {
    const user = findUserByParamId(m[1]);
    if (!user || user.role !== 'GUEST') return sendJson(res, 404, { error: 'User not found' });
    db.users = db.users.filter((u) => u.id !== user.id);
    db.sessions = db.sessions.filter((s) => s.user_id !== user.id);
    db.usage = db.usage.filter((u) => u.user_id !== user.id);
    persistDb();
    return sendJson(res, 200, { ok: true });
  }

  return sendJson(res, 404, { error: 'Not found' });
}

async function handleAdminSessions(req, res, pathname) {
  const ctx = requireAdmin(req, res);
  if (!ctx) return;

  if (pathname === '/api/admin/sessions' && req.method === 'GET') {
    const dayStart = getStartOfDay();
    const sessions = db.sessions
      .filter((s) => s.active)
      .map((s) => {
        const user = findUserById(s.user_id);
        const total = countUsage({ sessionId: s.id, status: 'success' });
        const image = countUsage({ sessionId: s.id, status: 'success', type: 'image' });
        const video = countUsage({ sessionId: s.id, status: 'success', type: 'video' });
        const today = user ? countUsage({ userId: user.id, status: 'success', since: dayStart }) : 0;
        return {
          session_id: s.id,
          user_id: s.user_id,
          login: user?.login || 'unknown',
          role: user?.role || 'unknown',
          ip: s.ip,
          user_agent: s.user_agent,
          started_at: s.created_at,
          last_seen_at: s.last_seen_at,
          generations_this_session: total,
          generations_image: image,
          generations_video: video,
          generations_today: today,
          status: sessionStatus(s),
          session_limit_override: s.session_limit_override ?? null
        };
      })
      .sort((a, b) => String(b.last_seen_at).localeCompare(String(a.last_seen_at)));
    return sendJson(res, 200, { sessions });
  }

  let m = pathname.match(/^\/api\/admin\/sessions\/([a-f0-9]+)\/terminate$/);
  if (m && req.method === 'POST') {
    const session = findSessionById(m[1]);
    if (!session) return sendJson(res, 404, { error: 'Session not found' });
    session.active = false;
    persistDb();
    return sendJson(res, 200, { ok: true });
  }

  m = pathname.match(/^\/api\/admin\/sessions\/([a-f0-9]+)\/limit$/);
  if (m && req.method === 'POST') {
    const session = findSessionById(m[1]);
    if (!session) return sendJson(res, 404, { error: 'Session not found' });
    const body = await readJsonBody(req).catch(() => ({}));
    session.session_limit_override = parseNullableInt(body.session_limit_override);
    persistDb();
    return sendJson(res, 200, { ok: true, session_limit_override: session.session_limit_override });
  }

  m = pathname.match(/^\/api\/admin\/sessions\/([a-f0-9]+)\/block-user$/);
  if (m && req.method === 'POST') {
    const session = findSessionById(m[1]);
    if (!session) return sendJson(res, 404, { error: 'Session not found' });
    const user = findUserById(session.user_id);
    if (!user) return sendJson(res, 404, { error: 'User not found' });
    user.blocked = true;
    user.updated_at = nowIso();
    invalidateUserSessions(user.id);
    return sendJson(res, 200, { ok: true });
  }

  return sendJson(res, 404, { error: 'Not found' });
}

async function handleAdminUsage(req, res, searchParams) {
  const ctx = requireAdmin(req, res);
  if (!ctx) return;

  const userFilter = (searchParams.get('user') || '').trim();
  const typeFilter = (searchParams.get('type') || '').trim();
  const statusFilter = (searchParams.get('status') || '').trim();
  const dateFilter = (searchParams.get('date') || '').trim();

  let userIdFilter = null;
  if (userFilter) {
    const user = findUserByLogin(userFilter);
    if (!user) return sendJson(res, 200, { usage: [] });
    userIdFilter = user.id;
  }

  let since = null;
  let until = null;
  if (dateFilter) {
    const d = new Date(`${dateFilter}T00:00:00`);
    if (!Number.isNaN(d.getTime())) {
      since = d;
      until = new Date(d.getTime() + 24 * 60 * 60 * 1000);
    }
  }

  const rows = db.usage
    .filter((u) => {
      if (userIdFilter !== null && u.user_id !== userIdFilter) return false;
      if (typeFilter && u.type !== typeFilter) return false;
      if (statusFilter && u.status !== statusFilter) return false;
      if (since) {
        const t = new Date(u.created_at);
        if (t < since || t >= until) return false;
      }
      return true;
    })
    .sort((a, b) => String(b.created_at).localeCompare(String(a.created_at)))
    .slice(0, 500)
    .map((u) => ({
      ...u,
      login: findUserById(u.user_id)?.login || 'unknown'
    }));

  return sendJson(res, 200, { usage: rows });
}

function getLanUrls(port) {
  const urls = [];
  const nets = os.networkInterfaces();
  for (const entries of Object.values(nets)) {
    if (!entries) continue;
    for (const info of entries) {
      if (info.family === 'IPv4' && !info.internal) urls.push(`http://${info.address}:${port}`);
    }
  }
  return urls;
}

const STATIC_MIME = {
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.webp': 'image/webp',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8'
};

function serveStatic(req, res, pathname) {
  const cwd = process.cwd();
  if (!pathname || pathname === '/' || pathname.startsWith('/api/')) return false;
  const safeRelative = pathname.replace(/^\/+/, '');
  const filePath = path.resolve(cwd, safeRelative);
  if (!filePath.startsWith(cwd + path.sep)) {
    sendJson(res, 403, { error: 'Forbidden path' });
    return true;
  }
  if (!fs.existsSync(filePath) || !fs.statSync(filePath).isFile()) return false;

  const ext = path.extname(filePath).toLowerCase();
  const contentType = STATIC_MIME[ext] || 'application/octet-stream';
  fs.readFile(filePath, (err, data) => {
    if (err) return sendJson(res, 500, { error: 'Failed to read static file' });
    res.writeHead(200, { 'Content-Type': contentType });
    res.end(data);
  });
  return true;
}

const indexHtmlPath = path.join(process.cwd(), 'index.html');
function serveIndex(res) {
  fs.readFile(indexHtmlPath, (err, data) => {
    if (err) return sendJson(res, 500, { error: 'Failed to read index.html' });
    sendHtml(res, data);
  });
}

function handlePageRoute(req, res, pathname) {
  const ctx = getAuthContext(req);
  const isAuthed = !!ctx;
  const isAdmin = ctx?.user?.role === 'ADMIN';

  if (pathname === '/') {
    redirect(res, isAuthed ? '/app' : '/login');
    return true;
  }
  if (pathname === '/login') {
    if (isAuthed) redirect(res, '/app');
    else serveIndex(res);
    return true;
  }
  if (pathname === '/app') {
    if (!isAuthed) redirect(res, '/login');
    else serveIndex(res);
    return true;
  }
  if (pathname === '/admin') {
    if (!isAuthed) redirect(res, '/login');
    else if (!isAdmin) redirect(res, '/app');
    else serveIndex(res);
    return true;
  }
  if (pathname === '/index.html') {
    redirect(res, isAuthed ? '/app' : '/login');
    return true;
  }
  if (!path.extname(pathname)) {
    redirect(res, isAuthed ? '/app' : '/login');
    return true;
  }
  return false;
}

function bootstrapAdmin() {
  const existingAdmin = db.users.find((u) => u.role === 'ADMIN');
  if (existingAdmin) return;

  const login = ADMIN_LOGIN || 'admin';
  const password = ADMIN_PASSWORD || generatePassword();
  const now = nowIso();
  db.users.push({
    id: nextCounter('user'),
    login,
    password_hash: hashPassword(password),
    role: 'ADMIN',
    blocked: false,
    daily_limit: null,
    session_limit: null,
    image_limit_daily: null,
    video_limit_daily: null,
    created_at: now,
    updated_at: now,
    last_seen_at: null
  });
  persistDb();
  console.log(`Bootstrap admin created: login=${login}`);
  if (!ADMIN_PASSWORD) {
    console.log(`Bootstrap admin password (one-time): ${password}`);
  }
}

bootstrapAdmin();

async function handleRequest(req, res) {
  const { pathname, searchParams } = parsePath(req.url || '/');

  try {
    if (pathname === '/api/auth/login' && req.method === 'POST') {
      const rl = checkRateLimit(`login:${getIp(req)}`, 10, 60_000);
      if (!rl.allowed) return sendJson(res, 429, { error: 'Too many login attempts.' });

      const body = await readJsonBody(req).catch(() => null);
      if (!body) return sendJson(res, 400, { error: 'Invalid JSON body' });

      const login = String(body.login || '').trim();
      const password = String(body.password || '');
      const user = findUserByLogin(login);
      if (!user || !verifyPassword(password, user.password_hash)) {
        return sendJson(res, 401, { error: 'Invalid credentials' });
      }
      if (user.blocked) return sendJson(res, 403, { error: 'User is blocked by admin.' });

      const session = createSessionForUser(user, req);
      setSessionCookie(res, session.id);
      return sendJson(res, 200, { user: sanitizeUser(user) });
    }

    if (pathname === '/api/auth/logout' && req.method === 'POST') {
      const ctx = getAuthContext(req);
      if (ctx) {
        ctx.session.active = false;
        persistDb();
      }
      clearSessionCookie(res);
      return sendJson(res, 200, { ok: true });
    }

    if (pathname === '/api/auth/me' && req.method === 'GET') {
      const ctx = getAuthContext(req);
      if (!ctx) return sendJson(res, 401, { error: 'Unauthorized' });
      touchSession(ctx, req);
      return sendJson(res, 200, { user: sanitizeUser(ctx.user) });
    }

    if (pathname === '/api/session/heartbeat' && req.method === 'POST') {
      const ctx = requireAuth(req, res, { touch: false });
      if (!ctx) return;
      const rl = checkRateLimit(`hb:${ctx.session.id}`, 180, 60_000);
      if (!rl.allowed) return sendJson(res, 429, { error: 'Too many heartbeats.' });
      touchSession(ctx, req);
      return sendJson(res, 200, { ok: true, online: true });
    }

    if (pathname === '/api/generate/image' && req.method === 'POST') {
      const ctx = requireAuth(req, res);
      if (!ctx) return;
      return await handleGenerateImage(req, res, ctx);
    }

    if (pathname === '/api/generate/video' && req.method === 'POST') {
      const ctx = requireAuth(req, res);
      if (!ctx) return;
      return await handleGenerateVideo(req, res, ctx);
    }

    if (pathname === '/api/billing/balance' && req.method === 'GET') {
      const ctx = requireAuth(req, res);
      if (!ctx) return;
      return await handleBillingBalance(res);
    }

    if (pathname === '/api/admin/users') {
      return await handleAdminUsers(req, res);
    }

    if (pathname.startsWith('/api/admin/users/')) {
      return await handleAdminUserAction(req, res, pathname);
    }

    if (pathname === '/api/admin/sessions' || pathname.startsWith('/api/admin/sessions/')) {
      return await handleAdminSessions(req, res, pathname);
    }

    if (pathname === '/api/admin/usage' && req.method === 'GET') {
      return await handleAdminUsage(req, res, searchParams);
    }

    if (handlePageRoute(req, res, pathname)) return;
    if (serveStatic(req, res, pathname)) return;

    return sendJson(res, 404, { error: 'Not found' });
  } catch (e) {
    return sendJson(res, 500, { error: String(e.message || e) });
  }
}

function createServer() {
  return http.createServer(handleRequest);
}

function startServer() {
  const server = createServer();
  server.listen(PORT, HOST, () => {
    console.log(`Server running at http://localhost:${PORT}`);
    if (HOST === '0.0.0.0') {
      const lanUrls = getLanUrls(PORT);
      if (lanUrls.length) {
        console.log('LAN URLs (for mobile):');
        lanUrls.forEach((u) => console.log(`  - ${u}`));
      }
    }
    console.log(`DB path: ${DB_PATH}`);
    if (process.env.VERCEL) {
      console.log('VERCEL runtime detected: local file DB is ephemeral.');
    }
    console.log(`Billing env: XAI_MANAGEMENT_API_KEY=${XAI_MANAGEMENT_API_KEY ? 'set' : 'missing'}, XAI_TEAM_ID=${XAI_TEAM_ID ? 'set' : 'missing'}`);
  });
  return server;
}

if (require.main === module) {
  startServer();
}

module.exports = {
  handleRequest,
  createServer,
  startServer
};
