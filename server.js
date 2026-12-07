#!/usr/bin/env node
/* BOUAZIZ AUTO — shared-data server (zero dependencies, Node >= 18)
 * - serves the app (auto-picks the Mobile or PC edition) and stores ONE shared database for all devices
 * - login = email + password, then a 6-digit code emailed to the employee (SMTP)
 */
'use strict';
const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto'), net = require('net'), tls = require('tls');

const PORT = +process.env.PORT || 3000;
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const PUB = path.join(__dirname, 'public');
const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || 'salaheddinebouaziz@gmail.com').toLowerCase();
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'bouaziz.Autodz03';
const SMTP = { host: process.env.SMTP_HOST, port: +process.env.SMTP_PORT || 465, user: process.env.SMTP_USER, pass: (process.env.SMTP_PASS || '').replace(/\s+/g, ''), from: process.env.SMTP_FROM || process.env.SMTP_USER };
const DEV_SHOW_CODE = process.env.DEV_SHOW_CODE === '1';
const MAX_BODY = 40 * 1024 * 1024;
fs.mkdirSync(DATA_DIR, { recursive: true });

/* ---------- tiny JSON store (atomic writes) ---------- */
const file = n => path.join(DATA_DIR, n);
function readJSON(n, d) { try { return JSON.parse(fs.readFileSync(file(n), 'utf8')); } catch (e) { return d; } }
function writeJSON(n, v) { const tmp = file(n) + '.tmp'; fs.writeFileSync(tmp, JSON.stringify(v)); fs.renameSync(tmp, file(n)); }
let DB = readJSON('state.json', { rev: 0, state: null });
let SECRETS = readJSON('secrets.json', {});
let SESSIONS = readJSON('sessions.json', {});
const OTP = new Map();      // pending code logins
const HITS = new Map();     // rate limiting

/* ---------- passwords (scrypt) ---------- */
function mkSecret(pw) { const salt = crypto.randomBytes(16).toString('hex'); return { salt, hash: crypto.scryptSync(pw, salt, 64).toString('hex') }; }
function okSecret(sec, pw) { if (!sec) return false; const h = crypto.scryptSync(String(pw), sec.salt, 64); const b = Buffer.from(sec.hash, 'hex'); return b.length === h.length && crypto.timingSafeEqual(b, h); }
if (!SECRETS.e1) { SECRETS.e1 = mkSecret(ADMIN_PASSWORD); writeJSON('secrets.json', SECRETS); }

/* ---------- helpers ---------- */
const empByEmail = em => DB.state && (DB.state.employees || []).find(e => String(e.email).toLowerCase() === em);
const empById = id => DB.state ? (DB.state.employees || []).find(e => e.id === id) : (id === 'e1' ? { id: 'e1', email: ADMIN_EMAIL, active: true, role: 'admin', name: 'Admin' } : null);
function limited(key, max, ms) {
  const now = Date.now(), a = (HITS.get(key) || []).filter(t => now - t < ms); a.push(now); HITS.set(key, a); return a.length > max;
}
const mask = em => em.replace(/^(.).*(@.*)$/, (m, a, b) => a + '•••' + b);
function send(res, code, obj, headers) { const b = JSON.stringify(obj); res.writeHead(code, Object.assign({ 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' }, headers)); res.end(b); }
function body(req) {
  return new Promise((ok, no) => { let n = 0; const ch = []; req.on('data', c => { n += c.length; if (n > MAX_BODY) { no(new Error('too large')); req.destroy(); } else ch.push(c); }); req.on('end', () => { try { ok(ch.length ? JSON.parse(Buffer.concat(ch).toString('utf8')) : {}); } catch (e) { no(new Error('bad json')); } }); req.on('error', no); });
}
function authUser(req) {
  const m = /^Bearer (\w{32,})$/.exec(req.headers.authorization || ''); if (!m) return null;
  const s = SESSIONS[m[1]]; if (!s || s.exp < Date.now()) return null;
  const e = empById(s.uid); return e && e.active !== false ? Object.assign({ token: m[1] }, e) : null;
}
function saveSessions() { const now = Date.now(); Object.keys(SESSIONS).forEach(k => SESSIONS[k].exp < now && delete SESSIONS[k]); writeJSON('sessions.json', SESSIONS); }

/* ---------- SMTP: implicit TLS (port 465), STARTTLS (port 587) or plain (local test relay) ---------- */
function sendMail(to, subject, text) {
  return new Promise((resolve, reject) => {
    if (!SMTP.host) return reject(new Error('SMTP_HOST is not set'));
    if (!SMTP.user || !SMTP.pass) return reject(new Error('SMTP_USER / SMTP_PASS are not set'));
    const mode = process.env.SMTP_SECURE === 'false' ? 'plain' : (process.env.SMTP_SECURE === 'starttls' || SMTP.port === 587) ? 'starttls' : 'tls';
    let sock = mode === 'tls' ? tls.connect(SMTP.port, SMTP.host, { servername: SMTP.host }) : net.connect(SMTP.port, SMTP.host);
    let done = false, acc = '', waiter = null;
    const fin = e => { if (done) return; done = true; try { sock.destroy(); } catch (x) {} e ? reject(e) : resolve(); };
    const hook = sk => { sk.setTimeout(20000, () => fin(new Error('SMTP timeout (check SMTP_HOST / SMTP_PORT)'))); sk.on('error', e => fin(new Error('SMTP connection: ' + e.message)));
      sk.on('data', d => { acc += d.toString(); pump(); }); };
    const pump = () => { let k; while (waiter && (k = acc.indexOf('\r\n')) >= 0) { const line = acc.slice(0, k); acc = acc.slice(k + 2); if (/^\d{3}-/.test(line)) continue; const w = waiter; waiter = null; w(line); } };
    const reply = () => new Promise(r => { waiter = r; pump(); });
    const cmd = async (c, exp) => { if (c !== null) sock.write(c + '\r\n'); const line = await reply(); if (!line.startsWith(exp)) throw new Error('SMTP says: ' + line); };
    const b64 = x => Buffer.from(x).toString('base64');
    (async () => {
      hook(sock);
      await cmd(null, '220'); await cmd('EHLO bouaziz', '250');
      if (mode === 'starttls') {
        await cmd('STARTTLS', '220'); acc = '';
        sock.removeAllListeners('data'); sock = tls.connect({ socket: sock, servername: SMTP.host }); hook(sock);
        await new Promise((ok, no) => { sock.once('secureConnect', ok); sock.once('error', no); });
        await cmd('EHLO bouaziz', '250');
      }
      await cmd('AUTH LOGIN', '334'); await cmd(b64(SMTP.user), '334'); await cmd(b64(SMTP.pass), '235');
      await cmd('MAIL FROM:<' + SMTP.from + '>', '250'); await cmd('RCPT TO:<' + to + '>', '250'); await cmd('DATA', '354');
      const msg = ['From: BOUAZIZ AUTO <' + SMTP.from + '>', 'To: ' + to, 'Subject: =?UTF-8?B?' + b64(subject) + '?=', 'MIME-Version: 1.0', 'Content-Type: text/plain; charset=UTF-8', 'Content-Transfer-Encoding: base64', '', b64(text).replace(/(.{76})/g, '$1\r\n')].join('\r\n');
      await cmd(msg + '\r\n.', '250'); sock.write('QUIT\r\n'); fin();
    })().catch(fin);
  });
}

/* ---------- routes ---------- */
async function api(req, res, url) {
  const ip = req.socket.remoteAddress || '?';
  const p = url.pathname;
  if (p === '/api/ping') return send(res, 200, { ok: true, server: true, rev: DB.rev, mail: !!SMTP.host });
  if (p === '/api/rev') { const u = authUser(req); return u ? send(res, 200, { rev: DB.rev }) : send(res, 401, { err: 'auth' }); }

  if (p === '/api/login' && req.method === 'POST') {
    const b = await body(req), em = String(b.email || '').trim().toLowerCase();
    if (limited('l:' + ip, 20, 15 * 60e3) || limited('l:' + em, 10, 15 * 60e3)) return send(res, 429, { err: 'tooMany' });
    let e = DB.state ? empByEmail(em) : (em === ADMIN_EMAIL ? empById('e1') : null);
    if (!e || !okSecret(SECRETS[e.id], b.password)) return send(res, 401, { err: 'badCreds' });
    if (e.active === false) return send(res, 403, { err: 'inactive' });
    const code = String(crypto.randomInt(0, 1e6)).padStart(6, '0'), pending = crypto.randomBytes(24).toString('hex');
    OTP.set(pending, { uid: e.id, code: crypto.createHash('sha256').update(code).digest('hex'), exp: Date.now() + 10 * 60e3, tries: 0 });
    let mailed = false;
    try { await sendMail(e.email, 'BOUAZIZ AUTO — ' + code, 'رمز الدخول إلى BOUAZIZ AUTO: ' + code + '\nCode de connexion BOUAZIZ AUTO : ' + code + '\n\nصالح 10 دقائق / Valable 10 minutes.\nإذا لم تطلبه تجاهل هذه الرسالة / Ignorez ce message si vous n’êtes pas à l’origine de cette demande.'); mailed = true; }
    catch (err) { console.error('[mail] FAILED to send to ' + e.email + ': ' + err.message); console.log('[otp] code for ' + e.email + ' = ' + code + '  (email not sent)'); }
    const local = /^(::1|127\.0\.0\.1|::ffff:127\.0\.0\.1)$/.test(ip);
    if (!mailed && !(DEV_SHOW_CODE && local)) { OTP.delete(pending); return send(res, 502, { err: 'mailFail' }); }
    return send(res, 200, { pending, to: mask(e.email), dev: !mailed && DEV_SHOW_CODE && local ? code : undefined });
  }
  if (p === '/api/verify' && req.method === 'POST') {
    const b = await body(req), o = OTP.get(String(b.pending || ''));
    if (limited('v:' + ip, 40, 15 * 60e3)) return send(res, 429, { err: 'tooMany' });
    if (!o || o.exp < Date.now()) { OTP.delete(b.pending); return send(res, 401, { err: 'expired' }); }
    if (++o.tries > 5) { OTP.delete(b.pending); return send(res, 401, { err: 'expired' }); }
    const h = crypto.createHash('sha256').update(String(b.code || '').trim()).digest('hex');
    if (h !== o.code) return send(res, 401, { err: 'badCode' });
    OTP.delete(b.pending);
    const token = crypto.randomBytes(32).toString('hex'); SESSIONS[token] = { uid: o.uid, exp: Date.now() + 30 * 864e5 }; saveSessions();
    return send(res, 200, { token, uid: o.uid });
  }
  const u = authUser(req);
  if (!u) return send(res, 401, { err: 'auth' });
  if (p === '/api/me') return send(res, 200, { uid: u.id });
  if (p === '/api/logout' && req.method === 'POST') { delete SESSIONS[u.token]; saveSessions(); return send(res, 200, { ok: true }); }
  if (p === '/api/state' && req.method === 'GET') return send(res, 200, { rev: DB.rev, state: DB.state });
  if (p === '/api/state' && req.method === 'PUT') {
    const b = await body(req);
    if (b.baseRev !== DB.rev) return send(res, 409, { err: 'conflict', rev: DB.rev, state: DB.state });
    const st = b.state; if (!st || typeof st !== 'object' || !Array.isArray(st.employees) || !Array.isArray(st.cars)) return send(res, 400, { err: 'badState' });
    if (!st.employees.some(e => e.role === 'admin' && e.active !== false)) return send(res, 400, { err: 'noAdmin' });
    if (!st.employees.some(e => e.id === u.id && e.active !== false) && DB.state) return send(res, 400, { err: 'selfLock' });
    const ids = new Set(st.employees.map(e => e.id));
    st.employees.forEach(e => { if (typeof e.pass === 'string' && e.pass.startsWith('plain:') && e.pass.length > 6) SECRETS[e.id] = mkSecret(e.pass.slice(6)); delete e.pass; });
    Object.keys(SECRETS).forEach(k => { if (!ids.has(k)) delete SECRETS[k]; });
    if (!SECRETS.e1 && ids.has('e1')) SECRETS.e1 = mkSecret(ADMIN_PASSWORD);
    DB = { rev: DB.rev + 1, state: st }; writeJSON('state.json', DB); writeJSON('secrets.json', SECRETS);
    Object.keys(SESSIONS).forEach(k => { if (!ids.has(SESSIONS[k].uid)) delete SESSIONS[k]; }); saveSessions();
    return send(res, 200, { rev: DB.rev });
  }
  if (p === '/api/password' && req.method === 'POST') {
    const b = await body(req);
    if (!okSecret(SECRETS[u.id], b.old)) return send(res, 403, { err: 'badOld' });
    if (String(b.new || '').length < 8) return send(res, 400, { err: 'short' });
    SECRETS[u.id] = mkSecret(String(b.new)); writeJSON('secrets.json', SECRETS); return send(res, 200, { ok: true });
  }
  return send(res, 404, { err: 'notFound' });
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x');
  res.setHeader('X-Content-Type-Options', 'nosniff'); res.setHeader('Referrer-Policy', 'no-referrer'); res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  try {
    if (url.pathname.startsWith('/api/')) return await api(req, res, url);
    if (req.method !== 'GET') { res.writeHead(405); return res.end(); }
    const mobile = /Mobi|Android|iPhone|iPad|iPod/i.test(req.headers['user-agent'] || '');
    const f = url.pathname === '/pc' ? 'pc.html' : url.pathname === '/mobile' ? 'mobile.html' : url.pathname === '/' ? (mobile ? 'mobile.html' : 'pc.html') : null;
    if (!f) { res.writeHead(404); return res.end('Not found'); }
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', 'Vary': 'User-Agent' });
    fs.createReadStream(path.join(PUB, f)).pipe(res);
  } catch (err) { send(res, err.message === 'too large' ? 413 : 400, { err: err.message }); }
});
server.listen(PORT, () => console.log('BOUAZIZ AUTO server on http://localhost:' + PORT + (SMTP.host ? '  (email codes via ' + SMTP.host + ')' : '  ⚠ SMTP not configured: codes are printed here, login will fail unless DEV_SHOW_CODE=1')));
