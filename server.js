'use strict';

/* 卡马杯 · 答题助手 · 服务端
 * 账号登录、有效期、按账号隔离的使用统计、题库服务端检索、第三方 API 代理、静态托管。
 * 仅使用 Node 内置模块。
 */
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const zlib = require('zlib');

const ROOT = __dirname;
const DATA = path.join(ROOT, 'data');
const ACC_PATH = path.join(DATA, 'accounts.json');
const PROG_PATH = path.join(DATA, 'progress.json');
const SESS_PATH = path.join(DATA, 'sessions.json');
const USAGE_PATH = path.join(DATA, 'usage.json');
const HISTORY_PATH = path.join(DATA, 'history.json');
const CONFIG_PATH = path.join(DATA, 'server-config.json');
const BANK_PATH = path.join(ROOT, 'questions');
const REFS_PATH = path.join(DATA, 'refs.jsonl');
const STATS_PATH = path.join(DATA, 'stats.json');
const PORT = Number(process.env.PORT || 3030);
const SESSION_DAYS = 7;
const EXPIRE_AT = Date.parse('2099-12-31T00:00:00+08:00');
const CONFIG = readJson(CONFIG_PATH, {});
const SECURITY_NOTICE = '本题库由作者参考官方示例题库，结合收集的练习资料整理、去重并校对而成。';
const BOT_UA = /curl|wget|python|scrapy|selenium|playwright|puppeteer|headless|bot|spider|crawler|httpclient|go-http|libwww|postman/i;
const banned = new Map();
const queryWindows = new Map();
const searchCache = new Map();
const SEARCH_CACHE_MAX = 400;
const RECORD_LIMIT = 24;

function readJson(p, fallback) {
  try { return JSON.parse(fs.readFileSync(p, 'utf8')); }
  catch (e) { return fallback; }
}
function writeJson(p, value) {
  fs.mkdirSync(path.dirname(p), { recursive: true });
  fs.writeFileSync(p, JSON.stringify(value, null, 2));
}
function pwHash(password, salt) {
  return crypto.scryptSync(String(password), salt, 32).toString('hex');
}
function randomPassword() {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789@#';
  let s = '';
  for (let i = 0; i < 14; i++) s += chars[crypto.randomInt(chars.length)];
  return s;
}
function safeEqual(a, b) {
  const x = Buffer.from(String(a), 'hex');
  const y = Buffer.from(String(b), 'hex');
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}
function accounts() { return readJson(ACC_PATH, []); }
function findAccount(username) {
  return accounts().find(a => a.username === username) || null;
}
function accountExpireAt(acc) {
  if (!acc || acc.role === 'admin') return Infinity;
  return acc.validUntil ? Date.parse(acc.validUntil) : EXPIRE_AT;
}
function expired(acc) {
  return !!acc && acc.role !== 'admin' && Date.now() >= accountExpireAt(acc);
}
function quotaOf(acc) {
  if (!acc || acc.role === 'admin') return 0;
  return Number(acc.maxSearches) || 0;
}
// 按中国时区取日期键，保证每天 0 点重置
function dayKey(t) {
  return new Date((t || Date.now()) + 8 * 3600 * 1000).toISOString().slice(0, 10);
}
function dailySearchCount(username) {
  const u = usageOf(username);
  const key = dayKey();
  if (u.daily && u.daily[key] != null) return Number(u.daily[key]) || 0;
  // 兼容旧数据：没有 daily 字段时，从事件里补算当天次数
  return (u.events || []).filter(e => e.type === 'search' && dayKey(e.t) === key).length;
}
function quotaReached(acc, username) {
  const max = quotaOf(acc);
  if (!max) return false;
  return dailySearchCount(username) >= max;
}
function sessionOf(req) {
  const cookie = req.headers.cookie || '';
  const m = cookie.match(/(?:^|;\s*)kmb_session=([^;]+)/);
  if (!m) return null;
  const sessions = readJson(SESS_PATH, {});
  const s = sessions[m[1]];
  if (!s) return null;
  const acc = findAccount(s.username);
  if (!acc || expired(acc) || Date.now() - (s.at || 0) > SESSION_DAYS * 86400000) {
    delete sessions[m[1]];
    writeJson(SESS_PATH, sessions);
    return null;
  }
  return { token: m[1], username: acc.username, nickname: acc.nickname, role: acc.role || 'user' };
}
function sendBody(res, code, body, headers, cookie) {
  const accept = String((res.req && res.req.headers['accept-encoding']) || '');
  let out = Buffer.isBuffer(body) ? body : Buffer.from(body, 'utf8');
  if (out.length > 2048 && /\bgzip\b/.test(accept)) {
    out = zlib.gzipSync(out);
    headers['Content-Encoding'] = 'gzip';
    headers['Vary'] = 'Accept-Encoding';
  }
  headers['Content-Length'] = out.length;
  if (cookie) headers['Set-Cookie'] = cookie;
  res.writeHead(code, headers);
  res.end(out);
}
function json(res, code, obj, cookie) {
  const headers = {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Robots-Tag': 'noindex,nofollow,noarchive,nosnippet',
    'X-Content-Usage-Notice': encodeURIComponent(SECURITY_NOTICE),
  };
  sendBody(res, code, JSON.stringify(Object.assign({ notice: SECURITY_NOTICE }, obj)), headers, cookie);
}
function isBanned(ip) {
  const until = banned.get(ip);
  if (!until) return false;
  if (Date.now() < until) return true;
  banned.delete(ip);
  return false;
}
function ban(ip, minutes) {
  if (ip) banned.set(ip, Date.now() + (minutes || 60) * 60000);
}
function sameOriginReferer(req) {
  const ref = req.headers.referer || req.headers.referrer || '';
  if (!ref) return false;
  const hosts = [req.headers['x-forwarded-host'], req.headers.host]
    .filter(Boolean).join(',').split(',').map(s => s.trim()).filter(Boolean);
  // WorkBuddy 网关把 Host 改成 127.0.0.1，用 x-wb-base-url 还原对外域名
  try {
    const base = req.headers['x-wb-base-url'];
    if (base) hosts.push(new URL(base).host);
  } catch (e) { }
  if (!hosts.length) return false;
  try { return hosts.indexOf(new URL(ref).host) > -1; }
  catch (e) { return false; }
}
function shareSuffix(req, u) {
  if (u.search) return u.search;
  const code = req.headers['x-wb-share-code'];
  return code ? '?sharecode=' + encodeURIComponent(code) : '';
}
function readBody(req) {
  return new Promise(resolve => {
    let raw = '';
    req.on('data', c => { raw += c; if (raw.length > 65536) req.destroy(); });
    req.on('end', () => { try { resolve(JSON.parse(raw || '{}')); } catch (e) { resolve({}); } });
  });
}
const MIME = {
  '.html': 'text/html; charset=utf-8', '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8', '.json': 'application/json; charset=utf-8',
  '.png': 'image/png', '.jpg': 'image/jpeg', '.svg': 'image/svg+xml', '.ico': 'image/x-icon',
};
function serveFile(res, rel) {
  const file = path.resolve(ROOT, '.' + rel);
  if (file !== ROOT && !file.startsWith(ROOT + path.sep)) { res.writeHead(403); res.end('Forbidden'); return; }
  fs.readFile(file, (err, buf) => {
    if (err) { res.writeHead(404); res.end('Not Found'); return; }
    const headers = {
      'Content-Type': MIME[path.extname(file).toLowerCase()] || 'application/octet-stream',
      'Cache-Control': path.extname(file).toLowerCase() === '.html' ? 'no-cache' : 'public, max-age=3600',
      'X-Robots-Tag': 'noindex,nofollow,noarchive,nosnippet',
      'X-Content-Usage-Notice': encodeURIComponent(SECURITY_NOTICE),
    };
    sendBody(res, 200, buf, headers);
  });
}

/* ---------- 限流 ---------- */
const buckets = new Map();
function limited(key, max, windowMs) {
  const now = Date.now();
  const b = buckets.get(key) || { start: now, n: 0 };
  if (now - b.start > windowMs) { b.start = now; b.n = 0; }
  b.n++;
  buckets.set(key, b);
  if (buckets.size > 5000) {
    for (const [k, v] of buckets) if (now - v.start > windowMs * 2) buckets.delete(k);
  }
  return b.n > max;
}

/* ---------- 使用统计 ---------- */
function blankUsage() {
  return { logins: 0, searches: 0, shots: 0, album: 0, lastLogin: 0, daily: {}, events: [] };
}
function usageOf(username) {
  const all = readJson(USAGE_PATH, {});
  return all[username] || blankUsage();
}
function logUsage(username, type, detail) {
  if (!username) return;
  const all = readJson(USAGE_PATH, {});
  const u = all[username] || blankUsage();
  const t = Date.now();
  if (type === 'login') { u.logins++; u.lastLogin = t; }
  else if (type === 'search') {
    u.searches++;
    if (!u.daily) u.daily = {};
    const k = dayKey(t);
    if (u.daily[k] == null) {
      u.daily[k] = (u.events || []).filter(e => e.type === 'search' && dayKey(e.t) === k).length;
    }
    u.daily[k]++;
    // 只保留最近 14 天，避免 usage.json 无限膨胀
    const keep = new Set(Array.from({ length: 14 }, (_, i) => dayKey(t - i * 86400000)));
    for (const d of Object.keys(u.daily)) if (!keep.has(d)) delete u.daily[d];
  }
  else if (type === 'shot') u.shots++;
  else if (type === 'album') u.album++;
  u.events.push({ t, type, detail: String(detail || '').slice(0, 100) });
  if (u.events.length > 500) u.events = u.events.slice(-500);
  all[username] = u;
  writeJson(USAGE_PATH, all);
}
function historyOf(username) {
  const all = readJson(HISTORY_PATH, {});
  return all[username] || [];
}
function logHistory(username, query, results) {
  if (!username) return;
  const q = String(query || '').slice(0, 200);
  if (!q) return;
  const all = readJson(HISTORY_PATH, {});
  const list = all[username] || [];
  const last = list[list.length - 1];
  if (last && last.q === q) return;   // 同一关键词连续输入只记一次
  const hit = results && results.length ? BANK[results[0][1]] : null;
  list.push({
    t: Date.now(),
    q,
    stem: hit ? hit[0] : '',
    ans: hit ? hit[2] : '',
    ansText: hit ? hit[2].split('').map(c => hit[3][c.charCodeAt(0) - 65]).join('；') : '',
    score: results && results.length ? Number(results[0][0].toFixed(3)) : 0,
  });
  if (list.length > 300) list.splice(0, list.length - 300);
  all[username] = list;
  writeJson(HISTORY_PATH, all);
}

/* ---------- 题库服务端检索 ---------- */
const ORDER = ['马克思主义基本原理', '毛泽东思想和中国特色社会主义理论体系概论',
  '习近平新时代中国特色社会主义思想', '习近平党建思想', '中国近代史纲要',
  '思想道德与法治', '中共党史党建学', '党的二十届三中全会', '党的二十届四中全会',
  '党的二十届五中全会', '新时代全面展示中国特色社会主义制度优越性的重要窗口', '综合补充'];
const PUNCT_RE = /[\s\u3000\u2002\u2003\u200b\ufeff\xa0()（）【】\[\]{}《》〈〉「」“”"'‘’`.,，。、?？!！:：;；·_—\-~～\/\\|]+/g;
const norm = s => String(s || '').toLowerCase().replace(PUNCT_RE, '');

let SUBJECTS = [], SIDX = {}, BANK = [], VERSIONS = {}, REFS = [], IDX_S = new Map(), IDX_F = new Map(), STEM_N = [], TOTAL = 0;
function loadBank() {
  let recs = [];
  try { recs = fs.readdirSync(BANK_PATH).filter(f=>/^part-\d+\.json$/.test(f)).sort().flatMap(f=>JSON.parse(fs.readFileSync(path.join(BANK_PATH,f),'utf8'))); }
  catch (e) { throw new Error("无法读取 questions 目录中的题目", {cause:e}); }
  SUBJECTS = ORDER.filter(s => recs.some(r => r.sub === s));
  for (const r of recs) if (r.sub && SUBJECTS.indexOf(r.sub) < 0) SUBJECTS.push(r.sub);
  SIDX = {}; SUBJECTS.forEach((s, i) => { SIDX[s] = i; });
  BANK = recs.map(r => [r.stem, SIDX[r.sub] ?? 0, r.ans, r.opts,
    (r.subs || [r.sub]).map(s => SIDX[s]).filter(x => x !== undefined), r.doubt ? 1 : 0]);
  TOTAL = BANK.length;
  VERSIONS = {};
  recs.forEach((r, i) => {
    if (r.alts && r.alts.length) {
      VERSIONS[String(i)] = r.alts.map(a => [SIDX[a.sub] ?? 0, a.ans, a.ans_text]);
    }
  });
  try {
    REFS = fs.readFileSync(REFS_PATH, 'utf8').split('\n').filter(Boolean).map(l => {
      const r = JSON.parse(l); return [r.doc, r.text, r.url, norm(r.text)];
    });
  } catch (e) { REFS = []; }
  STEM_N = BANK.map(d => norm(d[0]));
  IDX_S = mkIndex(STEM_N);
  IDX_F = mkIndex(BANK.map(d => norm(d[0] + d[3].join(''))));
}
function mkIndex(arr) {
  const m = new Map();
  for (let i = 0; i < arr.length; i++) {
    const t = arr[i]; if (!t) continue;
    if (t.length < 2) { let a = m.get(t); if (!a) m.set(t, a = []); a.push(i); continue; }
    for (let k = 0; k < t.length - 1; k++) {
      const g = t.slice(k, k + 2);
      let a = m.get(g); if (!a) m.set(g, a = []);
      if (a[a.length - 1] !== i) a.push(i);
    }
  }
  return m;
}
function gramsOf(q) {
  const s = new Set();
  if (q.length < 2) { if (q) s.add(q); }
  else for (let k = 0; k < q.length - 1; k++) s.add(q.slice(k, k + 2));
  return s;
}
function scoreMap(q, idx, sub) {
  const gs = gramsOf(q); let total = 0; const ws = [];
  for (const g of gs) {
    const post = idx.get(g);
    const w = Math.log(TOTAL / ((post ? post.length : 0) + 1) + 1);
    ws.push([g, w, post]); total += w;
  }
  if (!total) return new Map();
  const acc = new Map();
  for (const [g, w, post] of ws) {
    if (!post) continue;
    for (const i of post) {
      if (sub !== -1 && !(BANK[i][1] === sub || (BANK[i][4] && BANK[i][4].indexOf(sub) > -1))) continue;
      acc.set(i, (acc.get(i) || 0) + w);
    }
  }
  const out = new Map();
  acc.forEach((w, i) => out.set(i, w / total));
  return out;
}
function bankSearch(raw, sub) {
  const q = norm(String(raw || '').slice(0, 300));
  if (!q) return [];
  const A = scoreMap(q, IDX_S, sub), B = scoreMap(q, IDX_F, sub);
  const cand = new Set();
  A.forEach((v, k) => cand.add(k)); B.forEach((v, k) => cand.add(k));
  const out = [];
  cand.forEach(i => {
    let s = Math.min(0.97, Math.max(A.get(i) || 0, 0.72 * (B.get(i) || 0)));
    const t = STEM_N[i];
    if (t === q) s = 1.10;
    else if (t.indexOf(q) > -1) s = 1.0 + 0.06 * Math.min(1, q.length / Math.max(t.length, 1));
    else if (t.length >= 6 && q.indexOf(t) > -1) s = 1.02;
    if (s >= 0.30) out.push([s, i]);
  });
  if (q.length <= 4) {
    for (let i = 0; i < TOTAL; i++) {
      if (sub !== -1 && !(BANK[i][1] === sub || (BANK[i][4] && BANK[i][4].indexOf(sub) > -1))) continue;
      if (STEM_N[i].indexOf(q) > -1 && !out.some(x => x[1] === i)) out.push([0.9, i]);
    }
  }
  out.sort((a, b) => (b[0] - a[0]) || (STEM_N[a[1]].length - STEM_N[b[1]].length));
  const seen = new Set(), res = [];
  for (const [s, i] of out) {
    if (seen.has(i)) continue;
    seen.add(i); res.push([s, i]);
    if (res.length >= 200) break;
  }
  return res;
}
function refSearch(q, k) {
  const nq = norm(q); if (nq.length < 5) return [];
  const grams = gramsOf(nq); if (!grams.size) return [];
  const out = [];
  for (const r of REFS) {
    let hit = 0;
    for (const g of grams) if (r[3].indexOf(g) > -1) hit++;
    const sc = hit / grams.size;
    if (sc >= 0.18) out.push([sc, r]);
  }
  out.sort((a, b) => b[0] - a[0]);
  return out.slice(0, k).map(x => x[1].slice(0, 3));
}

if(!fs.existsSync(ACC_PATH)){
  const password=crypto.randomBytes(12).toString('hex');
  const salt=crypto.randomBytes(16).toString('hex');
  fs.mkdirSync(DATA,{recursive:true});
  fs.writeFileSync(ACC_PATH,JSON.stringify([{username:'admin',nickname:'本机管理员',role:'admin',salt,hash:pwHash(password,salt)}]),{flag:'wx',mode:0o600});
  console.log('首次启动，登录名 admin，随机密码仅显示这一次，请保管好：'+password);
}
loadBank();
console.log('http://127.0.0.1:'+PORT);


const server = http.createServer(async (req, res) => {
  const u = new URL(req.url, 'http://localhost');
  const p = u.pathname;
  const session = sessionOf(req);
  const ip = (req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();
  const ua = String(req.headers['user-agent'] || '');

  // 蜜罐与常见探测路径：命中即封禁
  if (p.startsWith('/testimgs/')) { res.writeHead(404); res.end('Not Found'); return; }
  if (p === '/__noscrape_trap' || /(^|\/)\.env|\/wp-login|\/phpmyadmin|\/\.git/i.test(p)) {
    ban(ip, 120);
    json(res, 403, { error: '检测到自动化抓取行为，已拒绝访问' }); return;
  }
  const isAdmin = !!(session && session.role === 'admin');

  if (p.startsWith('/api/')) {
    if (!isAdmin && isBanned(ip)) { json(res, 403, { error: 'IP 已被限制访问' }); return; }
    if (process.env.KAMA_BOT_FILTER === "1" && BOT_UA.test(ua)) { json(res, 403, { error: '禁止自动化抓取' }); return; }
  }

  if (!isAdmin && p.startsWith('/api/') && limited('all:' + ip + ':' + Math.floor(Date.now() / 60000), 180, 60000)) {
    json(res, 429, { error: '操作过于频繁，请稍后再试' }); return;
  }

  if (p === '/api/login' && req.method === 'POST') {
    if (limited('login:' + ip + ':' + Math.floor(Date.now() / 60000), 10, 60000)) {
      json(res, 429, { error: '尝试次数过多，请稍后再试' }); return;
    }
    const body = await readBody(req);
    const acc = findAccount(String(body.username || '').trim());
    if (!acc || !safeEqual(pwHash(String(body.password || ''), acc.salt), acc.hash)) {
      json(res, 401, { error: '账号或密码不正确' }); return;
    }
    if (expired(acc)) {
      json(res, 403, { error: '账号已过期，请联系管理员' }); return;
    }
    const token = crypto.randomBytes(24).toString('hex');
    const sessions = readJson(SESS_PATH, {});
    sessions[token] = { username: acc.username, at: Date.now() };
    writeJson(SESS_PATH, sessions);
    logUsage(acc.username, 'login', acc.role === 'admin' ? '管理员登录' : '');
    json(res, 200, { ok: true, username: acc.username, nickname: acc.nickname, role: acc.role || 'user' },
      `kmb_session=${token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${SESSION_DAYS * 86400}`);
    return;
  }

  if (p === '/api/logout' && req.method === 'POST') {
    if (session) {
      const sessions = readJson(SESS_PATH, {});
      delete sessions[session.token];
      writeJson(SESS_PATH, sessions);
    }
    json(res, 200, { ok: true }, 'kmb_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0');
    return;
  }

  if (p === '/api/me' && req.method === 'GET') {
    if (!session) { json(res, 401, { error: '未登录或账号已过期' }); return; }
    json(res, 200, { username: session.username, nickname: session.nickname, role: session.role });
    return;
  }

  if (p === '/api/meta' && req.method === 'GET') {
    if (!session) { json(res, 401, { error: '未登录或账号已过期' }); return; }
    if (!sameOriginReferer(req)) { json(res, 403, { error: '请求来源无效' }); return; }
    const stats = {by_subject:Object.fromEntries(SUBJECTS.map((subject,i)=>[subject,BANK.filter(row=>row[4].includes(i)).length]))};
    const updated = '2026-12-03';
    const acc = findAccount(session.username);
    const max = quotaOf(acc);
    json(res, 200, {
      subjects: SUBJECTS, counts: stats.by_subject || {}, total: TOTAL, updated,
      maxSearches: max, searchesUsed: dailySearchCount(session.username),
      quotaReached: quotaReached(acc, session.username),
    });
    return;
  }

  if (p === '/api/history' && req.method === 'GET') {
    if (!session) { json(res, 401, { error: '未登录或账号已过期' }); return; }
    if (!sameOriginReferer(req)) { json(res, 403, { error: '请求来源无效' }); return; }
    json(res, 200, { history: historyOf(session.username).slice().reverse() });
    return;
  }

  if (p === '/api/admin/history' && req.method === 'GET') {
    if (!session || session.role !== 'admin') { json(res, 403, { error: '无权限' }); return; }
    if (!sameOriginReferer(req)) { json(res, 403, { error: '请求来源无效' }); return; }
    json(res, 200, { history: historyOf(String(u.searchParams.get('username') || '')).slice().reverse() });
    return;
  }

  if (p === '/api/search' && req.method === 'GET') {
    if (!session) { json(res, 401, { error: '未登录或账号已过期' }); return; }
    if (!sameOriginReferer(req)) { json(res, 403, { error: '请求来源无效' }); return; }
    if (quotaReached(findAccount(session.username), session.username)) {
      json(res, 403, { error: '答题次数已用完，请联系管理员' }); return;
    }
    const now = Date.now();
    if (session.role !== 'admin') {
      const recent = (queryWindows.get(session.username) || []).filter(t => now - t < 600000);
      if (recent.length >= 80) { ban(ip, 60); json(res, 429, { error: '查询过于频繁，已暂时限制' }); return; }
      recent.push(now);
      queryWindows.set(session.username, recent);
      if (limited('search:' + session.username + ':' + Math.floor(now / 60000), 40, 60000)) {
        json(res, 429, { error: '查询过于频繁，请稍后再试' }); return;
      }
    }
    const raw = String(u.searchParams.get('q') || '');
    const sub = Number(u.searchParams.get('sub') || -1);
    const key = sub + '|' + norm(raw.slice(0, 300));
    let payload = searchCache.get(key);
    let results = [];
    if (!payload) {
      results = bankSearch(raw, sub);
      const records = {}, versions = {};
      // 前端最多渲染 12 条，拍照重排也只看前 12 条；只下发前 24 条完整记录
      for (const [score, i] of results.slice(0, RECORD_LIMIT)) {
        records[i] = BANK[i];
        if (VERSIONS[String(i)]) versions[String(i)] = VERSIONS[String(i)];
      }
      payload = { results, records, versions, refs: refSearch(raw, 8), total: TOTAL };
      searchCache.set(key, payload);
      if (searchCache.size > SEARCH_CACHE_MAX) {
        const oldest = searchCache.keys().next().value;
        searchCache.delete(oldest);
      }
    }
    logUsage(session.username, 'search', raw.slice(0, 60));
    logHistory(session.username, raw, payload.results || results);
    json(res, 200, payload);
    return;
  }

  if (p === '/api/web-search' && req.method === 'POST') {
    if (!session) { json(res, 401, { error: '未登录或账号已过期' }); return; }
    if (!sameOriginReferer(req)) { json(res, 403, { error: '请求来源无效' }); return; }
    if (quotaReached(findAccount(session.username), session.username)) {
      json(res, 403, { error: '答题次数已用完，请联系管理员' }); return;
    }
    if (limited('web:' + session.username + ':' + Math.floor(Date.now() / 60000), 15, 60000)) {
      json(res, 429, { error: '检索过于频繁，请稍后再试' }); return;
    }
    if (!CONFIG.searchUrl || !CONFIG.key) { json(res, 200, { results: [] }); return; }
    const body = await readBody(req);
    const q = String(body.q || '').slice(0, 120);
    if (q.length < 6) { json(res, 200, { results: [] }); return; }
    try {
      const r = await fetch(CONFIG.searchUrl, {
        method: 'POST',
        headers: { 'Authorization': 'Bearer ' + CONFIG.key, 'Content-Type': 'application/json' },
        body: JSON.stringify({ query: q, count: 4, ori_question: q }),
        signal: AbortSignal.timeout(8000),
      });
      if (!r.ok) throw new Error('search ' + r.status);
      const d = await r.json();
      const list = (d.results || []).map(x => ({
        title: x.title || '', url: x.url || '', text: x.summary || x.snippet || '',
        auth: x.authority || 0, score: x.rerank_score || 0,
      })).filter(x => x.text);
      json(res, 200, { results: list });
    } catch (e) { json(res, 200, { results: [] }); }
    return;
  }

  if (p === '/api/ai-answer' && req.method === 'POST') {
    if (!session) { json(res, 401, { error: '未登录或账号已过期' }); return; }
    if (!sameOriginReferer(req)) { json(res, 403, { error: '请求来源无效' }); return; }
    if (quotaReached(findAccount(session.username), session.username)) {
      json(res, 403, { error: '答题次数已用完，请联系管理员' }); return;
    }
    if (session.role !== 'admin' && limited('ai:' + session.username + ':' + Math.floor(Date.now() / 60000), 20, 60000)) {
      json(res, 429, { error: 'AI 作答过于频繁，请稍后再试' }); return;
    }
    if (!CONFIG.key) { json(res, 503, { error: 'AI 接口未配置' }); return; }
    const body = await readBody(req);
    const system = String(body.system || '').slice(0, 4000);
    const user = String(body.user || '').slice(0, 16000);
    if (!user) { json(res, 400, { error: '缺少作答内容' }); return; }
    try {
      const r = await fetch(CONFIG.aiUrl || 'https://api.deepseek.com/v1/chat/completions', {
        method: 'POST',
        headers: { 'Authorization': 'Bearer ' + CONFIG.key, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          model: CONFIG.aiModel || 'deepseek-chat',
          messages: [{ role: 'system', content: system }, { role: 'user', content: user }],
          temperature: 0,
          stream: false,
        }),
        signal: AbortSignal.timeout(30000),
      });
      if (!r.ok) {
        const err = await r.text().catch(() => '');
        json(res, 502, { error: 'AI 接口返回 ' + r.status + (err ? '：' + err.slice(0, 120) : '') });
        return;
      }
      const d = await r.json();
      const text = d && d.choices && d.choices[0] && d.choices[0].message && d.choices[0].message.content;
      if (!text) { json(res, 502, { error: 'AI 接口未返回内容' }); return; }
      json(res, 200, { text: String(text) });
    } catch (e) {
      json(res, 504, { error: 'AI 接口超时或不可用' });
    }
    return;
  }

  if (p === '/api/usage' && req.method === 'POST') {
    if (!session) { json(res, 401, { error: '未登录或账号已过期' }); return; }
    if (!sameOriginReferer(req)) { json(res, 403, { error: '请求来源无效' }); return; }
    const body = await readBody(req);
    const type = ['search', 'shot', 'album'].indexOf(body.type) > -1 ? body.type : null;
    if (!type) { json(res, 400, { error: '无效操作' }); return; }
    logUsage(session.username, type, body.detail);
    json(res, 200, { ok: true });
    return;
  }

  if (p === '/api/admin/account' && req.method === 'POST') {
    if (!session || session.role !== 'admin') { json(res, 403, { error: '无权限' }); return; }
    if (!sameOriginReferer(req)) { json(res, 403, { error: '请求来源无效' }); return; }
    const body = await readBody(req);
    const username = String(body.username || '').trim();
    const all = accounts();
    const idx = all.findIndex(a => a.username === username);
    const acc = idx >= 0 ? all[idx] : null;
    const action = String(body.action || '');
    if (action !== 'createAccount' && idx < 0) { json(res, 404, { error: '账号不存在' }); return; }

    if (action === 'resetSearches') {
      const usage = readJson(USAGE_PATH, {});
      const u = usage[username] || blankUsage();
      u.searches = 0;
      u.events.push({ t: Date.now(), type: 'reset', detail: '管理员重置搜题次数' });
      if (u.events.length > 500) u.events = u.events.slice(-500);
      usage[username] = u;
      writeJson(USAGE_PATH, usage);
    } else if (action === 'setExpire') {
      const v = String(body.value || '').trim();
      if (!v) {
        delete acc.validUntil;
      } else {
        const t = Date.parse(v);
        if (!Number.isFinite(t)) { json(res, 400, { error: '日期格式无效' }); return; }
        acc.validUntil = new Date(t).toISOString();
      }
      all[idx] = acc;
      writeJson(ACC_PATH, all);
    } else if (action === 'setPassword') {
      const pw = String(body.value || '');
      if (pw.length < 8) { json(res, 400, { error: '密码至少 8 位' }); return; }
      const salt = crypto.randomBytes(16).toString('hex');
      acc.salt = salt;
      acc.hash = pwHash(pw, salt);
      delete acc.plainPassword;
      all[idx] = acc;
      writeJson(ACC_PATH, all);
      const sessions = readJson(SESS_PATH, {});
      for (const [k, s] of Object.entries(sessions)) if (s.username === username) delete sessions[k];
      writeJson(SESS_PATH, sessions);
    } else if (action === 'resetPassword') {
      const pw = randomPassword();
      const salt = crypto.randomBytes(16).toString('hex');
      acc.salt = salt;
      acc.hash = pwHash(pw, salt);
      delete acc.plainPassword;
      all[idx] = acc;
      writeJson(ACC_PATH, all);
      const sessions = readJson(SESS_PATH, {});
      for (const [k, s] of Object.entries(sessions)) if (s.username === username) delete sessions[k];
      writeJson(SESS_PATH, sessions);
      json(res, 200, { ok: true, password: pw });
      return;
    } else if (action === 'setQuota') {
      const n = Number(body.value);
      if (!Number.isFinite(n) || n < 0 || n > 1000000) { json(res, 400, { error: '次数无效' }); return; }
      acc.maxSearches = Math.floor(n);
      all[idx] = acc;
      writeJson(ACC_PATH, all);
    } else if (action === 'createAccount') {
      const newName = String(body.username || '').trim();
      const pw = String(body.password || '');
      if (!/^[A-Za-z0-9_-]{3,24}$/.test(newName)) { json(res, 400, { error: '账号需 3–24 位字母数字' }); return; }
      if (pw.length < 8) { json(res, 400, { error: '密码至少 8 位' }); return; }
      if (all.some(a => a.username === newName)) { json(res, 400, { error: '账号已存在' }); return; }
      const salt = crypto.randomBytes(16).toString('hex');
      const rec = {
        username: newName, nickname: String(body.nickname || newName).slice(0, 20),
        role: 'user', salt, hash: pwHash(pw, salt), 
        maxSearches: Math.max(0, Math.min(1000000, Math.floor(Number(body.maxSearches) || 0))),
      };
      if (body.validUntil) {
        const t = Date.parse(String(body.validUntil));
        if (Number.isFinite(t)) rec.validUntil = new Date(t).toISOString();
      }
      all.push(rec);
      writeJson(ACC_PATH, all);
    } else if (action === 'deleteAccount') {
      if (username === 'admin') { json(res, 400, { error: '不能删除超级管理员' }); return; }
      if (username === session.username) { json(res, 400, { error: '不能删除当前账号' }); return; }
      const remain = all.filter(a => a.username !== username);
      if (remain.length === all.length) { json(res, 404, { error: '账号不存在' }); return; }
      writeJson(ACC_PATH, remain);
      const sessions = readJson(SESS_PATH, {});
      for (const [k, s] of Object.entries(sessions)) if (s.username === username) delete sessions[k];
      writeJson(SESS_PATH, sessions);
      const usage = readJson(USAGE_PATH, {});
      delete usage[username];
      writeJson(USAGE_PATH, usage);
      const progress = readJson(PROG_PATH, {});
      delete progress[username];
      writeJson(PROG_PATH, progress);
      const history = readJson(HISTORY_PATH, {});
      delete history[username];
      writeJson(HISTORY_PATH, history);
    } else {
      json(res, 400, { error: '无效操作' }); return;
    }
    json(res, 200, { ok: true });
    return;
  }

  if (p === '/api/admin/usage' && req.method === 'GET') {
    if (!session || session.role !== 'admin') { json(res, 403, { error: '无权限' }); return; }
    if (!sameOriginReferer(req)) { json(res, 403, { error: '请求来源无效' }); return; }
    const usage = readJson(USAGE_PATH, {});
    const list = accounts().map(a => Object.assign({
      username: a.username, nickname: a.nickname || a.username, role: a.role || 'user',
      password: '', validUntil: a.validUntil || '', maxSearches: quotaOf(a), expired: expired(a),
    }, blankUsage(), usage[a.username] || {}));
    json(res, 200, { expireAt: EXPIRE_AT, accounts: list });
    return;
  }

  if (req.method !== 'GET' && req.method !== 'HEAD') { res.writeHead(405); res.end('Method Not Allowed'); return; }

  if (p === '/' || p === '/index.html') {
    if (!session) { res.writeHead(302, { Location: '/login.html' + shareSuffix(req, u) }); res.end(); return; }
    serveFile(res, '/index.html'); return;
  }
  if (p === '/admin.html') {
    if (!session || session.role !== 'admin') { res.writeHead(403); res.end('Forbidden'); return; }
    serveFile(res, '/admin.html'); return;
  }
  if (p === '/login.html') { serveFile(res, '/login.html'); return; }
  serveFile(res, p);
});

server.listen(PORT, '127.0.0.1', () => {
  console.log('卡马杯 · 答题助手服务已启动，端口 ' + PORT + '，题库 ' + TOTAL + ' 题');
});
