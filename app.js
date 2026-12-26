/* Claude 共用費用簿
 * data.json = { public: 公開資料, secret: 用管理員密碼加密的完整資料與 GitHub 金鑰 }
 * 儲存時由瀏覽器直接呼叫 GitHub API 更新 data.json，沒有其他伺服器。
 */
(function () {
  'use strict';
  const API = 'https://api.github.com';
  const FILE = 'data.json';
  const ITER = 600000;
  const FIRST_MONTH = '2026-11';
  const USE = { keep: '續用', cancel: '用到這個月', pending: '還沒確定', off: '已停用' };
  const PAY = { unpaid: '未繳', paid: '已繳', exempt: '免繳' };
  const $ = id => document.getElementById(id);

  const REPO = (function () {
    const h = location.hostname.match(/^([a-z0-9-]+)\.github\.io$/i);
    const p = location.pathname.split('/').filter(Boolean)[0];
    if (h) return h[1] + '/' + (p && !/\.html$/.test(p) ? p : h[1] + '.github.io');
    return document.querySelector('meta[name="github-repo"]').content;
  })();

  let state = null;   // 畫面上的資料
  let saved = null;   // 上次讀到或存好的資料
  let admin = null;   // { key, salt, token, sha, tokenBad }，只放在記憶體，關掉頁面就登出
  const view = { month: '', edit: false, dirty: false, busy: false, msg: '', confirmDel: null, open: new Set() };

  /* ---------- 小工具 ---------- */
  const clone = o => JSON.parse(JSON.stringify(o));
  const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const pad = n => String(n).padStart(2, '0');
  const isMonth = m => /^\d{4}-(0[1-9]|1[0-2])$/.test(m);
  const thisMonth = () => { const d = new Date(); return d.getFullYear() + '-' + pad(d.getMonth() + 1); };
  const today = () => { const d = new Date(); return thisMonth() + '-' + pad(d.getDate()); };
  const nextMonth = m => { let [y, n] = m.split('-').map(Number); if (++n > 12) { n = 1; y++; } return y + '-' + pad(n); };
  const monthLabel = m => { const [y, n] = m.split('-'); return y + ' 年 ' + (+n) + ' 月'; };
  const shortMonth = m => m.slice(0, 4) + '/' + +m.slice(5);
  const money = n => 'NT$' + n.toLocaleString();
  const bytesToB64 = b => { let s = ''; for (let i = 0; i < b.length; i += 8192) s += String.fromCharCode.apply(null, b.subarray(i, i + 8192)); return btoa(s); };
  const b64ToBytes = s => Uint8Array.from(atob(s.replace(/\s/g, '')), c => c.charCodeAt(0));
  const enc = s => new TextEncoder().encode(s);
  const dec = b => new TextDecoder().decode(b);
  function fail(code, message) { const e = new Error(message); e.code = code; return e; }

  function genPassword() {
    // 去掉容易看錯的字；20 個字，約 98 bits
    const abc = 'abcdefghjkmnpqrstuvwxyz23456789', out = [];
    while (out.length < 20) {
      for (const n of crypto.getRandomValues(new Uint8Array(32))) if (n < 248 && out.length < 20) out.push(abc[n % 31]);
    }
    return out.join('').replace(/(.{5})(?=.)/g, '$1-');
  }

  const tokenOk = t => /^(github_pat_|ghp_)[A-Za-z0-9_]{30,}$/.test(t);
  function needToken(t) {
    if (!tokenOk(t)) throw fail('format', '貼上的不是 GitHub 金鑰。金鑰是 github_pat_ 開頭的一長串英文和數字，請重新複製');
    return t;
  }

  /* ---------- 加密 ---------- */
  async function deriveKey(pass, salt, iter) {
    const base = await crypto.subtle.importKey('raw', enc(pass), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: iter }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  }
  async function seal(auth, full) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, auth.key, enc(JSON.stringify({ state: full, token: auth.token })));
    return { v: 1, iter: ITER, salt: bytesToB64(auth.salt), iv: bytesToB64(iv), ct: bytesToB64(new Uint8Array(ct)) };
  }
  async function unseal(key, secret) {
    try {
      const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64ToBytes(secret.iv) }, key, b64ToBytes(secret.ct));
      return JSON.parse(dec(new Uint8Array(pt)));
    } catch (e) { throw fail('password', '密碼不對，請再試一次'); }
  }
  async function newKey(pass) {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    return { salt, key: await deriveKey(pass, salt, ITER) };
  }

  /* ---------- 公開版：只留姓名、繳費狀態與收款帳戶 ---------- */
  function toPublic(s) {
    const records = {};
    for (const m of Object.keys(s.records)) {
      records[m] = {};
      for (const id of Object.keys(s.records[m])) {
        const r = s.records[m][id], o = {};
        if (r.use) o.use = r.use;
        if (r.pay) o.pay = r.pay;
        if (r.extraUSD) o.extraUSD = r.extraUSD;
        records[m][id] = o;
      }
    }
    return {
      feeTWD: s.feeTWD, feeUSD: s.feeUSD, contact: s.contact, bank: s.bank, months: s.months,
      members: s.members.map(x => ({ id: x.id, name: x.name, since: x.since, exempt: x.exempt, exemptFrom: x.exemptFrom, prepaid: x.prepaid })),
      records, updatedAt: s.updatedAt
    };
  }

  /* ---------- 讀寫 GitHub ---------- */
  async function api(token, init) {
    const headers = { Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28' };
    if (token) headers.Authorization = 'Bearer ' + token;
    let res;
    try { res = await fetch(API + '/repos/' + REPO + '/contents/' + FILE, Object.assign({ headers, cache: 'no-store' }, init)); }
    catch (e) { throw fail('network', '連不上 GitHub，請檢查網路後再試'); }
    if (res.ok) return res.json();
    if (res.status === 401) throw fail('token', 'GitHub 金鑰失效或過期，請換新的金鑰');
    if (res.status === 404) throw fail(init ? 'token' : 'missing', init ? '金鑰沒有這個專案的寫入權限' : '找不到資料檔');
    if (res.status === 409 || res.status === 422) throw fail('conflict', '別人剛更新過。請先記下你的修改，按「取消」載入最新資料再改一次');
    if (res.status === 403 || res.status === 429) throw fail('denied', init ? '金鑰沒有寫入權限，或操作太頻繁，請稍後再試' : 'GitHub 暫時限制讀取，請稍後再試');
    throw fail('server', 'GitHub 回應異常（' + res.status + '），請稍後再試');
  }
  async function readApi(token) {
    const f = await api(token);
    return { doc: JSON.parse(dec(b64ToBytes(f.content))), sha: f.sha };
  }
  async function readLatest() {
    try { return await readApi(); }
    catch (e) {
      // 讀取次數用完等情況，改讀網站上的檔案（可能慢一兩分鐘）
      let res;
      try { res = await fetch(FILE + '?t=' + Date.now(), { cache: 'no-store' }); } catch (e2) { throw e; }
      if (res.ok) return { doc: await res.json(), sha: null };
      throw e;
    }
  }
  async function write(auth, full, sha) {
    full.updatedAt = new Date().toLocaleString('zh-TW', { hour12: false });
    const doc = { public: toPublic(full), secret: await seal(auth, full) };
    const who = { name: 'fee-tracker', email: REPO.split('/')[0] + '@users.noreply.github.com' };
    const body = { message: '更新費用簿', content: bytesToB64(enc(JSON.stringify(doc))), committer: who, author: who };
    if (sha) body.sha = sha;
    const out = await api(auth.token, { method: 'PUT', body: JSON.stringify(body) });
    return out.content.sha;
  }

  /* ---------- 資料整理 ---------- */
  function normalize(x) {
    if (!x || !Array.isArray(x.members) || typeof x.records !== 'object' || !x.records) throw fail('format', '這不是費用簿的備份檔');
    const s = clone(x);
    s.feeTWD = Number(s.feeTWD) || 0; s.feeUSD = Number(s.feeUSD) || 0;
    s.contact = s.contact || '管理員';
    s.members = s.members.filter(m => m && m.id && m.name);
    s.months = (Array.isArray(s.months) ? s.months : []).filter(isMonth).sort();
    if (!s.months.length) s.months = [FIRST_MONTH];
    while (s.months[s.months.length - 1] < thisMonth()) s.months.push(nextMonth(s.months[s.months.length - 1]));
    s.months.forEach(m => { s.records[m] = s.records[m] || {}; });
    return s;
  }
  const blank = () => ({ feeTWD: 264, feeUSD: 8, bank: { name: '', account: '', holder: '' }, members: [], months: [thisMonth()], records: {} });

  function adopt(full) {
    saved = normalize(full); state = clone(saved);
    if (!state.months.includes(view.month)) view.month = thisMonth();
    if (!state.months.includes(view.month)) view.month = state.months[state.months.length - 1];
    view.dirty = false; view.confirmDel = null;
  }

  const member = id => state.members.find(x => x.id === id);
  const raw = (id, m) => (state.records[m] || {})[id] || {};
  const activeIn = (mem, m) => !(mem.since && mem.since > m);
  function useOf(id, m) {
    if (raw(id, m).use) return raw(id, m).use;
    const i = state.months.indexOf(m);
    if (i <= 0) return 'keep';
    const p = useOf(id, state.months[i - 1]);
    return p === 'cancel' || p === 'off' ? 'off' : 'keep';
  }
  function rec(mem, m) {
    const r = raw(mem.id, m), use = useOf(mem.id, m);
    const pre = mem.prepaid && m >= mem.prepaid.from && m <= mem.prepaid.to;
    const free = (mem.exempt && !(mem.exemptFrom && m < mem.exemptFrom)) || r.pay === 'exempt';
    const pay = use === 'off' ? 'none' : free ? 'exempt' : (r.pay || (pre ? 'paid' : 'unpaid'));
    const extra = pay === 'paid' || pay === 'unpaid' ? Number(r.extraUSD) || 0 : 0;
    return { use, pay, extra, date: r.date || '', last5: r.last5 || '', note: r.note || '', preNote: pre ? '預繳到 ' + shortMonth(mem.prepaid.to) : '' };
  }
  // 加購只算當月；美金照每月費用的比例換成台幣
  const amount = extra => state.feeTWD + (state.feeUSD ? Math.round(extra * state.feeTWD / state.feeUSD) : 0);
  const hasExtra = () => state.members.some(x => activeIn(x, view.month) && rec(x, view.month).extra);
  const extraHint = extra => extra ? '這個月共 ' + money(amount(extra)) : '只算這個月';
  function patch(id, p) {
    const all = state.records[view.month] = state.records[view.month] || {};
    all[id] = Object.assign({}, all[id], p);
    touch();
  }
  function touch() { view.dirty = true; view.msg = ''; paintBar(); }

  function setPay(mem, v) {
    const m = view.month;
    if (v === 'exempt') { mem.exempt = true; mem.exemptFrom = m; touch(); return; }
    if (mem.exempt) {
      // 取消免繳時，之前的月份仍保留「免繳」紀錄
      state.months.filter(x => x < m && activeIn(mem, x) && rec(mem, x).pay === 'exempt')
        .forEach(x => { state.records[x][mem.id] = Object.assign({}, raw(mem.id, x), { pay: 'exempt' }); });
      delete mem.exempt; delete mem.exemptFrom;
      state.months.filter(x => x > m && raw(mem.id, x).pay === 'exempt').forEach(x => { delete state.records[x][mem.id].pay; });
    }
    const p = { pay: v };
    if (v === 'paid') {
      const r = raw(mem.id, m);
      if (!r.date) p.date = today();
      if (!r.last5) {
        const prev = state.months.filter(x => x < m && raw(mem.id, x).last5).pop();
        if (prev) p.last5 = raw(mem.id, prev).last5;
      }
    } else p.date = '';
    patch(mem.id, p);
  }
  function setPrepaid(mem, to) {
    if (!to) delete mem.prepaid;
    else {
      const from = mem.prepaid && mem.prepaid.from <= view.month ? mem.prepaid.from : view.month;
      mem.prepaid = { from, to };
      state.months.filter(x => x >= view.month && x <= to && raw(mem.id, x).pay === 'unpaid').forEach(x => { delete state.records[x][mem.id].pay; });
    }
    touch();
  }
  function stats(m) {
    const s = { due: 0, got: 0, left: 0 };
    state.members.filter(x => activeIn(x, m)).forEach(x => {
      const r = rec(x, m);
      if (r.use === 'off') return;
      if (r.pay === 'exempt') return;
      s.due++; s[r.pay === 'paid' ? 'got' : 'left'] += amount(r.extra);
    });
    return s;
  }

  /* ---------- 畫面 ---------- */
  const options = (list, cur) => list.map(([v, t]) => `<option value="${esc(v)}"${v === cur ? ' selected' : ''}>${esc(t)}</option>`).join('');

  // 一般人只看得到姓名，用精簡的名牌；管理員多看到對帳要用的資料
  function person(mem, r) {
    const tags = [];
    if (r.extra) tags.push(`${money(amount(r.extra))}，含加購 US$${r.extra}`);
    if (r.preNote) tags.push(r.preNote);
    if (r.use === 'cancel' || r.use === 'pending') tags.push(USE[r.use]);
    const tag = tags.length ? `<small>${esc(tags.join('・'))}</small>` : '';
    if (!admin) return `<li class="chip">${esc(mem.name)}${tag}</li>`;
    const info = [];
    if (r.date) { const p = r.date.split('-'); info.push(+p[1] + '/' + +p[2] + ' 繳'); }
    if (r.last5) info.push('末五碼 ' + r.last5);
    const note = r.note && !(r.preNote && /^已預繳/.test(r.note)) ? r.note : '';
    return `<li class="card"><div class="card-top"><span class="name">${esc(mem.name)}</span>${tag}</div>` +
      (info.length ? `<div class="info">${esc(info.join('・'))}</div>` : '') +
      (note ? `<div class="info">${esc(note)}</div>` : '') +
      (mem.email ? `<div class="info email">${esc(mem.email)}</div>` : '') + '</li>';
  }

  function cardEdit(mem, r) {
    const id = esc(mem.id), at = (act, key) => `id="${key}-${id}" data-act="${act}" data-id="${id}"`;
    const row = (key, label, html) => `<label for="${key}-${id}">${label}</label><div>${html}</div>`;
    const seg = r.use === 'off' ? '' : `<div class="seg" role="group" aria-label="${esc(mem.name)}的繳費狀態">` + Object.entries(PAY).map(([v, t]) =>
      `<button class="s-${v}" id="pay-${v}-${id}" data-act="pay" data-id="${id}" data-v="${v}" aria-pressed="${r.pay === v}">${t}</button>`).join('') + '</div>';
    let h = `<div class="card"><div class="card-top"><span class="name">${esc(mem.name)}</span>${seg}</div>`;
    if (r.pay === 'paid' && (r.date || r.last5 || !r.preNote)) h += `<div class="line"><label for="date-${id}">繳費日</label><input type="date" ${at('date', 'date')} value="${esc(r.date)}"><input type="text" class="num five" ${at('last5', 'last5')} value="${esc(r.last5)}" placeholder="末五碼" aria-label="帳號末五碼" inputmode="numeric" maxlength="5"></div>`;
    h += `<div class="line"><select aria-label="續用狀態" ${at('use', 'use')}>${options(Object.entries(USE), r.use)}</select><input type="text" class="wide" ${at('note', 'note')} value="${esc(r.note)}" placeholder="備註" aria-label="備註"></div>`;
    h += `<details data-more="${id}"${view.open.has(mem.id) ? ' open' : ''}><summary>預繳、加購、個人資料</summary><div class="fields">`;
    if (r.use !== 'off' && r.pay !== 'exempt') {
      const list = [['', '沒有預繳']], to = mem.prepaid ? mem.prepaid.to : '';
      let m = view.month;
      for (let i = 0; i < 25; i++, m = nextMonth(m)) list.push([m, monthLabel(m)]);
      if (to && !list.some(x => x[0] === to)) list.push([to, monthLabel(to)]);
      h += row('prepaid', '預繳到', `<select ${at('prepaid', 'prepaid')}>${options(list, to)}</select>`);
      h += row('extra', '本月加購', `<div class="line"><span>US$</span><input type="number" class="num five" min="0" step="any" ${at('extra', 'extra')} value="${r.extra || ''}" placeholder="0"><span id="sum-${id}">${extraHint(r.extra)}</span></div>`);
    }
    h += row('name', '姓名', `<input type="text" class="wide" ${at('name', 'name')} value="${esc(mem.name)}">`);
    h += row('email', '信箱', `<input type="email" class="wide" ${at('email', 'email')} value="${esc(mem.email)}">`);
    h += '</div><div class="row-end">' + (view.confirmDel === mem.id
      ? `<span class="help">每個月的紀錄都會一起刪掉</span><button class="btn sm danger" data-act="del" data-id="${id}">確定移除</button>`
      : `<button class="btn sm" data-act="askdel" data-id="${id}">移除這位成員</button>`) + '</div></details></div>';
    return h;
  }

  function ledger(m) {
    const rows = state.members.filter(x => activeIn(x, m)).map(mem => ({ mem, r: rec(mem, m) }));
    if (view.edit) {
      const rank = r => r.use === 'off' ? 2 : r.pay === 'exempt' ? 1 : 0;
      rows.sort((a, b) => rank(a.r) - rank(b.r));
      const next = nextMonth(state.months[state.months.length - 1]);
      return '<div class="cards editing">' + rows.map(x => cardEdit(x.mem, x.r)).join('') + '</div>' +
        `<div class="addrow"><input type="text" id="new-name" placeholder="新成員姓名" aria-label="新成員姓名"><button class="btn" data-act="add">加入</button><span class="grow"></span><button class="btn" data-act="addmonth">提前新增 ${monthLabel(next)}</button></div>`;
    }
    if (!rows.length) return '<p class="empty">這個月還沒有成員。</p>';
    const group = (key, label, list) => list.length ? `<div class="group g-${key}"><h3>${label}<span>${list.length} 人</span></h3><ul class="${admin ? 'cards' : 'chips'}">${list.map(x => person(x.mem, x.r)).join('')}</ul></div>` : '';
    const line = (label, list) => list.length ? `<span>${label}：${list.map(x => esc(x.mem.name)).join('、')}</span>` : '';
    const others = line('免繳', rows.filter(x => x.r.pay === 'exempt')) + line('已停用', rows.filter(x => x.r.use === 'off'));
    return group('unpaid', '還沒繳', rows.filter(x => x.r.pay === 'unpaid')) + group('paid', '已繳', rows.filter(x => x.r.pay === 'paid')) +
      (others ? `<div class="others">${others}</div>` : '');
  }

  function payPanel() {
    const b = state.bank, who = esc(state.contact);
    if (view.edit) {
      const f = (key, label, val, type) => `<label class="field">${label}<input type="${type || 'text'}" id="set-${key}" data-set="${key}" value="${esc(val)}"></label>`;
      return '<section class="panel"><h2>設定</h2><div class="settings">' + f('bank.name', '收款銀行', b.name) + f('bank.account', '帳號', b.account) + f('bank.holder', '戶名', b.holder) +
        f('feeTWD', '每月費用（台幣）', state.feeTWD, 'number') + f('feeUSD', '每月費用（美金）', state.feeUSD, 'number') + f('contact', '管理員稱呼', state.contact) + '</div>' +
        '<div class="addrow"><button class="btn" data-act="export">下載備份</button><button class="btn" data-act="import">匯入備份</button><button class="btn" data-act="security">更換密碼或金鑰</button></div></section>';
    }
    const has = b && b.account;
    return '<section class="panel"><h2>怎麼繳費</h2>' +
      (has ? `<div class="bank"><span>${esc(b.name)}</span><span class="acct"><b class="num" id="acct">${esc(b.account)}</b><button class="btn sm" data-act="copy">複製帳號</button></span><span>戶名　${esc(b.holder)}</span></div>` : `<p class="pay-how">匯款帳號請跟${who}要。</p>`) +
      `<p class="pay-how">匯款後，把你的<b>帳號末五碼</b>傳給${who}。${hasExtra() ? '有加購的人，請照名字旁的金額匯。' : ''}</p><p class="help">下個月想加購或不續用，月底前跟${who}說。</p></section>`;
  }

  const sameYear = () => state.months.every(x => x.slice(0, 4) === state.months[0].slice(0, 4));
  const tabLabel = m => sameYear() ? +m.slice(5) + ' 月' : shortMonth(m);

  function history() {
    const cell = (mem, m) => {
      if (!activeIn(mem, m)) return '<td></td>';
      const [c, t] = { none: ['off', '停用'], paid: ['paid', '✓'], exempt: ['exempt', '免繳'], unpaid: ['unpaid', '未繳'] }[rec(mem, m).pay];
      return `<td><span class="cell p-${c}"${c === 'paid' ? ' role="img" aria-label="已繳"' : ''}>${t}</span></td>`;
    };
    return '<section class="panel"><h2>每月紀錄</h2><div class="scroll"><table class="matrix"><thead><tr><th>姓名</th>' +
      state.months.map(m => `<th><button class="link" data-act="month" data-m="${m}" aria-label="看 ${monthLabel(m)}">${tabLabel(m)}</button></th>`).join('') + '</tr></thead><tbody>' +
      state.members.map(x => `<tr><td class="name">${esc(x.name)}</td>${state.months.map(m => cell(x, m)).join('')}</tr>`).join('') +
      '</tbody></table></div></section>';
  }

  function render() {
    const m = view.month, s = stats(m), [y, n] = m.split('-').map(Number);
    const end = new Date(y, n, 0), now = new Date(); now.setHours(0, 0, 0, 0);
    const days = Math.round((end - now) / 86400000);
    const pct = s.got + s.left ? Math.round(s.got / (s.got + s.left) * 100) : 0;
    const due = s.left === 0 ? (s.due ? '全部繳清了' : '') : `${n}/${end.getDate()} 截止，${days < 0 ? '已經過期' : days === 0 ? '就是今天' : '還剩 ' + days + ' 天'}`;
    const recent = state.months.filter((x, i) => i >= state.months.length - 3 || x === m);
    const focus = document.activeElement && document.activeElement.id;
    $('root').innerHTML = `<div class="wrap">
      <header><h1>Claude 共用費用簿</h1><p class="fee">每人每月 <b class="num">${money(state.feeTWD)}</b>（US$${esc(state.feeUSD)}），月底前繳</p></header>
      <section class="panel"><div class="bar"><h2>${monthLabel(m)}</h2><div class="tabs" role="group" aria-label="選擇月份">
      ${recent.map(x => `<button class="tab" data-act="month" data-m="${x}" aria-pressed="${x === m}">${tabLabel(x)}</button>`).join('')}</div></div>
      <div class="summary"><div class="totals"><span class="got">已收 <b class="num">${money(s.got)}</b></span>${s.left ? `<span class="left">還差 <b class="num">${money(s.left)}</b></span>` : ''}<span class="due${s.left && days <= 7 ? ' urgent' : ''}">${due}</span></div>
      <div class="progress" role="progressbar" aria-valuenow="${pct}" aria-valuemin="0" aria-valuemax="100" aria-label="繳費進度"><i style="width:${pct}%"></i></div></div>
      ${ledger(m)}</section>${payPanel()}${view.edit ? '' : history()}
      <p class="foot">${state.updatedAt ? '最後更新 ' + esc(state.updatedAt.replace(/:\d\d$/, '')) : ''}${admin ? '' : ' <button class="link" data-act="login">管理員登入</button>'}</p>
      ${admin ? '<div class="editbar"><span class="msg" role="status"></span><span class="btns"></span></div>' : ''}</div>`;
    paintBar();
    const table = document.querySelector('.scroll');
    if (table) table.scrollLeft = table.scrollWidth;
    if (focus && $(focus)) $(focus).focus();
  }

  // 只更新底部工具列，打字時不重畫整頁
  function paintBar() {
    const bar = document.querySelector('.editbar');
    if (!bar) return;
    const idle = admin.tokenBad ? 'GitHub 金鑰失效，請按「編輯」，到「設定」更換'
      : view.edit ? (view.dirty ? '有變更還沒儲存' : '改完記得按儲存') : '管理員模式';
    bar.querySelector('.msg').textContent = view.msg || idle;
    const off = view.busy ? ' disabled' : '';
    bar.querySelector('.btns').innerHTML = view.edit
      ? `<button class="btn" data-act="cancel"${off}>取消</button><button class="btn primary" data-act="save"${view.dirty && !view.busy ? '' : ' disabled'}>儲存</button>`
      : `<button class="btn" data-act="logout">登出</button><button class="btn primary" data-act="edit">編輯</button>`;
  }

  /* ---------- 管理員 ---------- */
  async function login(pass) {
    const first = await readLatest();
    const salt = b64ToBytes(first.doc.secret.salt);
    const key = await deriveKey(pass, salt, first.doc.secret.iter);
    const box = await unseal(key, first.doc.secret);
    const auth = { key, salt, token: box.token, sha: first.sha, tokenBad: false };
    let full = box.state;
    try {
      const now = await readApi(auth.token);
      full = (await unseal(key, now.doc.secret)).state; auth.sha = now.sha;
    } catch (e) {
      if (e.code === 'token') auth.tokenBad = true;
      else if (e.code === 'password') throw fail('password', '密碼剛更換過，請用新密碼');
      else throw e;
    }
    admin = auth; adopt(full);
  }
  async function reload() {
    const r = await readApi(admin.tokenBad ? undefined : admin.token);
    const box = await unseal(admin.key, r.doc.secret);
    admin.sha = r.sha; adopt(box.state);
  }
  async function save() {
    if (view.busy) return;
    if (state.members.some(x => !x.name.trim())) { view.msg = '有成員姓名是空的，請填好再儲存'; paintBar(); return; }
    view.busy = true; view.msg = '儲存中…'; paintBar();
    const sending = clone(state);
    try {
      admin.sha = await write(admin, sending, admin.sha);
      adopt(sending); view.edit = false; view.msg = '已儲存';
    } catch (e) {
      if (e.code === 'token') admin.tokenBad = true;
      view.msg = e.code ? e.message : '儲存失敗，請再試一次';
    }
    view.busy = false;
    if (view.edit) paintBar(); else render();
  }
  async function changeSecurity(pass, token) {
    if (!pass && !token) throw fail('empty', '請填要更換的密碼或金鑰');
    if (token) needToken(token);
    if (view.dirty) throw fail('dirty', '請先儲存或取消目前的修改，再來更換');
    const next = Object.assign({}, admin, { tokenBad: false });
    if (token) next.token = token;
    if (pass) Object.assign(next, await newKey(pass));
    next.sha = (await readApi(next.token)).sha;
    if (admin.sha && next.sha !== admin.sha) throw fail('conflict', '別人剛更新過，請按「取消」載入最新資料再試');
    const sending = clone(saved);
    next.sha = await write(next, sending, next.sha);
    admin = next; adopt(sending); view.msg = '已更換';
  }
  function exportBackup() {
    const url = URL.createObjectURL(new Blob([JSON.stringify(state, null, 2)], { type: 'application/json' }));
    const a = document.createElement('a');
    a.href = url; a.download = '費用簿備份-' + today() + '.json'; a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  async function readBackup(file) {
    let x;
    try { x = JSON.parse(await file.text()); } catch (e) { throw fail('format', '這個檔案讀不出來，請選費用簿的備份檔'); }
    const s = normalize(x);
    s.bank = Object.assign({ name: '', account: '', holder: '' }, s.bank);
    return s;
  }

  /* ---------- 操作 ---------- */
  const actions = {
    month(t) {
      const fromTable = t.closest('.matrix');
      view.month = t.dataset.m; view.confirmDel = null; render();
      if (fromTable) scrollTo({ top: 0 });
    },
    login() { $('login').showModal(); $('login-pass').focus(); },
    logout() { location.reload(); },
    edit() { view.edit = true; view.msg = ''; render(); },
    async cancel() {
      view.busy = true; view.msg = '載入最新資料…'; paintBar();
      try { await reload(); view.msg = ''; } catch (e) { adopt(saved); view.msg = '沒有連上 GitHub，畫面是上次讀到的資料'; }
      view.busy = false; view.edit = false; render();
    },
    save,
    askdel(t) { view.confirmDel = t.dataset.id; render(); },
    del(t) {
      const id = t.dataset.id;
      state.members = state.members.filter(x => x.id !== id);
      Object.values(state.records).forEach(r => { delete r[id]; });
      view.confirmDel = null; touch(); render();
    },
    add() {
      const name = $('new-name').value.trim();
      if (!name) return;
      state.members.push({ id: 'm' + Date.now().toString(36), name, since: view.month });
      touch(); render(); $('new-name').focus();
    },
    addmonth() {
      const m = nextMonth(state.months[state.months.length - 1]);
      state.months.push(m); state.records[m] = {}; view.month = m; touch(); render();
    },
    pay(t) { setPay(member(t.dataset.id), t.dataset.v); render(); },
    copy(t) {
      navigator.clipboard.writeText(state.bank.account).then(() => { t.textContent = '已複製'; }, () => {
        const r = document.createRange(); r.selectNodeContents($('acct'));
        const s = getSelection(); s.removeAllRanges(); s.addRange(r);
      });
    },
    security() { $('security').showModal(); },
    export: exportBackup,
    import() { $('import-file').click(); }
  };
  document.addEventListener('click', e => {
    const t = e.target.closest('button');
    if (!t) return;
    if (t.dataset.gen) $(t.dataset.gen).value = genPassword();
    else if ('close' in t.dataset) t.closest('dialog').close();
    else if (t.dataset.act && !(view.busy && t.dataset.act !== 'month')) actions[t.dataset.act](t);
  });

  // 貼上金鑰時馬上告訴使用者對不對
  document.querySelectorAll('.token-hint').forEach(p => $(p.dataset.for).addEventListener('input', e => {
    const t = e.target.value.trim(), ok = tokenOk(t);
    p.textContent = !t ? '' : ok ? '✓ 金鑰格式正確' : '✕ 這不是金鑰，請重新複製 github_pat_ 開頭的那一串';
    p.classList.toggle('good', ok); p.classList.toggle('wrong', !!t && !ok);
  }));

  // 文字欄位：邊打邊記，不重畫
  document.addEventListener('input', e => {
    const t = e.target, act = t.dataset.act, mem = act && member(t.dataset.id);
    if (t.dataset.set) {
      const k = t.dataset.set;
      if (k.startsWith('bank.')) state.bank[k.slice(5)] = t.value.trim();
      else if (k === 'contact') state.contact = t.value.trim() || '管理員';
      else state[k] = Math.max(0, Number(t.value) || 0);
      touch();
    } else if (!mem) return;
    else if (act === 'name') { mem.name = t.value.trim(); touch(); }
    else if (act === 'email') { mem.email = t.value.trim(); touch(); }
    else if (act === 'date') patch(mem.id, { date: t.value });
    else if (act === 'extra') {
      const v = Math.max(0, Number(t.value) || 0);
      patch(mem.id, { extraUSD: v }); $('sum-' + mem.id).textContent = extraHint(v);
    }
    else if (act === 'note') patch(mem.id, { note: t.value });
    else if (act === 'last5') { t.value = t.value.replace(/\D/g, '').slice(0, 5); patch(mem.id, { last5: t.value }); }
  });
  // 下拉選單：會影響其他欄位，要重畫
  document.addEventListener('change', e => {
    const t = e.target, mem = t.tagName === 'SELECT' && member(t.dataset.id);
    if (!mem) return;
    if (t.dataset.act === 'use') patch(mem.id, { use: t.value });
    else if (t.dataset.act === 'prepaid') setPrepaid(mem, t.value);
    render();
  });
  // 記住哪些人的細項是展開的，重畫後才不會收起來
  document.addEventListener('toggle', e => {
    const id = e.target.dataset.more;
    if (id) view.open[e.target.open ? 'add' : 'delete'](id);
  }, true);
  document.addEventListener('keydown', e => { if (e.key === 'Enter' && e.target.id === 'new-name' && !e.isComposing) actions.add(); });
  addEventListener('beforeunload', e => { if (view.dirty) e.preventDefault(); });

  function onSubmit(form, busyText, work) {
    form.addEventListener('submit', async e => {
      e.preventDefault();
      const msg = form.querySelector('.form-msg'), btn = form.querySelector('.primary');
      btn.disabled = true; msg.textContent = busyText;
      try { await work(); msg.textContent = ''; form.reset(); }
      catch (err) { msg.textContent = err.code && err.message ? err.message : '發生問題，請再試一次'; }
      btn.disabled = false;
    });
  }
  onSubmit($('login-form'), '登入中…', async () => { await login($('login-pass').value.trim()); $('login').close(); view.msg = ''; render(); });
  onSubmit($('security-form'), '更換中…', async () => { await changeSecurity($('sec-pass').value.trim(), $('sec-token').value.trim()); $('security').close(); render(); });
  onSubmit($('setup-form'), '設定中…', async () => {
    needToken($('su-token').value.trim());
    const file = $('su-file').files[0];
    const full = file ? await readBackup(file) : normalize(blank());
    const auth = Object.assign({ token: $('su-token').value.trim(), tokenBad: false }, await newKey($('su-pass').value.trim()));
    auth.sha = await write(auth, full, null);
    admin = auth; adopt(full); view.msg = '設定完成，請把管理員密碼收好';
    $('setup').hidden = true; $('root').hidden = false; render();
  });
  $('import-file').addEventListener('change', async e => {
    const file = e.target.files[0]; e.target.value = '';
    if (!file) return;
    try { state = await readBackup(file); if (!state.months.includes(view.month)) view.month = state.months[state.months.length - 1]; touch(); view.msg = '已載入備份，確認無誤後按儲存'; }
    catch (err) { view.msg = err.message; }
    render();
  });

  (async function start() {
    document.querySelectorAll('.repo-name').forEach(x => { x.textContent = REPO; });
    try { adopt((await readLatest()).doc.public); render(); }
    catch (e) {
      if (e.code === 'missing') { $('root').hidden = true; $('setup').hidden = false; }
      else $('root').innerHTML = `<p class="empty">${esc(e.code ? e.message : '資料讀取失敗，請重新整理')}</p>`;
    }
  })();
})();
