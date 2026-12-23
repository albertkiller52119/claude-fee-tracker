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
  const USE = { keep: '續用', cancel: '這個月後取消', pending: '還沒回覆', off: '已停用' };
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
  const view = { month: '', edit: false, dirty: false, busy: false, msg: '', confirmDel: null };

  /* ---------- 小工具 ---------- */
  const clone = o => JSON.parse(JSON.stringify(o));
  const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const pad = n => String(n).padStart(2, '0');
  const isMonth = m => /^\d{4}-(0[1-9]|1[0-2])$/.test(m);
  const thisMonth = () => { const d = new Date(); return d.getFullYear() + '-' + pad(d.getMonth() + 1); };
  const today = () => { const d = new Date(); return thisMonth() + '-' + pad(d.getDate()); };
  const nextMonth = m => { let [y, n] = m.split('-').map(Number); if (++n > 12) { n = 1; y++; } return y + '-' + pad(n); };
  const monthLabel = m => { const [y, n] = m.split('-'); return y + ' 年 ' + (+n) + ' 月'; };
  const rocLabel = m => { const [y, n] = m.split('-'); return (y - 1911) + ' 年 ' + (+n) + ' 月'; };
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

  /* ---------- 公開版：只留姓名與繳費狀態 ---------- */
  function toPublic(s) {
    const records = {};
    for (const m of Object.keys(s.records)) {
      records[m] = {};
      for (const id of Object.keys(s.records[m])) {
        const r = s.records[m][id], o = {};
        if (r.use) o.use = r.use;
        if (r.pay) o.pay = r.pay;
        records[m][id] = o;
      }
    }
    return {
      feeTWD: s.feeTWD, feeUSD: s.feeUSD, contact: s.contact, months: s.months,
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
    return { use, pay, date: r.date || '', last5: r.last5 || '', note: r.note || '', preNote: pre ? '已預繳至 ' + rocLabel(mem.prepaid.to) : '' };
  }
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
    const s = { users: 0, due: 0, paid: 0 };
    state.members.filter(x => activeIn(x, m)).forEach(x => {
      const r = rec(x, m);
      if (r.use === 'off') return;
      s.users++;
      if (r.pay === 'exempt') return;
      s.due++; if (r.pay === 'paid') s.paid++;
    });
    s.unpaid = s.due - s.paid;
    return s;
  }

  /* ---------- 畫面 ---------- */
  const options = (list, cur) => list.map(([v, t]) => `<option value="${esc(v)}"${v === cur ? ' selected' : ''}>${esc(t)}</option>`).join('');

  function cardView(mem, r) {
    const meta = [];
    if (r.date) { const p = r.date.split('-'); meta.push(`<span class="num">${esc(+p[1] + '/' + +p[2])} 繳</span>`); }
    if (r.last5) meta.push(`<span class="num">末五碼 ${esc(r.last5)}</span>`);
    if (r.preNote) meta.push(`<span>${esc(r.preNote)}</span>`);
    if (r.use === 'cancel' || r.use === 'pending') meta.push(`<span class="pill p-${r.use}">${r.use === 'cancel' ? '這個月後取消' : '還沒回覆要不要續用'}</span>`);
    return `<div class="card is-${r.pay}"><div class="card-top"><span class="name">${esc(mem.name)}</span><span class="pill p-${r.pay}">${PAY[r.pay]}</span></div>` +
      (mem.email ? `<div class="email">${esc(mem.email)}</div>` : '') +
      (meta.length ? `<div class="meta">${meta.join('')}</div>` : '') +
      (r.note && !(r.preNote && /^已預繳/.test(r.note)) ? `<div class="note-text">${esc(r.note)}</div>` : '') + '</div>';
  }

  function cardEdit(mem, r) {
    const id = esc(mem.id), at = (act, key) => `id="${key}-${id}" data-act="${act}" data-id="${id}"`;
    const row = (key, label, html) => `<label for="${key}-${id}">${label}</label><div>${html}</div>`;
    let h = `<div class="card is-${r.pay}"><div class="fields">`;
    h += row('name', '姓名', `<input type="text" class="wide" ${at('name', 'name')} value="${esc(mem.name)}">`);
    h += row('email', '信箱', `<input type="email" class="wide" ${at('email', 'email')} value="${esc(mem.email)}" placeholder="name@example.com">`);
    h += row('use', '狀態', `<select ${at('use', 'use')}>${options(Object.entries(USE), r.use)}</select>`);
    if (r.use !== 'off') {
      h += row('pay', '繳費', `<select ${at('pay', 'pay')}>${options(Object.entries(PAY), r.pay)}</select>`);
      if (r.pay !== 'exempt') {
        const list = [['', '沒有預繳']];
        let m = view.month;
        for (let i = 0; i < 25; i++, m = nextMonth(m)) list.push([m, rocLabel(m)]);
        const to = mem.prepaid ? mem.prepaid.to : '';
        if (to && !list.some(x => x[0] === to)) list.push([to, rocLabel(to)]);
        h += row('prepaid', '預繳到', `<select ${at('prepaid', 'prepaid')}>${options(list, to)}</select>`);
      }
      if (r.pay === 'paid') {
        h += row('date', '繳費日', `<input type="date" ${at('date', 'date')} value="${esc(r.date)}">`);
        h += row('last5', '末五碼', `<input type="text" class="num five" ${at('last5', 'last5')} value="${esc(r.last5)}" placeholder="12345" inputmode="numeric" maxlength="5">`);
      }
    }
    h += row('note', '備註', `<input type="text" class="wide" ${at('note', 'note')} value="${esc(r.note)}">`);
    h += '</div><div class="row-end">' + (view.confirmDel === mem.id
      ? `<span class="help">所有月份的紀錄都會刪掉</span><button class="btn sm danger" data-act="del" data-id="${id}">確定移除</button>`
      : `<button class="btn sm" data-act="askdel" data-id="${id}" aria-label="移除 ${esc(mem.name)}">移除</button>`) + '</div></div>';
    return h;
  }

  function ledger(m) {
    const rows = state.members.filter(x => activeIn(x, m)).map(mem => ({ mem, r: rec(mem, m) }));
    if (view.edit) {
      const rank = r => r.use === 'off' ? 2 : r.pay === 'exempt' ? 1 : 0;
      rows.sort((a, b) => rank(a.r) - rank(b.r));
      return '<div class="cards">' + rows.map(x => cardEdit(x.mem, x.r)).join('') + '</div>' +
        `<div class="addrow"><input type="text" id="new-name" placeholder="新成員姓名" aria-label="新成員姓名"><button class="btn" data-act="add">加入</button><span class="grow"></span><button class="btn" data-act="addmonth">＋ ${monthLabel(nextMonth(state.months[state.months.length - 1]))}</button></div>`;
    }
    if (!rows.length) return '<p class="empty">這個月還沒有成員。</p>';
    const due = rows.filter(x => x.r.pay === 'unpaid').concat(rows.filter(x => x.r.pay === 'paid'));
    const line = (label, list) => list.length ? `<span>${label}：<b>${list.map(x => esc(x.mem.name)).join('、')}</b></span>` : '';
    const others = line('免繳', rows.filter(x => x.r.pay === 'exempt')) + line('已停用', rows.filter(x => x.r.use === 'off'));
    return (due.length ? '<div class="cards">' + due.map(x => cardView(x.mem, x.r)).join('') + '</div>' : '') + (others ? `<div class="others">${others}</div>` : '');
  }

  function payPanel() {
    const b = state.bank, who = esc(state.contact);
    let body;
    if (view.edit) {
      const f = (key, label, val, type) => `<label class="field">${label}<input type="${type || 'text'}" id="set-${key}" data-set="${key}" value="${esc(val)}"></label>`;
      body = '<div class="settings">' + f('bank.name', '銀行', b.name) + f('bank.account', '帳號', b.account) + f('bank.holder', '戶名', b.holder) +
        f('contact', '管理員稱呼（公開顯示）', state.contact) + f('feeTWD', '每月費用（NT$）', state.feeTWD, 'number') + f('feeUSD', '每月費用（US$）', state.feeUSD, 'number') + '</div>' +
        '<div class="addrow"><button class="btn" data-act="security">更換密碼或金鑰</button><button class="btn" data-act="export">下載備份</button><button class="btn" data-act="import">匯入備份</button></div>';
      return `<section class="panel"><h2>收款與管理設定</h2>${body}</section>`;
    }
    body = b ? `<dl class="pay"><dt>銀行</dt><dd>${esc(b.name)}</dd><dt>帳號</dt><dd><span class="num" id="acct">${esc(b.account)}</span> <button class="btn sm" data-act="copy">複製</button></dd><dt>戶名</dt><dd>${esc(b.holder)}</dd></dl>`
      : `<p class="note-text">匯款帳號不公開，請私訊${who}索取。</p>`;
    return `<section class="panel"><h2>怎麼繳費</h2>${body}<ul class="notes"><li>匯款後把<b>帳號末五碼</b>私訊給${who}，對完帳就會標成「已繳」。</li><li>下個月不用了，月底前跟${who}說，會統一取消。</li><li>用量不夠，可以升級方案，費用另計。</li></ul></section>`;
  }

  function history() {
    const cell = (mem, m) => {
      if (!activeIn(mem, m)) return '<td></td>';
      const [c, t, l] = { none: ['off', '—', '已停用'], paid: ['paid', '✓', '已繳'], exempt: ['exempt', '免', '免繳'], unpaid: ['unpaid', '✕', '未繳'] }[rec(mem, m).pay];
      return `<td><span class="cell p-${c}" title="${l}" aria-label="${l}">${t}</span></td>`;
    };
    return '<section class="panel"><h2>每月紀錄</h2><div class="scroll"><table class="matrix"><thead><tr><th>姓名</th>' +
      state.months.map(m => `<th class="num">${m.replace('-', '/')}</th>`).join('') + '</tr></thead><tbody>' +
      state.members.map(x => `<tr><td class="name">${esc(x.name)}</td>${state.months.map(m => cell(x, m)).join('')}</tr>`).join('') +
      '</tbody></table></div><div class="legend"><span><span class="cell p-paid">✓</span>已繳</span><span><span class="cell p-unpaid">✕</span>未繳</span><span><span class="cell p-exempt">免</span>免繳</span><span><span class="cell p-off">—</span>已停用</span></div></section>';
  }

  function render() {
    const m = view.month, s = stats(m), [y, n] = m.split('-').map(Number);
    const end = new Date(y, n, 0), now = new Date(); now.setHours(0, 0, 0, 0);
    const days = Math.round((end - now) / 86400000);
    const pct = s.due ? Math.round(s.paid / s.due * 100) : 0;
    const oneYear = state.months.every(x => x.slice(0, 4) === state.months[0].slice(0, 4));
    const focus = document.activeElement && document.activeElement.id;
    $('root').innerHTML = `<div class="wrap">
      <header><div><div class="eyebrow">CLAUDE TEAM</div><h1>Claude 共用費用簿</h1>
      <div class="fee">每人每月 <b class="num">${money(state.feeTWD)}</b>（US$${esc(state.feeUSD)}），當月月底前繳清</div></div>
      <div class="deadline${days >= 0 && days <= 7 ? ' urgent' : ''}"><div class="k">${n} 月截止 ${n}/${end.getDate()}</div><div class="d">${days < 0 ? '已截止' : days === 0 ? '今天截止' : '還剩 ' + days + ' 天'}</div></div></header>
      <section class="panel"><div class="bar"><h2>${monthLabel(m)}<span class="sub">使用中 ${s.users} 人</span></h2><div class="tabs" role="group" aria-label="選擇月份">
      ${state.months.map(x => `<button class="tab" data-act="month" data-m="${x}" aria-pressed="${x === m}">${oneYear ? +x.slice(5) + ' 月' : x.slice(0, 4) + '/' + +x.slice(5)}</button>`).join('')}</div></div>
      <div class="summary"><div class="stats"><div class="stat"><div class="k">已繳</div><div class="v num">${s.paid} / ${s.due}<small>人</small></div></div>
      <div class="stat ok"><div class="k">已收</div><div class="v num">${money(s.paid * state.feeTWD)}</div></div>
      <div class="stat${s.unpaid ? ' bad' : ''}"><div class="k">待收</div><div class="v num">${money(s.unpaid * state.feeTWD)}</div></div></div>
      <div class="progress" role="progressbar" aria-valuenow="${pct}" aria-valuemin="0" aria-valuemax="100" aria-label="繳費進度"><i style="width:${pct}%"></i></div></div>
      ${ledger(m)}</section>${payPanel()}${history()}
      <p class="foot">${state.updatedAt ? '最後更新 ' + esc(state.updatedAt) : ''}${admin ? '' : ' <button class="link" data-act="login">管理員登入</button>'}</p>
      ${admin ? '<div class="editbar"><span class="msg" role="status"></span><span class="btns"></span></div>' : ''}</div>`;
    paintBar();
    if (focus && $(focus)) $(focus).focus();
  }

  // 只更新底部工具列，打字時不重畫整頁
  function paintBar() {
    const bar = document.querySelector('.editbar');
    if (!bar) return;
    const idle = admin.tokenBad ? 'GitHub 金鑰失效，請到「編輯」更換金鑰後再修改'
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
    month(t) { view.month = t.dataset.m; view.confirmDel = null; render(); },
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
    else if (act === 'note') patch(mem.id, { note: t.value });
    else if (act === 'last5') { t.value = t.value.replace(/\D/g, '').slice(0, 5); patch(mem.id, { last5: t.value }); }
  });
  // 下拉選單：會影響其他欄位，要重畫
  document.addEventListener('change', e => {
    const t = e.target, mem = t.tagName === 'SELECT' && member(t.dataset.id);
    if (!mem) return;
    if (t.dataset.act === 'use') patch(mem.id, { use: t.value });
    else if (t.dataset.act === 'pay') setPay(mem, t.value);
    else if (t.dataset.act === 'prepaid') setPrepaid(mem, t.value);
    render();
  });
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
