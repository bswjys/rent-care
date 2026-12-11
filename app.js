/* ─────────────────────────────────────────────────────────────
   집수리노트 · 월세집 보수 · 퇴거 증명 기록장
   1) 기록/사진은 IndexedDB에 저장 (사진은 1400px JPEG로 압축)
   2) 비밀번호 잠금 시 PBKDF2(250k) → AES-GCM 256으로 전부 암호화
   3) 카톡 공유는 navigator.share(파일 포함) → 텍스트 공유 → 복사 폴백
   ───────────────────────────────────────────────────────────── */
'use strict';

(function () {
  // ── 작은 도구들 ─────────────────────────────
  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, (c) => (
      { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]
    ));
  }
  function uid() {
    if (window.crypto && crypto.randomUUID) return crypto.randomUUID();
    return 'r-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 9);
  }
  function pad(n) { return String(n).padStart(2, '0'); }
  function todayISO() {
    const d = new Date();
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
  }
  function fmtDot(iso) {
    if (!iso) return '';
    const p = String(iso).split('-');
    return p.length === 3 ? `${p[0]}.${p[1]}.${p[2]}` : String(iso);
  }
  function koDate(iso) {
    if (!iso) return '';
    const p = String(iso).split('-').map(Number);
    return p.length === 3 ? `${p[0]}년 ${p[1]}월 ${p[2]}일` : String(iso);
  }
  function shortStamp(ts) {
    if (!ts) return '';
    const d = new Date(ts);
    const now = new Date();
    if (d.toDateString() === now.toDateString()) return '오늘';
    return `${d.getMonth() + 1}.${d.getDate()}`;
  }
  function won(n) {
    const v = Math.round(Number(n) || 0);
    return v.toLocaleString('ko-KR') + '원';
  }
  function clampText(s, n) { return String(s == null ? '' : s).slice(0, n); }

  // ── 분류 ─────────────────────────────────────
  const KINDS = {
    movein: { label: '입주 시 하자', cls: 'k-movein', help: '입주 때부터 있던 하자예요. 퇴거할 때 내 책임이 아님을 남겨요.' },
    repair: { label: '거주 중 보수', cls: 'k-repair', help: '거주 중 생긴 문제를 고친 기록이에요. 집주인에게 청구할 수 있어요.' },
    moveout: { label: '퇴거·원상복구', cls: 'k-moveout', help: '나가면서 정리·복구한 기록이에요.' },
    doc: { label: '서류·거래', cls: 'k-doc', help: '계약서·확정일자·이체내역처럼 나중에 증명이 될 서류예요.' }
  };
  const SPACES = { bath: '욕실', kitchen: '주방', living: '거실/방', window: '창호/결로', boiler: '보일러/배관', entry: '현관/기타' };
  const DOC_TYPES = { contract: '임대차계약서', fixed: '확정일자', registry: '등기부등본', transfer: '보증금·월세 이체', receipt: '수리비 영수증', tax: '세금·공과금', etc: '기타 서류' };
  const CATS = Object.assign({}, SPACES, DOC_TYPES);
  const STATUSES = {
    claim: { label: '집주인 청구', cls: 'st-claim' },
    negotiating: { label: '협의중', cls: 'st-negotiating' },
    settled: { label: '정산완료', cls: 'st-settled' },
    tenant: { label: '세입자 부담', cls: 'st-tenant' },
    record: { label: '기록만(증명용)', cls: 'st-record' }
  };
  const PHOTO_TAGS = { before: '수리 전', after: '수리 후', ref: '참고' };
  const LANDLORD_STATUSES = ['claim', 'negotiating', 'settled'];
  const MAX_PHOTOS = 20;
  const SHARE_PHOTO_LIMIT = 10;
  const DB_NAME = 'rent-care-db';
  const DB_VER = 1;
  const VERIFY_TEXT = 'rent-care-unlocked-v1';
  const PBKDF2_ITER = 250000;
  const HIDDEN_LOCK_MS = 30000;

  // ── 암호화 ───────────────────────────────────
  const te = new TextEncoder();
  const td = new TextDecoder();

  function b64(bytes) {
    const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    let s = '';
    const CH = 0x8000;
    for (let i = 0; i < arr.length; i += CH) {
      s += String.fromCharCode.apply(null, arr.subarray(i, i + CH));
    }
    return btoa(s);
  }
  function unb64(str) {
    const s = atob(str);
    const arr = new Uint8Array(s.length);
    for (let i = 0; i < s.length; i++) arr[i] = s.charCodeAt(i);
    return arr;
  }

  const Vault = {
    enabled: false,
    key: null,
    async seal(obj) {
      if (!this.enabled || !this.key) return { v: 0, data: obj };
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, this.key, te.encode(JSON.stringify(obj)));
      return { v: 1, iv: b64(iv), ct: b64(ct) };
    },
    async open(payload) {
      if (!payload) return null;
      if (payload.v === 0) return payload.data;
      if (!this.key) throw new Error('locked');
      const pt = await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: unb64(payload.iv) }, this.key, unb64(payload.ct)
      );
      return JSON.parse(td.decode(pt));
    }
  };

  async function deriveKey(pw, saltBytes, iterations) {
    const base = await crypto.subtle.importKey('raw', te.encode(pw), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt: saltBytes, iterations: iterations || PBKDF2_ITER, hash: 'SHA-256' },
      base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']
    );
  }
  async function makeVerifier(key) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, te.encode(VERIFY_TEXT));
    return { iv: b64(iv), ct: b64(ct) };
  }
  async function checkPassword(pw, sec) {
    if (!sec || !sec.verifier) return null;
    try {
      const key = await deriveKey(pw, unb64(sec.salt), sec.iterations || PBKDF2_ITER);
      const pt = await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: unb64(sec.verifier.iv) }, key, unb64(sec.verifier.ct)
      );
      return td.decode(pt) === VERIFY_TEXT ? key : null;
    } catch (e) {
      return null;
    }
  }

  // ── IndexedDB ────────────────────────────────
  let db = null;
  function openDb() {
    return new Promise((resolve, reject) => {
      const req = indexedDB.open(DB_NAME, DB_VER);
      req.onupgradeneeded = () => {
        const d = req.result;
        if (!d.objectStoreNames.contains('records')) d.createObjectStore('records', { keyPath: 'id' });
        if (!d.objectStoreNames.contains('photos')) d.createObjectStore('photos', { keyPath: 'id' });
        if (!d.objectStoreNames.contains('thumbs')) d.createObjectStore('thumbs', { keyPath: 'id' });
        if (!d.objectStoreNames.contains('meta')) d.createObjectStore('meta', { keyPath: 'key' });
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
  }
  function pReq(req) {
    return new Promise((resolve, reject) => {
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
  }
  async function idbAll(name) { return pReq(db.transaction(name, 'readonly').objectStore(name).getAll()); }
  async function idbGet(name, key) { return pReq(db.transaction(name, 'readonly').objectStore(name).get(key)); }
  function writeTx(stores, fn) {
    return new Promise((resolve, reject) => {
      const tx = db.transaction(stores, 'readwrite');
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
      tx.onabort = () => reject(tx.error || new Error('aborted'));
      try { fn(tx); } catch (e) { try { tx.abort(); } catch (_) { /* noop */ } reject(e); }
    });
  }

  const DEFAULT_SETTINGS = { property: '', tenant: '', landlord: '' };

  async function getSecurity() {
    const row = await idbGet('meta', 'security');
    return row ? row.value : null;
  }
  async function getRowCounts() {
    return {
      records: (await idbAll('records')).length,
      photos: (await idbAll('photos')).length
    };
  }
  async function loadSettings() {
    const row = await idbGet('meta', 'settings');
    if (!row) return Object.assign({}, DEFAULT_SETTINGS);
    try {
      return Object.assign({}, DEFAULT_SETTINGS, await Vault.open(row.payload));
    } catch (e) {
      return Object.assign({}, DEFAULT_SETTINGS);
    }
  }
  async function saveSettings(s) {
    const payload = await Vault.seal(s);
    await writeTx(['meta'], (tx) => { tx.objectStore('meta').put({ key: 'settings', payload }); });
    state.settings = Object.assign({}, DEFAULT_SETTINGS, s);
  }

  async function loadAll() {
    const [recRows, thumbRows, settings] = await Promise.all([idbAll('records'), idbAll('thumbs'), loadSettings()]);
    const records = [];
    for (const row of recRows) {
      try {
        const data = await Vault.open(row.payload);
        if (data) { data.id = row.id; records.push(data); }
      } catch (e) { console.warn('record read failed', e); }
    }
    const thumbs = {};
    for (const row of thumbRows) {
      try {
        const t = await Vault.open(row.payload);
        if (t) (thumbs[row.recId] = thumbs[row.recId] || []).push(Object.assign({ id: row.id, recId: row.recId }, t));
      } catch (e) { /* skip broken thumb */ }
    }
    Object.keys(thumbs).forEach((k) => thumbs[k].sort((a, b) => (a.createdAt || 0) - (b.createdAt || 0)));
    state.records = records;
    state.thumbs = thumbs;
    state.settings = settings;
  }

  // ── 상태 ─────────────────────────────────────
  const state = {
    records: [],
    thumbs: {},
    settings: Object.assign({}, DEFAULT_SETTINGS),
    kind: 'all',
    space: 'all',
    status: 'all',
    sort: 'desc',
    formKind: 'repair',
    editingId: null,
    draft: [],
    detailId: null,
    reportKind: 'all',
    reportDocs: false,
    reportPhotos: {},
    locked: false,
    lockEnabled: false,
    lbItems: [],
    lbIndex: 0,
    lbToken: 0,
    lbDate: '',
    draftBusy: false
  };

  // ── 통계 ─────────────────────────────────────
  function stats() {
    const all = state.records;
    const main = all.filter((r) => r.kind !== 'doc');
    const docs = all.filter((r) => r.kind === 'doc');
    const sums = { claimDue: 0, landlord: 0, settled: 0, tenant: 0 };
    const counts = { total: all.length, main: main.length, movein: 0, repair: 0, moveout: 0, settled: 0, doc: docs.length };
    main.forEach((r) => {
      const c = Number(r.cost) || 0;
      if (r.status === 'claim' || r.status === 'negotiating') sums.claimDue += c;
      if (LANDLORD_STATUSES.indexOf(r.status) >= 0) sums.landlord += c;
      if (r.status === 'settled') { sums.settled += c; counts.settled++; }
      if (r.status === 'tenant') sums.tenant += c;
      counts[r.kind] = (counts[r.kind] || 0) + 1;
    });
    return { sums, counts };
  }

  // ── 렌더 ─────────────────────────────────────
  function renderSummary() {
    const s = stats();
    $('#sumClaim').textContent = won(s.sums.claimDue);
    $('#sumCount').textContent = s.counts.main;
    $('#sumMovein').textContent = s.counts.movein || 0;
    $('#sumSettled').textContent = s.counts.settled;
    $('#sumDocs').textContent = s.counts.doc;
    const hasSample = state.records.some((r) => r.sample);
    $('#sumBadge').hidden = !hasSample;
    $('#sampleBanner').hidden = !hasSample;
    if (!s.counts.total) {
      $('#sumSub').textContent = '아직 기록이 없어요';
    } else {
      $('#sumSub').textContent = `정산 완료 ${s.counts.settled}건 ${won(s.sums.settled)} · 세입자 부담 ${won(s.sums.tenant)}`;
    }
  }

  function renderChips() {
    const useDocs = state.kind === 'doc';
    const map = useDocs ? DOC_TYPES : SPACES;
    let html = `<button type="button" class="chip${state.space === 'all' ? ' on' : ''}" data-space="all">전체</button>`;
    Object.keys(map).forEach((k) => {
      html += `<button type="button" class="chip${state.space === k ? ' on' : ''}" data-space="${k}">${esc(map[k])}</button>`;
    });
    $('#spaceChips').innerHTML = html;
  }

  function filtered() {
    let list = state.records.slice();
    if (state.kind !== 'all') list = list.filter((r) => r.kind === state.kind);
    if (state.space !== 'all') list = list.filter((r) => r.space === state.space);
    if (state.status !== 'all') list = list.filter((r) => r.status === state.status);
    list.sort((a, b) => {
      const d = String(a.date).localeCompare(String(b.date));
      if (d !== 0) return state.sort === 'asc' ? d : -d;
      return state.sort === 'asc' ? (a.createdAt || 0) - (b.createdAt || 0) : (b.createdAt || 0) - (a.createdAt || 0);
    });
    return list;
  }

  function cardHtml(r) {
    const kind = KINDS[r.kind] || KINDS.repair;
    const st = STATUSES[r.status] || STATUSES.record;
    const thumbs = (state.thumbs[r.id] || []);
    const shown = thumbs.slice(0, 4);
    let photosHtml = '';
    if (shown.length) {
      photosHtml = `<div class="rec-photos">${shown.map((p) => `
        <span class="rec-photo">${p.thumb ? `<img src="${p.thumb}" alt="">` : ''}${p.tag ? `<span class="ptag">${PHOTO_TAGS[p.tag] || ''}</span>` : ''}</span>`).join('')}
        ${thumbs.length > 4 ? `<span class="rec-photo more">+${thumbs.length - 4}</span>` : ''}</div>`;
    }
    return `<article class="rec" data-id="${esc(r.id)}">
      <div class="rec-open" data-open="${esc(r.id)}" role="button" tabindex="0" aria-label="${esc(r.title)} 자세히 보기">
        <div class="rec-top">
          <span class="rec-date">${fmtDot(r.date)}</span>
          <span class="rec-badges">${r.sample ? '<span class="badge sample">샘플</span>' : ''}<span class="badge ${st.cls}">${esc(st.label)}</span></span>
        </div>
        <div class="rec-tags">
          <span class="tag ${kind.cls}">${esc(kind.label)}</span>
          <span class="tag sp">${esc(CATS[r.space] || '기타')}</span>
        </div>
        <h3 class="rec-title">${esc(r.title)}</h3>
        ${r.detail ? `<p class="rec-detail">${esc(r.detail)}</p>` : ''}
        ${(r.cost || r.vendor) ? `<div class="rec-meta">${r.cost ? `<span class="rec-won">${won(r.cost)}</span>` : ''}${r.vendor ? `<span class="rec-vendor">${esc(r.vendor)}</span>` : ''}</div>` : ''}
        ${photosHtml}
      </div>
      <div class="rec-foot">
        <button type="button" class="share-btn" data-share="${esc(r.id)}">
          <svg viewBox="0 0 24 24" width="17" height="17" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"><path d="M12 16V4"/><path d="m7.5 8.5 4.5-4.5 4.5 4.5"/><path d="M5 13v5a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2v-5"/></svg>
          카톡으로 보내기${thumbs.length ? ` · 사진 ${thumbs.length}` : ''}
        </button>
        ${r.lastSharedAt ? `<span class="sent-note">${shortStamp(r.lastSharedAt)} 보냄</span>` : ''}
      </div>
    </article>`;
  }

  function renderList() {
    const list = filtered();
    $('#listCount').textContent = list.length;
    $('#sortBtn').textContent = state.sort === 'desc' ? '최신순' : '오래된순';
    $('#empty').hidden = state.records.length > 0;
    if (!list.length) {
      $('#list').innerHTML = state.records.length ? `<div class="card empty-filter">
        <p>이 조건에 맞는 기록이 없어요.</p>
        <button type="button" class="ghost-btn small" id="resetFilter">필터 초기화</button>
      </div>` : '';
      return;
    }
    $('#list').innerHTML = list.map(cardHtml).join('');
  }

  function renderAll() {
    renderSummary();
    renderChips();
    renderList();
    updateMenuState();
  }

  function updateMenuState() {
    const hasSample = state.records.some((r) => r.sample);
    $('#menuSampleLabel').textContent = hasSample ? '샘플 기록 삭제' : '샘플 기록 넣어보기';
    $('#menuLockLabel').textContent = state.lockEnabled ? '앱 잠금 켜짐' : '앱 잠금';
    $('#menuLockSub').textContent = state.lockEnabled ? '비밀번호 변경 · 잠금 해제' : '비밀번호로 기록을 보호해요';
  }

  // ── 모달 ─────────────────────────────────────
  const hideTimers = {};
  function openModal(id) {
    const el = document.getElementById(id);
    if (!el) return;
    if (hideTimers[id]) { clearTimeout(hideTimers[id]); delete hideTimers[id]; }
    if (!el.hidden) { el.classList.add('show'); return; }
    el.hidden = false;
    requestAnimationFrame(() => requestAnimationFrame(() => el.classList.add('show')));
    document.body.classList.add('locked');
  }
  function closeModal(id) {
    const el = document.getElementById(id);
    if (!el || el.hidden) return;
    el.classList.remove('show');
    hideTimers[id] = setTimeout(() => { el.hidden = true; delete hideTimers[id]; }, 170);
    if (!$('.modal:not([hidden]).show') && !$('#lightbox:not([hidden])')) document.body.classList.remove('locked');
  }
  function closeAllModals() {
    ['recordModal', 'detailModal', 'reportModal', 'moreModal', 'backupModal', 'importModal', 'settingsModal',
      'shareModal', 'confirmModal', 'aboutModal', 'lockModal', 'forgotModal'].forEach((id) => {
      const el = document.getElementById(id);
      if (el && !el.hidden) { el.classList.remove('show'); el.hidden = true; }
    });
    closeLightbox();
    document.body.classList.remove('locked');
  }

  let confirmResolve = null;
  function askConfirm(opts) {
    const o = Object.assign({ title: '확인', message: '', okLabel: '확인', danger: true }, opts || {});
    $('#confirmTitle').textContent = o.title;
    $('#confirmMsg').textContent = o.message;
    $('#confirmOk').textContent = o.okLabel;
    $('#confirmOk').classList.toggle('danger', !!o.danger);
    openModal('confirmModal');
    return new Promise((resolve) => { confirmResolve = resolve; });
  }
  function resolveConfirm(v) {
    if (!confirmResolve) return;
    const fn = confirmResolve;
    confirmResolve = null;
    closeModal('confirmModal');
    fn(v);
  }

  // ── 토스트 ───────────────────────────────────
  let toastTimer = null;
  function toast(msg, action) {
    const t = $('#toast');
    t.innerHTML = '';
    t.className = 'toast show';
    t.hidden = false;
    const span = document.createElement('span');
    span.textContent = msg;
    t.appendChild(span);
    if (action) {
      t.classList.add('action');
      const b = document.createElement('button');
      b.type = 'button';
      b.textContent = action.label;
      b.addEventListener('click', () => { action.fn(); hideToast(); });
      t.appendChild(b);
    }
    clearTimeout(toastTimer);
    toastTimer = setTimeout(hideToast, action ? 6000 : 2600);
  }
  function hideToast() {
    const t = $('#toast');
    t.classList.remove('show');
    setTimeout(() => { t.hidden = true; }, 220);
  }

  // ── 사진 압축 ────────────────────────────────
  function loadImageFile(file) {
    return new Promise((resolve, reject) => {
      const url = URL.createObjectURL(file);
      const img = new Image();
      img.onload = () => { URL.revokeObjectURL(url); resolve(img); };
      img.onerror = () => { URL.revokeObjectURL(url); reject(new Error('image decode failed')); };
      img.src = url;
    });
  }
  function drawScaled(src, max) {
    let w = src.naturalWidth || src.width;
    let h = src.naturalHeight || src.height;
    if (w > max) { h = Math.round((h * max) / w); w = max; }
    const c = document.createElement('canvas');
    c.width = w; c.height = h;
    const ctx = c.getContext('2d');
    ctx.fillStyle = '#FFFFFF';
    ctx.fillRect(0, 0, w, h);
    ctx.drawImage(src, 0, 0, w, h);
    return c;
  }
  async function compressPhoto(file) {
    const img = await loadImageFile(file);
    const full = drawScaled(img, 1400);
    const dataUrl = full.toDataURL('image/jpeg', 0.82);
    const thumbCanvas = drawScaled(full, 360);
    const thumb = thumbCanvas.toDataURL('image/jpeg', 0.72);
    return { dataUrl, thumb, w: full.width, h: full.height };
  }
  async function thumbFromDataUrl(dataUrl) {
    return new Promise((resolve, reject) => {
      const img = new Image();
      img.onload = () => resolve(drawScaled(img, 360).toDataURL('image/jpeg', 0.72));
      img.onerror = () => reject(new Error('thumb failed'));
      img.src = dataUrl;
    });
  }

  async function handlePhotos(files) {
    if (!files || !files.length) return;
    if (state.draftBusy) return;
    const room = MAX_PHOTOS - state.draft.length;
    if (room <= 0) { toast(`사진은 한 기록에 ${MAX_PHOTOS}장까지 넣을 수 있어요`); return; }
    const picked = Array.from(files).slice(0, room);
    state.draftBusy = true;
    const note = $('#photoBusy');
    if (note) note.hidden = false;
    let added = 0; let failed = 0;
    for (const f of picked) {
      if (!/^image\//.test(f.type || '')) { failed++; continue; }
      try {
        const c = await compressPhoto(f);
        state.draft.push(Object.assign({
          id: uid(),
          tag: state.formKind === 'doc' ? null : 'before',
          caption: '',
          createdAt: Date.now() + added
        }, c));
        added++;
      } catch (e) { failed++; }
    }
    state.draftBusy = false;
    if (note) note.hidden = true;
    renderDraft();
    if (added) toast(`사진 ${added}장을 넣었어요`);
    if (failed) toast(`사진 ${failed}장을 읽지 못했어요. 다른 사진으로 시도해 주세요.`);
  }

  function draftRowHtml(p, i) {
    const tags = state.formKind === 'doc' ? '' : `
      <div class="tag-chips">
        ${Object.keys(PHOTO_TAGS).map((k) => `<button type="button" class="tag-chip${p.tag === k ? ' on' : ''}" data-tag="${k}" data-pid="${esc(p.id)}">${PHOTO_TAGS[k]}</button>`).join('')}
      </div>`;
    return `<div class="ph-row" data-pid="${esc(p.id)}">
      <button type="button" class="ph-thumb" data-photo="${i}" aria-label="사진 크게 보기"><img src="${p.thumb || p.dataUrl}" alt=""></button>
      <div class="ph-fields">
        ${tags}
        <input type="text" class="ph-caption" data-caption="${esc(p.id)}" maxlength="60" placeholder="사진 설명 (선택)" value="${esc(p.caption || '')}">
      </div>
      <button type="button" class="ph-del" data-del="${esc(p.id)}" aria-label="사진 빼기">×</button>
    </div>`;
  }
  function renderDraft() {
    $('#draftPhotos').innerHTML = state.draft.map(draftRowHtml).join('');
    $('#photoCount').textContent = `${state.draft.length}장`;
  }

  // ── 기록 모달 ────────────────────────────────
  function rebuildSpaceSelect(kind, value) {
    const map = kind === 'doc' ? DOC_TYPES : SPACES;
    const keys = Object.keys(map);
    $('#recSpace').innerHTML = keys.map((k) => `<option value="${k}">${esc(map[k])}</option>`).join('');
    $('#recSpace').value = keys.indexOf(value) >= 0 ? value : keys[0];
  }
  function setFormKind(kind, keepSpace) {
    state.formKind = kind;
    $$('#formKind .seg-btn').forEach((b) => b.classList.toggle('on', b.dataset.kind === kind));
    $('#kindHelp').textContent = KINDS[kind].help;
    rebuildSpaceSelect(kind, keepSpace);
    if (!keepSpace) {
      $('#recStatus').value = kind === 'doc' ? 'record' : 'claim';
    }
    $$('#formKind .seg-btn').forEach((b) => b.setAttribute('aria-pressed', b.dataset.kind === kind ? 'true' : 'false'));
  }

  async function openRecordModal(rec) {
    state.editingId = rec ? rec.id : null;
    state.draft = [];
    $('#recTitle').textContent = rec ? '기록 수정' : '새 기록';
    $('#recId').value = rec ? rec.id : '';
    $('#recDate').value = rec ? rec.date : todayISO();
    $('#recName').value = rec ? rec.title : '';
    $('#recDetail').value = rec ? rec.detail || '' : '';
    $('#recCost').value = rec && rec.cost ? rec.cost : '';
    $('#recVendor').value = rec ? rec.vendor || '' : '';
    $('#recMemo').value = rec ? rec.memo || '' : '';
    setFormKind(rec ? rec.kind : 'repair', rec ? rec.space : null);
    if (rec) $('#recStatus').value = rec.status;
    $('#draftPhotos').innerHTML = '';
    $('#photoCount').textContent = '0장';
    openModal('recordModal');
    if (rec) {
      try {
        const photos = await fullPhotos(rec.id);
        state.draft = photos.map((p) => ({
          id: p.id, tag: p.tag || null, caption: p.caption || '', dataUrl: p.dataUrl, thumb: p.thumb,
          w: p.w, h: p.h, createdAt: p.createdAt || Date.now()
        }));
      } catch (e) { console.warn(e); }
      renderDraft();
    }
    if (!rec) setTimeout(() => $('#recName').focus(), 220);
  }

  async function persistRecord(rec, draft, oldPhotoIds) {
    const now = Date.now();
    const record = Object.assign({}, rec, { updatedAt: now });
    const recPayload = await Vault.seal(record);
    const photoRows = [];
    const thumbRows = [];
    for (const p of draft) {
      if (!p.dataUrl) continue;
      const meta = { tag: p.tag || null, caption: clampText(p.caption, 80), w: p.w || 0, h: p.h || 0, createdAt: p.createdAt || now };
      photoRows.push({ id: p.id, recId: record.id, payload: await Vault.seal(Object.assign({}, meta, { dataUrl: p.dataUrl })) });
      thumbRows.push({ id: p.id, recId: record.id, payload: await Vault.seal(Object.assign({}, meta, { thumb: p.thumb || '' })) });
    }
    await writeTx(['records', 'photos', 'thumbs'], (tx) => {
      tx.objectStore('records').put({ id: record.id, payload: recPayload });
      const photoStore = tx.objectStore('photos');
      const thumbStore = tx.objectStore('thumbs');
      (oldPhotoIds || []).forEach((id) => { photoStore.delete(id); thumbStore.delete(id); });
      photoRows.forEach((row) => photoStore.put(row));
      thumbRows.forEach((row) => thumbStore.put(row));
    });
    return record;
  }

  const photoCache = new Map();
  function cachedPhotos(recId) {
    if (!photoCache.has(recId)) {
      photoCache.set(recId, fullPhotos(recId).catch(() => []));
    }
    return photoCache.get(recId);
  }
  function dropPhotoCache(recId) {
    if (recId) photoCache.delete(recId); else photoCache.clear();
  }

  async function fullPhotos(recId) {
    const metas = (state.thumbs[recId] || []);
    const out = [];
    for (const meta of metas) {
      const row = await idbGet('photos', meta.id);
      if (!row) continue;
      try {
        const d = await Vault.open(row.payload);
        if (d) out.push(Object.assign({}, meta, d, { id: meta.id, recId }));
      } catch (e) { /* skip */ }
    }
    out.sort((a, b) => (a.createdAt || 0) - (b.createdAt || 0));
    return out;
  }

  async function saveRecordFromForm() {
    const title = $('#recName').value.trim();
    const date = $('#recDate').value || todayISO();
    if (!title) { toast('제목을 적어 주세요'); $('#recName').focus(); return; }
    const costRaw = $('#recCost').value.trim();
    if (costRaw !== '' && !Number.isFinite(Number(costRaw))) { toast('비용은 숫자로 적어 주세요'); $('#recCost').focus(); return; }
    const cost = costRaw === '' ? 0 : Math.max(0, Math.round(Number(costRaw)));
    const existing = state.records.find((r) => r.id === state.editingId);
    if (Number(existing && existing.sample) && state.draft.length === 0) { /* sample may lose photos */ }
    const rec = {
      id: existing ? existing.id : uid(),
      date,
      kind: state.formKind,
      space: $('#recSpace').value,
      title: clampText(title, 80),
      detail: clampText($('#recDetail').value.trim(), 1000),
      cost,
      status: $('#recStatus').value,
      vendor: clampText($('#recVendor').value.trim(), 120),
      memo: clampText($('#recMemo').value.trim(), 800),
      createdAt: existing ? existing.createdAt : Date.now(),
      updatedAt: Date.now(),
      lastSharedAt: existing ? existing.lastSharedAt || null : null,
      sample: existing ? !!existing.sample : false
    };
    const btn = $('#recSave');
    btn.disabled = true;
    const oldText = btn.textContent;
    btn.textContent = '저장 중…';
    try {
      const oldIds = ((state.thumbs[rec.id] || []).map((p) => p.id));
      const saved = await persistRecord(rec, state.draft, oldIds);
      state.thumbs[rec.id] = state.draft.map((p) => ({
        id: p.id, recId: rec.id, tag: p.tag || null, caption: p.caption || '', thumb: p.thumb,
        w: p.w, h: p.h, createdAt: p.createdAt
      })).sort((a, b) => (a.createdAt || 0) - (b.createdAt || 0));
      const idx = state.records.findIndex((r) => r.id === saved.id);
      if (idx >= 0) state.records[idx] = saved; else state.records.unshift(saved);
      state.draft = [];
      dropPhotoCache(rec.id);
      closeModal('recordModal');
      renderAll();
      toast(existing ? '기록을 수정했어요' : '기록을 저장했어요');
    } catch (e) {
      console.error(e);
      toast('저장하지 못했어요. 저장 공간을 확인해 주세요.');
    } finally {
      btn.disabled = false;
      btn.textContent = oldText;
    }
  }

  // ── 상세 ─────────────────────────────────────
  function openDetail(id) {
    const r = state.records.find((x) => x.id === id);
    if (!r) return;
    state.detailId = id;
    const kind = KINDS[r.kind] || KINDS.repair;
    const st = STATUSES[r.status] || STATUSES.record;
    const photos = state.thumbs[id] || [];
    const facts = [];
    if (r.cost) facts.push(['비용', won(r.cost)]);
    facts.push(['정산', st.label]);
    if (r.vendor) facts.push([r.kind === 'doc' ? '발급·거래처' : '수리 업체', r.vendor]);
    if (r.lastSharedAt) facts.push(['카톡 발송', `${fmtDot(todayISOFrom(r.lastSharedAt))} ${new Date(r.lastSharedAt).toLocaleTimeString('ko-KR', { hour: '2-digit', minute: '2-digit' })}`]);
    $('#detailTitle').textContent = r.sample ? '샘플 기록' : kind.label;
    $('#detailBody').innerHTML = `
      <div class="detail-top">
        <span class="tag ${kind.cls}">${esc(kind.label)}</span>
        <span class="tag sp">${esc(CATS[r.space] || '기타')}</span>
        <span class="badge ${st.cls}">${esc(st.label)}</span>
        ${r.sample ? '<span class="badge sample">샘플</span>' : ''}
      </div>
      <h3 class="detail-title">${esc(r.title)}</h3>
      <p class="detail-date">${koDate(r.date)}</p>
      ${r.detail ? `<div class="detail-block"><h3>내용</h3><p>${esc(r.detail)}</p></div>` : ''}
      ${r.memo ? `<div class="detail-block"><h3>메모</h3><p>${esc(r.memo)}</p></div>` : ''}
      <dl class="fact-grid">${facts.map(([k, v]) => `<div class="fact"><dt>${esc(k)}</dt><dd>${esc(v)}</dd></div>`).join('')}</dl>
      ${photos.length ? `<div class="detail-block"><h3>사진 ${photos.length}장</h3><div class="detail-photos">${photos.map((p, i) => `
        <button type="button" class="detail-photo" data-photo="${i}" aria-label="사진 ${i + 1} 크게 보기">
          <img src="${p.thumb || ''}" alt="">${p.tag ? `<span class="ptag">${PHOTO_TAGS[p.tag] || ''}</span>` : ''}
        </button>`).join('')}</div></div>` : ''}
      <p class="detail-sent">${r.lastSharedAt ? `${shortStamp(r.lastSharedAt)}에 카톡으로 보냈어요.` : '아직 집주인에게 보내지 않았어요.'}</p>
    `;
    openModal('detailModal');
  }
  function todayISOFrom(ts) {
    const d = new Date(ts);
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
  }

  async function deleteRecordById(id) {
    const r = state.records.find((x) => x.id === id);
    if (!r) return;
    const ok = await askConfirm({
      title: '기록 삭제',
      message: `"${r.title}" 기록을 지울까요?\n사진도 함께 지워지고 되돌릴 수 없어요.`,
      okLabel: '삭제'
    });
    if (!ok) return;
    try {
      const photoIds = (state.thumbs[id] || []).map((p) => p.id);
      await writeTx(['records', 'photos', 'thumbs'], (tx) => {
        tx.objectStore('records').delete(id);
        photoIds.forEach((pid) => { tx.objectStore('photos').delete(pid); tx.objectStore('thumbs').delete(pid); });
      });
      state.records = state.records.filter((x) => x.id !== id);
      delete state.thumbs[id];
      dropPhotoCache(id);
      if (state.detailId === id) { state.detailId = null; closeModal('detailModal'); }
      renderAll();
      toast('기록을 지웠어요');
    } catch (e) {
      console.error(e);
      toast('삭제하지 못했어요');
    }
  }

  // ── 사진 크게 보기 ───────────────────────────
  function openLightbox(items, index, lbDate) {
    state.lbItems = items;
    state.lbIndex = Math.max(0, Math.min(index, items.length - 1));
    state.lbDate = lbDate || '';
    $('#lightbox').hidden = false;
    document.body.classList.add('locked');
    showLightbox();
  }
  function closeLightbox() {
    if ($('#lightbox').hidden) return;
    $('#lightbox').hidden = true;
    state.lbItems = [];
    if (!$('.modal:not([hidden]).show')) document.body.classList.remove('locked');
  }
  async function showLightbox() {
    const it = state.lbItems[state.lbIndex];
    if (!it) return;
    const token = ++state.lbToken;
    $('#lbImg').src = it.thumb || it.dataUrl || '';
    $('#lbTag').textContent = it.tag ? (PHOTO_TAGS[it.tag] || '') : '';
    $('#lbTag').hidden = !it.tag;
    $('#lbCaption').textContent = it.caption || '';
    $('#lbPrev').disabled = state.lbIndex === 0;
    $('#lbNext').disabled = state.lbIndex >= state.lbItems.length - 1;
    $('#lbSave').disabled = !it.dataUrl;
    if (!it.dataUrl && it.id) {
      try {
        const row = await idbGet('photos', it.id);
        if (token !== state.lbToken) return;
        if (row) {
          const d = await Vault.open(row.payload);
          if (token !== state.lbToken) return;
          if (d && d.dataUrl) { it.dataUrl = d.dataUrl; $('#lbImg').src = d.dataUrl; $('#lbSave').disabled = false; }
        }
      } catch (e) { /* ignore */ }
    }
  }
  function downloadDataUrl(dataUrl, filename) {
    const a = document.createElement('a');
    a.href = dataUrl;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
  }

  // ── 공유 ─────────────────────────────────────
  function buildShareText(r, photoCount) {
    const s = state.settings || DEFAULT_SETTINGS;
    const hello = s.landlord ? `안녕하세요, ${s.landlord}님.` : '안녕하세요.';
    const intro = r.kind === 'movein' ? '입주 당시부터 있던 하자 기록을 보내드립니다.'
      : r.kind === 'repair' ? '집 보수 건으로 연락드립니다.'
        : r.kind === 'moveout' ? '퇴거 전 원상복구 관련 기록을 보내드립니다.'
          : '임대차 관련 서류를 보내드립니다.';
    const lines = [`${hello} ${intro}`, ''];
    if (s.property) lines.push(`· 집: ${s.property}`);
    lines.push(`· 날짜: ${koDate(r.date)}`);
    if (r.kind !== 'doc') lines.push(`· 구분: ${KINDS[r.kind].label}`);
    lines.push(`· ${r.kind === 'doc' ? '서류' : '위치'}: ${CATS[r.space] || '기타'}`);
    lines.push(`· 내용: ${r.title}`);
    if (r.detail) String(r.detail).split('\n').forEach((line) => lines.push(`  ${line}`));
    if (r.vendor) lines.push(`· ${r.kind === 'doc' ? '발급처' : '업체'}: ${r.vendor}`);
    if (r.cost) lines.push(`· ${r.kind === 'doc' ? '금액' : '비용'}: ${won(r.cost)} · ${STATUSES[r.status].label}`);
    else if (r.kind !== 'doc') lines.push(`· 비용: 없음 · ${STATUSES[r.status].label}`);
    const sentPhotos = Math.min(photoCount, SHARE_PHOTO_LIMIT);
    lines.push(`· 사진: ${photoCount ? `${sentPhotos}장 함께 보냅니다.${photoCount > SHARE_PHOTO_LIMIT ? ` (전체 ${photoCount}장)` : ''}` : '없음'}`);
    lines.push('', '확인 부탁드립니다. 감사합니다.');
    return lines.join('\n');
  }

  function dataUrlToFile(dataUrl, name) {
    const parts = String(dataUrl).split(',');
    const head = parts[0] || '';
    const body = parts[1] || '';
    const mime = (head.match(/data:(.*?);/) || [])[1] || 'image/jpeg';
    const bin = atob(body);
    const arr = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
    return new File([arr], name, { type: mime });
  }

  async function copyText(text) {
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
        return true;
      }
    } catch (e) { /* fall through */ }
    try {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.style.position = 'fixed';
      ta.style.top = '0';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.focus();
      ta.select();
      const ok = document.execCommand('copy');
      ta.remove();
      return ok;
    } catch (e) { return false; }
  }

  async function markShared(rec) {
    rec.lastSharedAt = Date.now();
    try {
      const payload = await Vault.seal(rec);
      await writeTx(['records'], (tx) => { tx.objectStore('records').put({ id: rec.id, payload }); });
    } catch (e) { console.warn('shared stamp failed', e); }
    renderAll();
    if (state.detailId === rec.id && !$('#detailModal').hidden) openDetail(rec.id);
  }

  function showShareFallback(text, photos, rec) {
    $('#shareText').value = text;
    const wrap = $('#sharePhotos');
    if (photos.length) {
      wrap.innerHTML = photos.map((p, i) => `<div class="share-photo-row">
        <img src="${p.thumb || p.dataUrl || ''}" alt="">
        <span>사진 ${i + 1}${p.caption ? ' · ' + esc(p.caption) : ''}</span>
        <button type="button" data-save-photo="${i}">저장</button>
      </div>`).join('');
      $('#shareHint').textContent = "아이폰은 공유 버튼 → 카카오톡을 고르면 사진까지 한 번에 보내져요. 여기서는 사진을 하나씩 저장할 수 있어요(사진을 길게 눌러 '사진에 저장').";
    } else {
      wrap.innerHTML = '';
      $('#shareHint').textContent = '사진 없이 문구만 보내면 됩니다.';
    }
    wrap.dataset.recId = rec.id;
    openModal('shareModal');
  }

  async function shareRecord(rec) {
    if (!rec) return;
    toast('보낼 내용을 준비하는 중…');
    let photos = [];
    try { photos = await cachedPhotos(rec.id); } catch (e) { photos = []; }
    dropPhotoCache(rec.id);
    const text = buildShareText(rec, photos.length);
    const title = `${fmtDot(rec.date)} ${rec.title}`;
    let files = [];
    try {
      files = photos.slice(0, SHARE_PHOTO_LIMIT).map((p, i) => dataUrlToFile(p.dataUrl, `rent-${rec.date}-${i + 1}.jpg`));
    } catch (e) { files = []; }
    let canShareFiles = false;
    if (files.length && navigator.canShare) {
      try { canShareFiles = !!navigator.canShare({ files }); } catch (e) { canShareFiles = false; }
    }
    const withFiles = files.length > 0 && (!navigator.canShare || canShareFiles);
    if (navigator.share && withFiles) {
      try {
        await navigator.share(files.length ? { title, text, files } : { title, text });
        await markShared(rec);
        toast('카톡으로 보냈어요');
        return;
      } catch (err) {
        if (err && err.name === 'AbortError') return;
      }
    }
    if (navigator.share) {
      try {
        await navigator.share({ title, text });
        await markShared(rec);
        toast('카톡으로 보냈어요');
        return;
      } catch (err) {
        if (err && err.name === 'AbortError') return;
      }
    }
    const ok = await copyText(text);
    await markShared(rec);
    showShareFallback(text, photos, rec);
    toast(ok ? '내용 복사 완료 · 사진은 아래에서 저장' : '내용을 아래에서 직접 복사해 주세요');
  }

  // ── 증명서 ───────────────────────────────────
  function reportRecords() {
    let recs;
    if (state.reportKind === 'all') recs = state.records.filter((r) => (state.reportDocs ? true : r.kind !== 'doc'));
    else recs = state.records.filter((r) => r.kind === state.reportKind || (state.reportDocs && r.kind === 'doc'));
    return recs.sort((a, b) => String(a.date).localeCompare(String(b.date)) || (a.createdAt || 0) - (b.createdAt || 0));
  }

  function reportText(recs) {
    const s = state.settings || DEFAULT_SETTINGS;
    const docs = recs.filter((r) => r.kind === 'doc');
    const main = recs.filter((r) => r.kind !== 'doc');
    const landlord = main.filter((r) => LANDLORD_STATUSES.indexOf(r.status) >= 0).reduce((sum, r) => sum + (Number(r.cost) || 0), 0);
    const lines = ['보수 · 하자 증명서', ''];
    if (s.property) lines.push(`집 이름: ${s.property}`);
    lines.push(`작성일: ${koDate(todayISO())}`);
    if (s.tenant) lines.push(`임차인: ${s.tenant}`);
    const dates = recs.map((r) => r.date).sort();
    if (dates.length) lines.push(`기록 기간: ${koDate(dates[0])} ~ ${koDate(dates[dates.length - 1])}`);
    lines.push(`요약: 전체 ${main.length}건 · 집주인 부담 ${won(landlord)} · 입주 시 하자 ${main.filter((r) => r.kind === 'movein').length}건${docs.length ? ` · 서류·거래 ${docs.length}건` : ''}`);
    lines.push('');
    main.forEach((r, i) => {
      lines.push(`${i + 1}. ${fmtDot(r.date)} · ${KINDS[r.kind].label} · ${CATS[r.space] || '기타'}`);
      lines.push(`   ${r.title}`);
      if (r.detail) String(r.detail).split('\n').forEach((l) => lines.push(`   ${l}`));
      if (r.vendor) lines.push(`   업체: ${r.vendor}`);
      if (r.cost) lines.push(`   비용: ${won(r.cost)} (${STATUSES[r.status].label})`);
      else lines.push(`   비용: 없음 (${STATUSES[r.status].label})`);
      if (r.lastSharedAt) lines.push(`   통지: ${fmtDot(todayISOFrom(r.lastSharedAt))} 카톡 발송`);
    });
    if (docs.length) {
      lines.push('', '[부동산 서류 · 거래]');
      docs.forEach((r, i) => {
        lines.push(`${i + 1}. ${fmtDot(r.date)} · ${CATS[r.space] || '기타'} · ${r.title}`);
        if (r.cost) lines.push(`   금액: ${won(r.cost)}`);
        if (r.detail) lines.push(`   ${String(r.detail).split('\n').join(' ')}`);
      });
    }
    lines.push('', '위 기록은 입주 시점부터 작성일까지 임차 주택의 하자 및 보수 내역을 사실대로 기록한 것이며, 집주인에게 통지한 내용을 포함합니다.');
    lines.push('', `작성일: ${koDate(todayISO())}${s.tenant ? ` · 임차인: ${s.tenant}` : ''}`);
    return lines.join('\n');
  }

  async function openReport() {
    state.reportKind = state.kind === 'doc' ? 'all' : state.kind;
    $('#reportKind').value = state.reportKind;
    $('#reportDocs').checked = state.reportDocs;
    openModal('reportModal');
    await renderReport();
  }

  async function renderReport() {
    const recs = reportRecords();
    const sheet = $('#reportSheet');
    sheet.innerHTML = '<p class="rp-empty">증명서를 만드는 중…</p>';
    const photosByRec = {};
    for (const r of recs) {
      try { photosByRec[r.id] = await fullPhotos(r.id); } catch (e) { photosByRec[r.id] = []; }
    }
    state.reportPhotos = photosByRec;
    const s = state.settings || DEFAULT_SETTINGS;
    const main = recs.filter((r) => r.kind !== 'doc');
    const docs = recs.filter((r) => r.kind === 'doc');
    const landlord = main.filter((r) => LANDLORD_STATUSES.indexOf(r.status) >= 0).reduce((sum, r) => sum + (Number(r.cost) || 0), 0);
    const settled = main.filter((r) => r.status === 'settled').reduce((sum, r) => sum + (Number(r.cost) || 0), 0);
    const dates = recs.map((r) => r.date).sort();
    const period = dates.length ? `${fmtDot(dates[0])} ~ ${fmtDot(dates[dates.length - 1])}` : '-';
    const kindCounts = {};
    main.forEach((r) => { kindCounts[r.kind] = (kindCounts[r.kind] || 0) + 1; });
    const head = `
      <header class="rp-head">
        <p class="rp-kicker">임차 주택 하자 · 보수 기록</p>
        <h1>보수·하자 증명서</h1>
        ${s.property ? `<p class="rp-prop">${esc(s.property)}</p>` : ''}
        <table class="rp-meta">
          <tr><th>작성일</th><td>${koDate(todayISO())}</td></tr>
          <tr><th>기록 기간</th><td>${period}</td></tr>
          ${s.tenant ? `<tr><th>임차인</th><td>${esc(s.tenant)}</td></tr>` : ''}
          <tr><th>기록</th><td>${main.length}건 (입주 하자 ${kindCounts.movein || 0} · 거주 중 보수 ${kindCounts.repair || 0} · 퇴거 ${kindCounts.moveout || 0})${docs.length ? ` · 서류·거래 ${docs.length}건` : ''}</td></tr>
        </table>
      </header>
      <div class="rp-rule"></div>
      <section class="rp-sum">
        <div><span>전체 기록</span><b>${main.length}건</b></div>
        <div><span>집주인 부담</span><b>${won(landlord)}</b></div>
        <div><span>정산 완료</span><b>${won(settled)}</b></div>
        <div><span>입주 시 하자</span><b>${kindCounts.movein || 0}건</b></div>
      </section>`;

    const sumRows = ['movein', 'repair', 'moveout'].map((k) => {
      const items = main.filter((r) => r.kind === k);
      const landlordK = items.filter((r) => LANDLORD_STATUSES.indexOf(r.status) >= 0).reduce((a, r) => a + (Number(r.cost) || 0), 0);
      const tenantK = items.filter((r) => r.status === 'tenant').reduce((a, r) => a + (Number(r.cost) || 0), 0);
      return `<tr><td>${KINDS[k].label}</td><td class="num">${items.length}</td><td class="num">${won(landlordK)}</td><td class="num">${won(tenantK)}</td></tr>`;
    }).join('');

    const table = `<h2>1. 구분별 요약</h2>
      <table class="rp-table">
        <thead><tr><th>구분</th><th>건수</th><th>집주인 부담</th><th>세입자 부담</th></tr></thead>
        <tbody>${sumRows}<tr><td><b>합계</b></td><td class="num"><b>${main.length}</b></td><td class="num"><b>${won(landlord)}</b></td><td class="num"><b>${won(main.filter((r) => r.status === 'tenant').reduce((a, r) => a + (Number(r.cost) || 0), 0))}</b></td></tr></tbody>
      </table>`;

    const itemHtml = (r) => {
      const photos = photosByRec[r.id] || [];
      const facts = [];
      if (r.vendor) facts.push(`<div><dt>업체</dt><dd>${esc(r.vendor)}</dd></div>`);
      facts.push(`<div><dt>비용</dt><dd>${r.cost ? won(r.cost) : '없음'} · ${STATUSES[r.status].label}</dd></div>`);
      if (r.lastSharedAt) facts.push(`<div><dt>통지</dt><dd>${fmtDot(todayISOFrom(r.lastSharedAt))} 카톡</dd></div>`);
      return `<li class="rp-item">
        <div class="rp-item-head">
          <span class="rp-date">${fmtDot(r.date)}</span>
          <span class="rp-kind ${KINDS[r.kind].cls}">${KINDS[r.kind].label}</span>
          <span class="rp-space">${esc(CATS[r.space] || '기타')}</span>
        </div>
        <h3>${esc(r.title)}</h3>
        ${r.detail ? `<p class="rp-detail">${esc(r.detail)}</p>` : ''}
        <dl class="rp-facts">${facts.join('')}</dl>
        ${photos.length ? `<div class="rp-photos">${photos.map((p) => `<figure><img src="${p.dataUrl || p.thumb}" alt="">${(p.caption || p.tag) ? `<figcaption>${esc(p.caption || PHOTO_TAGS[p.tag] || '')}</figcaption>` : ''}</figure>`).join('')}</div>` : ''}
      </li>`;
    };

    const detail = `<h2>2. 상세 기록 (날짜순)</h2>
      ${main.length ? `<ol class="rp-timeline">${main.map(itemHtml).join('')}</ol>` : '<p class="rp-empty">해당 구분의 기록이 없어요.</p>'}`;

    let docsSection = '';
    if (docs.length) {
      docsSection = `<h2>3. 부동산 서류 · 거래</h2>
        <table class="rp-table">
          <thead><tr><th>날짜</th><th>종류</th><th>내용</th><th>금액</th></tr></thead>
          <tbody>${docs.map((r) => `<tr><td>${fmtDot(r.date)}</td><td>${esc(CATS[r.space] || '기타')}</td><td>${esc(r.title)}${r.detail ? `<br><span style="color:#6B7684">${esc(r.detail)}</span>` : ''}</td><td class="num">${r.cost ? won(r.cost) : '-'}</td></tr>`).join('')}</tbody>
        </table>
        ${docs.some((r) => (photosByRec[r.id] || []).length) ? `<div class="rp-photos" style="margin-top:8px">${docs.flatMap((r) => (photosByRec[r.id] || []).map((p) => `<figure><img src="${p.dataUrl || p.thumb}" alt=""><figcaption>${esc(CATS[r.space] || '')}</figcaption></figure>`)).join('')}</div>` : ''}`;
    }

    const declare = `<section class="rp-declare">
        <p>위 기록은 입주 시점부터 작성일까지 임차 주택의 하자 및 보수 내역을 사실대로 기록한 것이며, 집주인에게 통지한 내용을 포함합니다.</p>
        <div class="rp-sign"><span>작성일: ${koDate(todayISO())}</span><span>임차인: ${s.tenant ? esc(s.tenant) : ''} (서명)</span></div>
      </section>
      <p class="rp-foot">집수리노트로 작성 · 사진 원본은 앱에 저장되어 있습니다.</p>`;

    sheet.innerHTML = head + table + detail + docsSection + declare;
  }

  // ── 백업 ─────────────────────────────────────
  async function exportBackup() {
    const btn = $('#exportBtn');
    btn.disabled = true;
    const label = btn.textContent;
    btn.textContent = '내보내는 중…';
    try {
      const records = state.records.map((r) => Object.assign({}, r));
      const photos = [];
      for (const r of state.records) {
        const ps = await fullPhotos(r.id);
        ps.forEach((p) => {
          photos.push({ id: p.id, recId: r.id, tag: p.tag || null, caption: p.caption || '', dataUrl: p.dataUrl, thumb: p.thumb || '', w: p.w || 0, h: p.h || 0, createdAt: p.createdAt || 0 });
        });
      }
      const data = { app: 'rent-care', version: 1, exportedAt: new Date().toISOString(), settings: state.settings, records, photos };
      const blob = new Blob([JSON.stringify(data)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `rent-care-backup-${todayISO()}.json`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 5000);
      toast(`백업 파일 저장 · 기록 ${records.length}건 · 사진 ${photos.length}장`);
    } catch (e) {
      console.error(e);
      toast('백업 파일을 만들지 못했어요');
    } finally {
      btn.disabled = false;
      btn.textContent = label;
    }
  }

  let pendingImport = null;
  async function importFile(file) {
    let data;
    try {
      data = JSON.parse(await file.text());
    } catch (e) { toast('JSON 파일을 읽지 못했어요'); return; }
    if (!data || data.app !== 'rent-care' || !Array.isArray(data.records)) {
      toast('집수리노트 백업 파일이 아니에요');
      return;
    }
    pendingImport = data;
    $('#importLead').textContent = `파일에서 기록 ${data.records.length}건 · 사진 ${(data.photos || []).length}장을 찾았어요.\n지금 기록 ${state.records.length}건과 어떻게 할까요?`;
    openModal('importModal');
  }

  function normalizeRecord(r) {
    const kind = KINDS[r.kind] ? r.kind : 'repair';
    const space = CATS[r.space] ? r.space : (kind === 'doc' ? 'etc' : 'bath');
    const status = STATUSES[r.status] ? r.status : (kind === 'doc' ? 'record' : 'claim');
    return {
      id: typeof r.id === 'string' && r.id ? r.id : uid(),
      date: /^\d{4}-\d{2}-\d{2}$/.test(String(r.date || '')) ? r.date : todayISO(),
      kind, space,
      title: clampText(String(r.title || '제목 없음'), 80),
      detail: clampText(String(r.detail || ''), 1000),
      cost: Math.max(0, Math.round(Number(r.cost) || 0)),
      status,
      vendor: clampText(String(r.vendor || ''), 120),
      memo: clampText(String(r.memo || ''), 800),
      createdAt: Number(r.createdAt) || Date.now(),
      updatedAt: Number(r.updatedAt) || Date.now(),
      lastSharedAt: Number(r.lastSharedAt) || null,
      sample: !!r.sample
    };
  }

  async function clearAllData() {
    await writeTx(['records', 'photos', 'thumbs'], (tx) => {
      tx.objectStore('records').clear();
      tx.objectStore('photos').clear();
      tx.objectStore('thumbs').clear();
    });
    state.records = [];
    state.thumbs = {};
  }

  async function applyImport(mode) {
    const data = pendingImport;
    if (!data) return;
    pendingImport = null;
    closeModal('importModal');
    const btnLabel = mode === 'overwrite' ? '덮어쓰기 중…' : '가져오는 중…';
    toast(btnLabel);
    try {
      if (mode === 'overwrite') await clearAllData();
      const existing = new Set(state.records.map((r) => r.id));
      const add = (data.records || []).map(normalizeRecord).filter((r) => !existing.has(r.id));
      const ids = new Set(add.map((r) => r.id));
      const photos = (data.photos || []).filter((p) => p && p.dataUrl && ids.has(p.recId));
      const byRec = {};
      photos.forEach((p) => { (byRec[p.recId] = byRec[p.recId] || []).push(p); });
      const recRows = [];
      const photoRows = [];
      const thumbRows = [];
      for (const rec of add) {
        recRows.push({ id: rec.id, payload: await Vault.seal(rec) });
        const ps = (byRec[rec.id] || []).slice(0, MAX_PHOTOS).sort((a, b) => (a.createdAt || 0) - (b.createdAt || 0));
        for (const p of ps) {
          const pid = p.id || uid();
          const meta = { tag: p.tag || null, caption: p.caption || '', w: p.w || 0, h: p.h || 0, createdAt: p.createdAt || Date.now() };
          photoRows.push({ id: pid, recId: rec.id, payload: await Vault.seal(Object.assign({}, meta, { dataUrl: p.dataUrl })) });
          let thumb = p.thumb || '';
          if (!thumb) {
            try { thumb = await thumbFromDataUrl(p.dataUrl); } catch (e) { thumb = ''; }
          }
          thumbRows.push({ id: pid, recId: rec.id, payload: await Vault.seal(Object.assign({}, meta, { thumb })) });
        }
      }
      await writeTx(['records', 'photos', 'thumbs'], (tx) => {
        recRows.forEach((row) => tx.objectStore('records').put(row));
        photoRows.forEach((row) => tx.objectStore('photos').put(row));
        thumbRows.forEach((row) => tx.objectStore('thumbs').put(row));
      });
      if (mode === 'overwrite' && data.settings) {
        await saveSettings(Object.assign({}, DEFAULT_SETTINGS, data.settings));
      }
      await loadAll();
      renderAll();
      toast(`기록 ${add.length}건을 가져왔어요`);
    } catch (e) {
      console.error(e);
      toast('가져오지 못했어요. 파일을 확인해 주세요.');
    }
  }

  // ── 샘플 ─────────────────────────────────────
  async function samplePhoto(tag, label) {
    const c = document.createElement('canvas');
    c.width = 1000; c.height = 750;
    const ctx = c.getContext('2d');
    const g = ctx.createLinearGradient(0, 0, 1000, 750);
    g.addColorStop(0, tag === 'before' ? '#DCE6F1' : '#DDF3E8');
    g.addColorStop(1, tag === 'before' ? '#B9C8D8' : '#B7E4CE');
    ctx.fillStyle = g; ctx.fillRect(0, 0, 1000, 750);
    ctx.fillStyle = 'rgba(255,255,255,.9)';
    ctx.strokeStyle = 'rgba(25,31,40,.12)';
    ctx.lineWidth = 6;
    const rx = 150, ry = 150, rw = 700, rh = 450;
    ctx.beginPath();
    if (ctx.roundRect) ctx.roundRect(rx, ry, rw, rh, 40); else ctx.rect(rx, ry, rw, rh);
    ctx.fill(); ctx.stroke();
    ctx.fillStyle = '#3182F6';
    ctx.font = '700 46px -apple-system, sans-serif';
    ctx.textAlign = 'center';
    ctx.fillText('샘플 사진', 500, 330);
    ctx.fillStyle = '#8B95A1';
    ctx.font = '600 34px -apple-system, sans-serif';
    ctx.fillText(label, 500, 390);
    ctx.font = '500 24px -apple-system, sans-serif';
    ctx.fillText('실제 기록을 넣기 전에 지워 주세요', 500, 450);
    const dataUrl = c.toDataURL('image/jpeg', 0.82);
    const thumb = drawScaled(c, 360).toDataURL('image/jpeg', 0.72);
    return { id: uid(), tag, caption: `${label} (샘플)`, dataUrl, thumb, w: 1000, h: 750, createdAt: Date.now() + Math.random() };
  }

  async function addSample() {
    if (state.records.some((r) => r.sample)) { toast('이미 샘플 기록이 있어요'); return; }
    const photos = [await samplePhoto('before', '수리 전'), await samplePhoto('after', '수리 후')];
    const rec = {
      id: uid(), date: todayISO(), kind: 'repair', space: 'bath',
      title: '샘플 · 세면대 아래 배관 누수',
      detail: '세면대 물을 틀면 아래 배관 연결부에서 물이 샙니다. 업체가 방문해 연결부를 교체했습니다.',
      cost: 120000, status: 'claim', vendor: '샘플설비 031-000-0000',
      memo: '샘플 기록이에요. ⋯ 메뉴에서 지울 수 있어요.',
      createdAt: Date.now(), updatedAt: Date.now(), lastSharedAt: null, sample: true
    };
    try {
      await persistRecord(rec, photos, []);
      await loadAll();
      renderAll();
      closeModal('moreModal');
      toast('샘플 기록을 넣었어요');
    } catch (e) {
      console.error(e);
      toast('샘플을 넣지 못했어요');
    }
  }

  async function deleteSample() {
    const ids = state.records.filter((r) => r.sample).map((r) => r.id);
    if (!ids.length) { toast('샘플 기록이 없어요'); return; }
    try {
      const photoIds = ids.flatMap((id) => (state.thumbs[id] || []).map((p) => p.id));
      await writeTx(['records', 'photos', 'thumbs'], (tx) => {
        ids.forEach((id) => tx.objectStore('records').delete(id));
        photoIds.forEach((pid) => { tx.objectStore('photos').delete(pid); tx.objectStore('thumbs').delete(pid); });
      });
      state.records = state.records.filter((r) => ids.indexOf(r.id) < 0);
      ids.forEach((id) => { delete state.thumbs[id]; dropPhotoCache(id); });
      renderAll();
      toast('샘플 기록을 지웠어요');
    } catch (e) {
      console.error(e);
      toast('샘플을 지우지 못했어요');
    }
  }

  // ── 잠금 ─────────────────────────────────────
  function cryptoReady() {
    return !!(window.crypto && crypto.subtle && window.isSecureContext !== false);
  }

  function showLockScreen() {
    state.locked = true;
    $('#app').hidden = true;
    $('#lockScreen').hidden = false;
    $('#lockError').hidden = true;
    document.body.classList.remove('locked');
    setTimeout(() => { try { $('#lockInput').focus(); } catch (e) { /* noop */ } }, 120);
  }

  function showApp() {
    state.locked = false;
    $('#lockScreen').hidden = true;
    $('#app').hidden = false;
    renderAll();
  }

  async function tryUnlock() {
    const pw = $('#lockInput').value;
    if (!pw) { $('#lockError').hidden = false; $('#lockError').textContent = '비밀번호를 입력해 주세요.'; return; }
    const btn = $('#lockSubmit');
    btn.disabled = true;
    const label = btn.textContent;
    btn.textContent = '여는 중…';
    try {
      const sec = await getSecurity();
      if (!sec || !sec.enabled) { // 잠금이 꺼진 상태
        state.lockEnabled = false;
        await loadAll();
        showApp();
        return;
      }
      const key = await checkPassword(pw, sec);
      if (!key) {
        $('#lockError').textContent = '비밀번호가 맞지 않아요.';
        $('#lockError').hidden = false;
        $('#lockForm').classList.remove('lock-shake');
        void $('#lockForm').offsetWidth;
        $('#lockForm').classList.add('lock-shake');
        $('#lockInput').select();
        return;
      }
      Vault.key = key;
      Vault.enabled = true;
      await loadAll();
      $('#lockError').hidden = true;
      $('#lockInput').value = '';
      showApp();
    } catch (e) {
      console.error(e);
      $('#lockError').textContent = '기록을 열지 못했어요. 다시 시도해 주세요.';
      $('#lockError').hidden = false;
    } finally {
      btn.disabled = false;
      btn.textContent = label;
    }
  }

  async function lockNow() {
    if (!state.lockEnabled) { toast('먼저 앱 잠금을 켜 주세요'); return; }
    closeAllModals();
    state.records = [];
    state.thumbs = {};
    state.settings = Object.assign({}, DEFAULT_SETTINGS);
    state.draft = [];
    state.detailId = null;
    state.lbItems = [];
    state.reportPhotos = {};
    dropPhotoCache();
    Vault.key = null;
    Vault.enabled = false;
    $('#list').innerHTML = '';
    $('#lockInput').value = '';
    $('#lockError').hidden = true;
    showLockScreen();
  }

  async function enableLock(pw) {
    if (!cryptoReady()) { toast('이 환경에서는 암호화 저장이 안 돼요. https 주소로 열어 주세요.'); return; }
    if (!pw || pw.length < 4) { toast('비밀번호는 4자 이상으로 정해 주세요'); $('#lockNew').focus(); return; }
    if (pw !== $('#lockNew2').value) { toast('두 비밀번호가 달라요'); $('#lockNew2').focus(); return; }
    const btn = $('#lockEnable');
    btn.disabled = true;
    const label = btn.textContent;
    btn.textContent = '암호화하는 중…';
    try {
      const salt = crypto.getRandomValues(new Uint8Array(16));
      const key = await deriveKey(pw, salt, PBKDF2_ITER);
      const verifier = await makeVerifier(key);
      const [recRows, photoRows, thumbRows, setRow] = await Promise.all([
        idbAll('records'), idbAll('photos'), idbAll('thumbs'), idbGet('meta', 'settings')
      ]);
      const settingsData = setRow ? await Vault.open(setRow.payload) : null;
      Vault.key = key;
      Vault.enabled = true;
      const newRecs = [];
      const newPhotos = [];
      const newThumbs = [];
      for (const row of recRows) newRecs.push({ id: row.id, payload: await Vault.seal(await Vault.open(row.payload)) });
      for (const row of photoRows) newPhotos.push({ id: row.id, recId: row.recId, payload: await Vault.seal(await Vault.open(row.payload)) });
      for (const row of thumbRows) newThumbs.push({ id: row.id, recId: row.recId, payload: await Vault.seal(await Vault.open(row.payload)) });
      const sec = { enabled: true, salt: b64(salt), iterations: PBKDF2_ITER, verifier, updatedAt: Date.now() };
      const settingsPayload = settingsData ? await Vault.seal(settingsData) : null;
      await writeTx(['records', 'photos', 'thumbs', 'meta'], (tx) => {
        newRecs.forEach((row) => tx.objectStore('records').put(row));
        newPhotos.forEach((row) => tx.objectStore('photos').put(row));
        newThumbs.forEach((row) => tx.objectStore('thumbs').put(row));
        if (settingsPayload) tx.objectStore('meta').put({ key: 'settings', payload: settingsPayload });
        tx.objectStore('meta').put({ key: 'security', value: sec });
      });
      state.lockEnabled = true;
      $('#lockNew').value = '';
      $('#lockNew2').value = '';
      updateLockUI();
      closeModal('lockModal');
      toast('앱 잠금을 켰어요. 다음부터 비밀번호가 필요해요');
    } catch (e) {
      console.error(e);
      toast('잠금을 켜지 못했어요. 다시 시도해 주세요.');
    } finally {
      btn.disabled = false;
      btn.textContent = label;
    }
  }

  async function readEverything() {
    const [recRows, photoRows, thumbRows, setRow] = await Promise.all([
      idbAll('records'), idbAll('photos'), idbAll('thumbs'), idbGet('meta', 'settings')
    ]);
    const recs = [];
    const photos = [];
    const thumbs = [];
    for (const row of recRows) recs.push({ id: row.id, data: await Vault.open(row.payload) });
    for (const row of photoRows) photos.push({ id: row.id, recId: row.recId, data: await Vault.open(row.payload) });
    for (const row of thumbRows) thumbs.push({ id: row.id, recId: row.recId, data: await Vault.open(row.payload) });
    const settingsData = setRow ? await Vault.open(setRow.payload) : null;
    return { recs, photos, thumbs, settingsData };
  }

  async function changePassword(oldPw, newPw) {
    if (!newPw || newPw.length < 4) { toast('새 비밀번호는 4자 이상으로 정해 주세요'); return; }
    if (newPw !== $('#lockNewB').value) { toast('새 비밀번호가 서로 달라요'); $('#lockNewB').focus(); return; }
    const btn = $('#lockChange');
    btn.disabled = true;
    const label = btn.textContent;
    btn.textContent = '바꾸는 중…';
    try {
      const sec = await getSecurity();
      const oldKey = await checkPassword(oldPw, sec);
      if (!oldKey) { toast('현재 비밀번호가 맞지 않아요'); $('#lockCur').select(); return; }
      Vault.key = oldKey;
      Vault.enabled = true;
      const all = await readEverything();
      const salt = crypto.getRandomValues(new Uint8Array(16));
      const key = await deriveKey(newPw, salt, PBKDF2_ITER);
      Vault.key = key;
      const verifier = await makeVerifier(key);
      const newRecs = [];
      const newPhotos = [];
      const newThumbs = [];
      for (const r of all.recs) newRecs.push({ id: r.id, payload: await Vault.seal(r.data) });
      for (const p of all.photos) newPhotos.push({ id: p.id, recId: p.recId, payload: await Vault.seal(p.data) });
      for (const t of all.thumbs) newThumbs.push({ id: t.id, recId: t.recId, payload: await Vault.seal(t.data) });
      const settingsPayload = all.settingsData ? await Vault.seal(all.settingsData) : null;
      const newSec = { enabled: true, salt: b64(salt), iterations: PBKDF2_ITER, verifier, updatedAt: Date.now() };
      await writeTx(['records', 'photos', 'thumbs', 'meta'], (tx) => {
        newRecs.forEach((row) => tx.objectStore('records').put(row));
        newPhotos.forEach((row) => tx.objectStore('photos').put(row));
        newThumbs.forEach((row) => tx.objectStore('thumbs').put(row));
        if (settingsPayload) tx.objectStore('meta').put({ key: 'settings', payload: settingsPayload });
        tx.objectStore('meta').put({ key: 'security', value: newSec });
      });
      $('#lockCur').value = '';
      $('#lockNewA').value = '';
      $('#lockNewB').value = '';
      closeModal('lockModal');
      toast('비밀번호를 바꿨어요');
    } catch (e) {
      console.error(e);
      toast('비밀번호를 바꾸지 못했어요');
    } finally {
      btn.disabled = false;
      btn.textContent = label;
    }
  }

  async function disableLock(pw) {
    if (!pw) { toast('현재 비밀번호를 입력해 주세요'); $('#lockCur').focus(); return; }
    const btn = $('#lockDisable');
    btn.disabled = true;
    const label = btn.textContent;
    btn.textContent = '해제하는 중…';
    try {
      const sec = await getSecurity();
      const key = await checkPassword(pw, sec);
      if (!key) { toast('현재 비밀번호가 맞지 않아요'); $('#lockCur').select(); return; }
      Vault.key = key;
      Vault.enabled = true;
      const all = await readEverything();
      Vault.enabled = false;
      Vault.key = null;
      const newRecs = [];
      const newPhotos = [];
      const newThumbs = [];
      for (const r of all.recs) newRecs.push({ id: r.id, payload: await Vault.seal(r.data) });
      for (const p of all.photos) newPhotos.push({ id: p.id, recId: p.recId, payload: await Vault.seal(p.data) });
      for (const t of all.thumbs) newThumbs.push({ id: t.id, recId: t.recId, payload: await Vault.seal(t.data) });
      const settingsPayload = all.settingsData ? await Vault.seal(all.settingsData) : null;
      const canPlain = true;
      await writeTx(['records', 'photos', 'thumbs', 'meta'], (tx) => {
        newRecs.forEach((row) => tx.objectStore('records').put(row));
        newPhotos.forEach((row) => tx.objectStore('photos').put(row));
        newThumbs.forEach((row) => tx.objectStore('thumbs').put(row));
        if (settingsPayload) tx.objectStore('meta').put({ key: 'settings', payload: settingsPayload });
        tx.objectStore('meta').delete('security');
      });
      if (canPlain) { /* 데이터는 평문(v0)으로 다시 저장됨 */ }
      state.lockEnabled = false;
      $('#lockCur').value = '';
      $('#lockNewA').value = '';
      $('#lockNewB').value = '';
      updateLockUI();
      closeModal('lockModal');
      renderAll();
      toast('앱 잠금을 해제했어요');
    } catch (e) {
      console.error(e);
      toast('잠금을 해제하지 못했어요');
    } finally {
      btn.disabled = false;
      btn.textContent = label;
    }
  }

  function updateLockUI() {
    $('#lockSetup').hidden = state.lockEnabled;
    $('#lockManage').hidden = !state.lockEnabled;
    updateMenuState();
  }

  async function resetApp() {
    const ok = await askConfirm({
      title: '앱 초기화',
      message: '비밀번호를 잊어 기록을 열 수 없습니다.\n이 기기의 모든 기록·사진·잠금 설정을 지우고 처음부터 시작할까요?\n되돌릴 수 없어요.',
      okLabel: '모두 지우기'
    });
    if (!ok) return;
    try {
      await writeTx(['records', 'photos', 'thumbs', 'meta'], (tx) => {
        tx.objectStore('records').clear();
        tx.objectStore('photos').clear();
        tx.objectStore('thumbs').clear();
        tx.objectStore('meta').clear();
      });
    } catch (e) { console.error(e); }
    location.reload();
  }

  // ── 부트 ─────────────────────────────────────
  async function boot() {
    try {
      if (!window.indexedDB) throw new Error('no indexeddb');
      db = await openDb();
      if (navigator.storage && navigator.storage.persist) navigator.storage.persist().catch(() => {});
      if ('serviceWorker' in navigator && location.protocol !== 'file:') {
        navigator.serviceWorker.register('./sw.js').catch(() => {});
      }
      const sec = await getSecurity();
      state.lockEnabled = !!(sec && sec.enabled);
      if (state.lockEnabled) {
        showLockScreen();
      } else {
        await loadAll();
        showApp();
      }
      updateLockUI();
    } catch (e) {
      console.error('boot failed', e);
      $('#bootSplash').hidden = true;
      document.documentElement.dataset.ready = '1';
      toast('앱을 불러오지 못했어요. 새로고침해 주세요.');
      return;
    }
    $('#bootSplash').hidden = true;
    document.documentElement.dataset.ready = '1';
  }

  // ── 이벤트 ─────────────────────────────────────
  function bindEvents() {
    // 모달 공통 닫기
    document.addEventListener('click', (e) => {
      const closer = e.target.closest('[data-close]');
      if (closer) {
        const id = closer.dataset.close;
        closeModal(id);
        if (id === 'confirmModal') resolveConfirm(false);
        if (id === 'importModal') pendingImport = null;
      }
    });
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') {
        if (!$('#lightbox').hidden) { closeLightbox(); return; }
        const open = $$('.modal:not([hidden])').pop();
        if (open) {
          closeModal(open.id);
          if (open.id === 'confirmModal') resolveConfirm(false);
        }
      }
    });

    // 필터
    $('#kindSeg').addEventListener('click', (e) => {
      const b = e.target.closest('.seg-btn');
      if (!b) return;
      state.kind = b.dataset.kind;
      state.space = 'all';
      $$('#kindSeg .seg-btn').forEach((x) => {
        const on = x === b;
        x.classList.toggle('on', on);
        x.setAttribute('aria-selected', on ? 'true' : 'false');
      });
      renderChips();
      renderList();
    });
    $('#spaceChips').addEventListener('click', (e) => {
      const b = e.target.closest('.chip');
      if (!b) return;
      state.space = b.dataset.space;
      renderChips();
      renderList();
    });
    $('#statusFilter').addEventListener('change', (e) => {
      state.status = e.target.value;
      renderList();
    });
    $('#sortBtn').addEventListener('click', () => {
      state.sort = state.sort === 'desc' ? 'asc' : 'desc';
      renderList();
    });
    $('#list').addEventListener('click', (e) => {
      const share = e.target.closest('[data-share]');
      if (share) {
        const rec = state.records.find((r) => r.id === share.dataset.share);
        if (rec) shareRecord(rec);
        return;
      }
      const reset = e.target.closest('#resetFilter');
      if (reset) {
        state.kind = 'all'; state.space = 'all'; state.status = 'all';
        $('#statusFilter').value = 'all';
        $$('#kindSeg .seg-btn').forEach((x) => {
          const on = x.dataset.kind === 'all';
          x.classList.toggle('on', on);
          x.setAttribute('aria-selected', on ? 'true' : 'false');
        });
        renderAll();
        return;
      }
      const open = e.target.closest('[data-open]');
      if (open) openDetail(open.dataset.open);
    });
    $('#list').addEventListener('keydown', (e) => {
      if ((e.key === 'Enter' || e.key === ' ') && e.target.matches('[data-open]')) {
        e.preventDefault();
        openDetail(e.target.dataset.open);
      }
    });

    // 새 기록
    $('#addBtn').addEventListener('click', () => openRecordModal(null));
    $('#emptyAddBtn').addEventListener('click', () => openRecordModal(null));
    $('#emptySampleBtn').addEventListener('click', addSample);
    $('#sampleDeleteBtn').addEventListener('click', deleteSample);
    $('#formKind').addEventListener('click', (e) => {
      const b = e.target.closest('.seg-btn');
      if (!b) return;
      setFormKind(b.dataset.kind);
    });
    $('#photoInput').addEventListener('change', (e) => {
      const files = e.target.files;
      handlePhotos(files);
      e.target.value = '';
    });
    $('#draftPhotos').addEventListener('click', (e) => {
      const del = e.target.closest('[data-del]');
      if (del) {
        state.draft = state.draft.filter((p) => p.id !== del.dataset.del);
        renderDraft();
        return;
      }
      const tag = e.target.closest('[data-tag]');
      if (tag) {
        const p = state.draft.find((x) => x.id === tag.dataset.pid);
        if (p) { p.tag = tag.dataset.tag; renderDraft(); }
        return;
      }
      const th = e.target.closest('[data-photo]');
      if (th) {
        const idx = Number(th.dataset.photo);
        openLightbox(state.draft.slice(), idx, $('#recDate').value);
      }
    });
    $('#draftPhotos').addEventListener('input', (e) => {
      const cap = e.target.closest('[data-caption]');
      if (!cap) return;
      const p = state.draft.find((x) => x.id === cap.dataset.caption);
      if (p) p.caption = clampText(cap.value, 80);
    });
    $('#recSave').addEventListener('click', saveRecordFromForm);

    // 상세
    $('#detailModal').addEventListener('click', (e) => {
      const ph = e.target.closest('[data-photo]');
      if (ph) {
        const idx = Number(ph.dataset.photo);
        const rec = state.records.find((r) => r.id === state.detailId);
        if (rec) openLightbox((state.thumbs[rec.id] || []).slice(), idx, rec.date);
      }
    });
    $('#detailEdit').addEventListener('click', () => {
      const rec = state.records.find((r) => r.id === state.detailId);
      if (!rec) return;
      closeModal('detailModal');
      setTimeout(() => openRecordModal(rec), 180);
    });
    $('#detailDelete').addEventListener('click', () => {
      if (state.detailId) deleteRecordById(state.detailId);
    });
    $('#detailShare').addEventListener('click', () => {
      const rec = state.records.find((r) => r.id === state.detailId);
      if (rec) shareRecord(rec);
    });

    // 라이트박스
    $('#lbClose').addEventListener('click', closeLightbox);
    $('#lbPrev').addEventListener('click', () => {
      if (state.lbIndex > 0) { state.lbIndex--; showLightbox(); }
    });
    $('#lbNext').addEventListener('click', () => {
      if (state.lbIndex < state.lbItems.length - 1) { state.lbIndex++; showLightbox(); }
    });
    $('#lbSave').addEventListener('click', () => {
      const it = state.lbItems[state.lbIndex];
      if (!it || !it.dataUrl) return;
      downloadDataUrl(it.dataUrl, `집수리-${state.lbDate || todayISO()}-${state.lbIndex + 1}.jpg`);
    });
    $('#lightbox').addEventListener('click', (e) => {
      if (e.target === $('#lightbox') || e.target.classList.contains('lb-stage')) closeLightbox();
    });

    // 증명서
    $('#reportBtn').addEventListener('click', openReport);
    $('#menuReport').addEventListener('click', () => { closeModal('moreModal'); setTimeout(openReport, 180); });
    $('#reportKind').addEventListener('change', (e) => {
      state.reportKind = e.target.value;
      renderReport();
    });
    $('#reportDocs').addEventListener('change', (e) => {
      state.reportDocs = e.target.checked;
      renderReport();
    });
    $('#reportPrint').addEventListener('click', () => { window.print(); });
    $('#reportCopy').addEventListener('click', async () => {
      const ok = await copyText(reportText(reportRecords()));
      toast(ok ? '증명서 전체 내용을 복사했어요' : '복사하지 못했어요');
    });

    // 더보기
    $('#moreBtn').addEventListener('click', () => {
      closeAllModals();
      openModal('moreModal');
    });
    $('#menuBackup').addEventListener('click', () => {
      closeModal('moreModal');
      setTimeout(() => {
        getRowCounts().then((c) => { $('#backupSummary').textContent = `기록 ${c.records}건 · 사진 ${c.photos}장`; });
        openModal('backupModal');
      }, 170);
    });
    $('#menuSettings').addEventListener('click', () => {
      closeModal('moreModal');
      setTimeout(() => {
        $('#setProperty').value = state.settings.property || '';
        $('#setTenant').value = state.settings.tenant || '';
        $('#setLandlord').value = state.settings.landlord || '';
        openModal('settingsModal');
      }, 170);
    });
    $('#menuSample').addEventListener('click', () => {
      if (state.records.some((r) => r.sample)) { closeModal('moreModal'); setTimeout(deleteSample, 170); }
      else addSample();
    });
    $('#menuAbout').addEventListener('click', () => {
      closeModal('moreModal');
      setTimeout(() => openModal('aboutModal'), 170);
    });
    $('#menuLock').addEventListener('click', () => {
      closeModal('moreModal');
      setTimeout(() => {
        $('#lockCur').value = '';
        $('#lockNew').value = '';
        $('#lockNew2').value = '';
        $('#lockNewA').value = '';
        $('#lockNewB').value = '';
        updateLockUI();
        openModal('lockModal');
      }, 170);
    });

    // 백업
    $('#exportBtn').addEventListener('click', exportBackup);
    $('#importInput').addEventListener('change', (e) => {
      const f = e.target.files && e.target.files[0];
      if (f) importFile(f);
      e.target.value = '';
    });
    $('#importMerge').addEventListener('click', () => applyImport('merge'));
    $('#importOverwrite').addEventListener('click', () => applyImport('overwrite'));

    // 설정
    $('#settingsSave').addEventListener('click', async () => {
      const s = {
        property: clampText($('#setProperty').value.trim(), 60),
        tenant: clampText($('#setTenant').value.trim(), 30),
        landlord: clampText($('#setLandlord').value.trim(), 30)
      };
      try {
        await saveSettings(s);
        closeModal('settingsModal');
        toast('저장했어요');
      } catch (e) { console.error(e); toast('저장하지 못했어요'); }
    });

    // 잠금
    $('#lockForm').addEventListener('submit', (e) => { e.preventDefault(); tryUnlock(); });
    $('#lockForgot').addEventListener('click', () => openModal('forgotModal'));
    $('#resetAppBtn').addEventListener('click', resetApp);
    $('#lockEnable').addEventListener('click', () => enableLock($('#lockNew').value));
    $('#lockChange').addEventListener('click', () => changePassword($('#lockCur').value, $('#lockNewA').value));
    $('#lockDisable').addEventListener('click', () => disableLock($('#lockCur').value));
    $('#lockNow').addEventListener('click', () => { closeModal('lockModal'); setTimeout(lockNow, 170); });
    $('#lockNew2').addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); enableLock($('#lockNew').value); } });
    $('#lockNewB').addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); changePassword($('#lockCur').value, $('#lockNewA').value); } });

    // 확인 모달
    $('#confirmOk').addEventListener('click', () => resolveConfirm(true));
    $('#confirmCancel').addEventListener('click', () => resolveConfirm(false));

    // 공유 폴백
    $('#shareCopyAgain').addEventListener('click', async () => {
      const ok = await copyText($('#shareText').value);
      toast(ok ? '다시 복사했어요' : '복사하지 못했어요');
    });
    $('#sharePhotos').addEventListener('click', (e) => {
      const b = e.target.closest('[data-save-photo]');
      if (!b) return;
      const rec = state.records.find((r) => r.id === $('#sharePhotos').dataset.recId);
      if (!rec) return;
      const idx = Number(b.dataset.savePhoto);
      fullPhotos(rec.id).then((photos) => {
        const p = photos[idx];
        if (p && p.dataUrl) downloadDataUrl(p.dataUrl, `집수리-${rec.date}-${idx + 1}.jpg`);
      });
    });

    // 카톡 공유 직전에 사진 복호화를 미리 시작 (iOS 공유 시트 제스처 유지에 도움)
    document.addEventListener('pointerdown', (e) => {
      const btn = e.target.closest('[data-share]');
      if (btn) { cachedPhotos(btn.dataset.share); return; }
      if (e.target.closest('#detailShare') && state.detailId) cachedPhotos(state.detailId);
    }, { passive: true });

    // 백그라운드에서 돌아오면 잠금 (30초 이상)
    let hiddenAt = 0;
    document.addEventListener('visibilitychange', () => {
      if (document.hidden) { hiddenAt = Date.now(); return; }
      if (!hiddenAt) return;
      const away = Date.now() - hiddenAt;
      hiddenAt = 0;
      if (state.lockEnabled && !state.locked && away >= HIDDEN_LOCK_MS) {
        lockNow();
      }
    });
  }

  // ── 시작 ─────────────────────────────────────
  bindEvents();
  boot();
})();
