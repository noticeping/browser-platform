'use strict';
(() => {
  if (document.getElementById('bp-cred-host')) return;
  const metaEl = document.getElementById('bp-view-meta');
  let meta = {};
  try { meta = JSON.parse(metaEl ? metaEl.textContent || '{}' : '{}'); } catch {}
  const browserId = meta.browser_id || '';
  if (!browserId) return;
  const apiBase = (meta.cred_origin || '').replace(/\/+$/, '');
  const credToken = meta.cred_token || '';

  const host = document.createElement('div');
  host.id = 'bp-cred-host';
  host.className = 'allow-native-input';
  host.style.cssText = 'position:fixed;inset:0;width:0;height:0;z-index:2147483645;pointer-events:none;';
  const shadow = host.attachShadow({ mode: 'open' });

  shadow.innerHTML = `<style>
:host{all:initial}
*{box-sizing:border-box;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC",sans-serif}
#wrap{position:fixed;right:14px;bottom:72px;z-index:2;pointer-events:auto;display:flex;flex-direction:column;align-items:flex-end;gap:8px;touch-action:none}
#btn{appearance:none;margin:0;width:38px;height:38px;border-radius:999px;border:1px solid rgba(148,163,184,.36);background:rgba(15,23,42,.88);backdrop-filter:blur(10px);-webkit-backdrop-filter:blur(10px);color:#f8fafc;display:inline-flex;align-items:center;justify-content:center;cursor:grab;box-shadow:0 8px 22px rgba(0,0,0,.42);transition:background .12s,border-color .12s;user-select:none}
#btn:hover{background:rgba(30,41,59,.96);border-color:rgba(56,189,248,.65);color:#7dd3fc}
#btn.open{background:#0284c7;border-color:#38bdf8;color:#fff}
#btn svg{width:17px;height:17px;stroke:currentColor;fill:none;stroke-width:2;stroke-linecap:round;stroke-linejoin:round;pointer-events:none}
#card{width:312px;max-width:calc(100vw - 28px);max-height:64vh;display:none;flex-direction:column;border-radius:12px;background:rgba(15,23,42,.96);backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px);border:1px solid rgba(148,163,184,.3);color:#f1f5f9;font-size:12px;box-shadow:0 16px 40px rgba(0,0,0,.52);overflow:hidden}
#card.open{display:flex}
.head{display:flex;align-items:center;justify-content:space-between;padding:9px 11px;border-bottom:1px solid rgba(148,163,184,.18);cursor:grab;user-select:none}
.head strong{font-size:12.5px;font-weight:700}
.hbtns{display:flex;gap:5px}
.list{padding:8px 10px;display:flex;flex-direction:column;gap:8px;overflow-y:auto}
.item{padding:8px 9px;border-radius:9px;background:rgba(30,41,59,.74);border:1px solid rgba(148,163,184,.18);display:flex;flex-direction:column;gap:5px}
.site{font-weight:700;color:#f8fafc;display:flex;align-items:center;justify-content:space-between;gap:6px}
.src{font-size:10px;color:#7dd3fc;font-weight:600}
.acc{font-family:ui-monospace,SFMono-Regular,monospace;font-size:11.5px;color:#cbd5e1;word-break:break-all}
.btns{display:flex;flex-wrap:wrap;gap:5px}
.act{appearance:none;margin:0;border:1px solid rgba(148,163,184,.32);background:rgba(15,23,42,.9);color:#f8fafc;border-radius:6px;padding:4px 8px;font-size:11px;font-weight:600;cursor:pointer}
.act:hover{background:#0284c7;border-color:#0369a1}
.act:disabled{opacity:.6;cursor:wait}
.empty{padding:14px 8px;text-align:center;color:#94a3b8;font-size:12px;line-height:1.45}
</style>
<div id="wrap" class="allow-native-input">
  <section id="card" aria-label="账号凭据快捷悬浮框">
    <div class="head" id="head">
      <strong>账号凭据与 2FA</strong>
      <div class="hbtns">
        <button type="button" class="act" id="refresh">刷新</button>
        <button type="button" class="act" id="close">关闭</button>
      </div>
    </div>
    <div class="list" id="list"><div class="empty">点击加载绑定账号…</div></div>
  </section>
  <button type="button" id="btn" aria-label="账号凭据与 2FA" title="账号凭据与 2FA（点击展开，按住拖动）">
    <svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="7.5" cy="15.5" r="4.5"/><path d="m21 2-9.6 9.6"/><path d="m15.5 7.5 3 3L22 7l-3-3"/></svg>
  </button>
</div>`;

  document.body.appendChild(host);

  const wrap = shadow.getElementById('wrap');
  const btn = shadow.getElementById('btn');
  const card = shadow.getElementById('card');
  const head = shadow.getElementById('head');
  const listEl = shadow.getElementById('list');

  for (const ev of ['mousedown', 'pointerdown', 'touchstart', 'wheel', 'click', 'keydown', 'keyup', 'keypress', 'input', 'paste']) {
    wrap.addEventListener(ev, e => e.stopPropagation());
  }

  let pos = { right: 14, bottom: 72 };
  let dragStart = null;
  let moved = false;
  let loaded = false;

  const clampPos = () => {
    const w = wrap.offsetWidth || 44;
    const h = wrap.offsetHeight || 44;
    pos.right = Math.max(8, Math.min(Math.max(8, innerWidth - w - 8), pos.right));
    pos.bottom = Math.max(8, Math.min(Math.max(8, innerHeight - h - 8), pos.bottom));
    wrap.style.right = pos.right + 'px';
    wrap.style.bottom = pos.bottom + 'px';
  };

  const startDrag = e => {
    if (e.button !== 0) return;
    dragStart = { x: e.clientX, y: e.clientY, right: pos.right, bottom: pos.bottom };
    moved = false;
  };
  btn.addEventListener('pointerdown', startDrag);
  head.addEventListener('pointerdown', e => {
    if (e.target && e.target.closest && e.target.closest('button')) return;
    startDrag(e);
  });
  window.addEventListener('pointermove', e => {
    if (!dragStart) return;
    const dx = dragStart.x - e.clientX;
    const dy = dragStart.y - e.clientY;
    if (Math.abs(dx) > 4 || Math.abs(dy) > 4) moved = true;
    if (!moved) return;
    pos.right = dragStart.right + dx;
    pos.bottom = dragStart.bottom + dy;
    clampPos();
  });
  const endDrag = () => {
    if (!dragStart) return;
    dragStart = null;
    if (moved) setTimeout(() => { moved = false; }, 0);
  };
  window.addEventListener('pointerup', endDrag);
  window.addEventListener('pointercancel', endDrag);
  window.addEventListener('resize', clampPos);

  function authHeaders(extra) {
    const h = Object.assign({}, extra || {});
    if (credToken) h.Authorization = 'Bearer ' + credToken;
    return h;
  }

  async function copyText(value) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      try { await navigator.clipboard.writeText(value); return true; } catch {}
    }
    const ta = document.createElement('textarea');
    ta.value = value;
    ta.setAttribute('readonly', '');
    ta.style.cssText = 'position:fixed;top:-9999px;left:-9999px;opacity:0';
    document.body.appendChild(ta);
    ta.select();
    let ok = false;
    try { ok = document.execCommand('copy'); } catch {}
    ta.value = '';
    ta.remove();
    return ok;
  }

  async function copySecret(trigger, itemId, field, target) {
    const prev = trigger.textContent;
    trigger.disabled = true;
    trigger.textContent = '获取中…';
    try {
      const r = await fetch(apiBase + '/api/direct-credentials/resolve', {
        method: 'POST',
        credentials: credToken ? 'omit' : 'same-origin',
        headers: authHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({ browser_id: browserId, item_id: itemId, field, target, reason: 'viewer-widget-copy' })
      });
      if (!r.ok) throw new Error('HTTP ' + r.status);
      const data = await r.json();
      if (!data.value) throw new Error('empty');
      await copyText(data.value);
      trigger.textContent = field === 'totp' && data.expires_in_seconds ? ('已复制 ' + data.expires_in_seconds + 's') : '已复制';
    } catch {
      trigger.textContent = '获取失败';
    } finally {
      trigger.disabled = false;
      setTimeout(() => { trigger.textContent = prev; }, 1800);
    }
  }

  async function loadAccounts() {
    listEl.innerHTML = '<div class="empty">加载中…</div>';
    try {
      const r = await fetch(apiBase + '/api/direct-credentials/list?browser_id=' + encodeURIComponent(browserId), {
        credentials: credToken ? 'omit' : 'same-origin',
        headers: authHeaders()
      });
      if (!r.ok) throw new Error('HTTP ' + r.status);
      const data = await r.json();
      loaded = true;
      const accounts = (data.browsers && data.browsers[0] && data.browsers[0].accounts) || [];
      listEl.replaceChildren();
      if (!accounts.length) {
        const empty = document.createElement('div');
        empty.className = 'empty';
        empty.textContent = '尚未绑定账号或凭据条目，可在中心详情「已登录账号」中绑定。';
        listEl.appendChild(empty);
        return;
      }
      accounts.forEach(acc => {
        const item = document.createElement('div');
        item.className = 'item';
        const site = document.createElement('div');
        site.className = 'site';
        const siteName = document.createElement('span');
        siteName.textContent = acc.site || acc.account || '未命名站点';
        const tag = document.createElement('span');
        tag.className = 'src';
        tag.textContent = acc.source === 'broker' ? 'Vaultwarden' : '手动';
        site.append(siteName, tag);

        const user = document.createElement('div');
        user.className = 'acc';
        user.textContent = acc.account || '';

        const btns = document.createElement('div');
        btns.className = 'btns';
        const copyUser = document.createElement('button');
        copyUser.type = 'button';
        copyUser.className = 'act';
        copyUser.textContent = '复制账号';
        copyUser.addEventListener('click', async () => {
          if (await copyText(acc.account || '')) {
            copyUser.textContent = '已复制';
            setTimeout(() => { copyUser.textContent = '复制账号'; }, 1400);
          }
        });
        btns.appendChild(copyUser);

        if (acc.source === 'broker' && acc.item_id) {
          if (acc.has_secret) {
            const b = document.createElement('button');
            b.type = 'button';
            b.className = 'act';
            b.textContent = '复制密码';
            b.addEventListener('click', () => copySecret(b, acc.item_id, 'password', acc.site || ''));
            btns.appendChild(b);
          }
          if (acc.has_totp) {
            const b = document.createElement('button');
            b.type = 'button';
            b.className = 'act';
            b.textContent = '复制 2FA';
            b.addEventListener('click', () => copySecret(b, acc.item_id, 'totp', acc.site || ''));
            btns.appendChild(b);
          }
        }
        item.append(site, user, btns);
        listEl.appendChild(item);
      });
    } catch {
      listEl.innerHTML = '<div class="empty">无法连接中心凭据服务，请检查登录会话或直连令牌。</div>';
    }
  }

  btn.addEventListener('click', () => {
    if (moved) { moved = false; return; }
    const open = card.classList.toggle('open');
    btn.classList.toggle('open', open);
    if (open && !loaded) loadAccounts();
    clampPos();
  });
  shadow.getElementById('refresh').addEventListener('click', loadAccounts);
  shadow.getElementById('close').addEventListener('click', () => {
    card.classList.remove('open');
    btn.classList.remove('open');
    clampPos();
  });
})();
