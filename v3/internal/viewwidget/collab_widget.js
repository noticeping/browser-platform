'use strict';
(() => {
  if (document.getElementById('bp-collab-host')) return;
  const metaEl = document.getElementById('bp-view-meta');
  let meta = {};
  try { meta = JSON.parse(metaEl ? metaEl.textContent || '{}' : '{}'); } catch {}
  const base = location.pathname.endsWith('/') ? location.pathname : location.pathname + '/';

  const host = document.createElement('div');
  host.id = 'bp-collab-host';
  host.className = 'allow-native-input';
  host.style.cssText = 'position:fixed;inset:0;width:0;height:0;z-index:2147483645;pointer-events:none;';
  const shadow = host.attachShadow({ mode: 'open' });

  shadow.innerHTML = `<style>
:host{all:initial}
*{box-sizing:border-box;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC",sans-serif}
#shield{position:fixed;inset:0;z-index:1;display:none;background:transparent;box-shadow:inset 0 0 0 3px rgba(37,99,235,.78);cursor:not-allowed;pointer-events:auto}
#shield.on{display:block}
#bar{position:fixed;top:12px;right:14px;z-index:3;pointer-events:auto;display:flex;flex-direction:column;gap:6px;max-width:360px;padding:6px 10px;border-radius:10px;background:rgba(15,23,42,.9);backdrop-filter:blur(10px);-webkit-backdrop-filter:blur(10px);border:1px solid rgba(148,163,184,.34);color:#f8fafc;font-size:12px;line-height:1.3;box-shadow:0 8px 24px rgba(0,0,0,.38);user-select:none;touch-action:none}
#bar.is-ai{border-color:rgba(59,130,246,.88);box-shadow:0 0 0 2px rgba(59,130,246,.26),0 8px 24px rgba(0,0,0,.42)}
#bar.is-human{border-color:rgba(245,158,11,.88);box-shadow:0 0 0 2px rgba(245,158,11,.22),0 8px 24px rgba(0,0,0,.42)}
#bar.is-min{padding:4px 6px;border-radius:999px}
.row{display:flex;align-items:center;gap:6px;flex-wrap:wrap}
.grip{color:#94a3b8;font-size:12px;letter-spacing:-1px;cursor:grab;padding:0 2px 0 0;line-height:1}
.grip:active{cursor:grabbing}
.lbl{font-weight:600;white-space:nowrap;font-size:12px}
.lbl.ai{color:#93c5fd}
.lbl.human{color:#fcd34d}
.btn{appearance:none;margin:0;border:1px solid rgba(148,163,184,.36);background:rgba(51,65,85,.9);color:#f8fafc;border-radius:6px;padding:4px 9px;font-size:12px;font-weight:600;line-height:1.3;white-space:nowrap;cursor:pointer;transition:filter .12s}
.btn:hover{filter:brightness(1.12)}
.btn.on{background:#2563eb;border-color:#3b82f6;color:#fff}
.btn.ro{background:#0f766e;border-color:#14b8a6;color:#fff}
.btn.warn{background:#f59e0b;border-color:#d97706;color:#111827}
.btn.ok{background:#16a34a;border-color:#15803d;color:#fff}
.btn.danger{background:#dc2626;border-color:#b91c1c;color:#fff}
.btn.ghost{background:transparent;border-color:rgba(148,163,184,.3);color:#cbd5e1;padding:3px 7px}
.btn.pill{background:transparent;border-color:transparent;padding:2px 4px;font-size:15px;line-height:1.1}
.reason{color:#fef3c7;background:rgba(245,158,11,.15);border:1px solid rgba(245,158,11,.32);border-radius:6px;padding:4px 8px;font-size:11.5px;line-height:1.4;word-break:break-word}
.rrow{display:flex;align-items:center;gap:6px;flex-wrap:wrap;border-top:1px solid rgba(148,163,184,.24);padding-top:6px}
.rbadge{font-weight:600;color:#86efac;white-space:nowrap;font-size:11.5px}
.rinput{flex:1;min-width:96px;max-width:140px;padding:4px 7px;border-radius:6px;border:1px solid rgba(148,163,184,.34);background:#0b1120;color:#f8fafc;font-size:11.5px;outline:none}
.rinput:focus{border-color:#38bdf8}
#toast{position:fixed;top:56px;right:14px;z-index:4;pointer-events:none;display:none;background:rgba(30,64,175,.95);color:#eff6ff;border-radius:8px;padding:6px 12px;font-size:12px;font-weight:500;box-shadow:0 6px 18px rgba(0,0,0,.35)}
#toast.on{display:block}
</style>
<div id="shield"></div>
<div id="bar" class="allow-native-input"></div>
<div id="toast"></div>`;

  document.body.appendChild(host);

  const shield = shadow.getElementById('shield');
  const bar = shadow.getElementById('bar');
  const toast = shadow.getElementById('toast');

  let state = { active: false, owner: '', reason: '', allowed: true, read_only_view: false };
  let round = { supported: meta.session_mode === 'account_round', active: false, round_id: '', account_key: '' };
  let accountDraft = '';
  let collapsed = true;
  let busy = false;
  let lastKey = '';
  let toastTimer = null;
  let pos = { top: 12, right: 14 };
  let dragStart = null;
  let moved = false;

  const clampPos = () => {
    const maxR = Math.max(8, innerWidth - Math.max(80, bar.offsetWidth || 120) - 8);
    const maxT = Math.max(8, innerHeight - Math.max(36, bar.offsetHeight || 40) - 8);
    pos.right = Math.max(8, Math.min(maxR, pos.right));
    pos.top = Math.max(8, Math.min(maxT, pos.top));
    bar.style.right = pos.right + 'px';
    bar.style.top = pos.top + 'px';
  };

  const flash = msg => {
    const below = pos.top + (bar.offsetHeight || 40) + 8;
    toast.style.top = Math.min(Math.max(8, innerHeight - 44), below) + 'px';
    toast.style.right = pos.right + 'px';
    toast.textContent = msg;
    toast.classList.add('on');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => toast.classList.remove('on'), 2200);
  };

  for (const ev of ['mousedown', 'pointerdown', 'touchstart', 'wheel', 'click', 'keydown', 'keyup', 'keypress', 'input', 'paste']) {
    bar.addEventListener(ev, e => e.stopPropagation());
  }

  const warnShield = e => {
    e.preventDefault();
    e.stopPropagation();
    const aiControl = state.active && state.owner === 'ai';
    flash(aiControl ? 'AI 正在操作，点击右上角「接管」即可手动操作' : '当前为只读看屏，点击右上角「只读：开」可恢复交互');
  };
  for (const ev of ['mousedown', 'click', 'wheel', 'touchstart']) {
    shield.addEventListener(ev, warnShield, true);
  }

  bar.addEventListener('pointerdown', e => {
    if (e.button !== 0) return;
    const target = e.target;
    if (target && target.closest && target.closest('input, textarea, select')) return;
    dragStart = { x: e.clientX, y: e.clientY, top: pos.top, right: pos.right };
    moved = false;
  });
  window.addEventListener('pointermove', e => {
    if (!dragStart) return;
    const dx = dragStart.x - e.clientX;
    const dy = e.clientY - dragStart.y;
    if (Math.abs(dx) > 4 || Math.abs(dy) > 4) moved = true;
    if (!moved) return;
    pos.right = dragStart.right + dx;
    pos.top = dragStart.top + dy;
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
  bar.addEventListener('click', e => {
    if (!moved) return;
    moved = false;
    e.preventDefault();
    e.stopPropagation();
  }, true);

  const mkBtn = (text, cls, onClick) => {
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'btn ' + (cls || '');
    b.textContent = text;
    b.disabled = busy;
    b.addEventListener('click', e => { e.stopPropagation(); onClick(); });
    return b;
  };

  async function sendCollab(action, reason) {
    if (busy) return;
    busy = true;
    render();
    try {
      const r = await fetch(base + '_bp/collab', {
        method: 'POST', credentials: 'same-origin', cache: 'no-store',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action, reason: reason || '' })
      });
      if (r.ok) {
        state = await r.json();
      } else {
        flash('协同状态更新失败 (' + r.status + ')');
      }
    } catch {
      flash('协同状态同步失败，请稍后重试');
    } finally {
      busy = false;
      render();
    }
  }

  async function sendRound(payload) {
    if (busy) return;
    busy = true;
    render();
    try {
      const r = await fetch(base + '_bp/round', {
        method: 'POST', credentials: 'same-origin', cache: 'no-store',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      if (r.ok) {
        const st = await r.json();
        round = Object.assign({ supported: true }, st);
        if (payload.action === 'open') { accountDraft = ''; flash('轮次已开启'); }
        else { flash('轮次已关闭并清空临时会话'); }
      } else {
        flash('轮次操作失败 (' + r.status + ')');
      }
    } catch {
      flash('轮次请求失败，请稍后重试');
    } finally {
      busy = false;
      render();
    }
  }

  function render() {
    const aiControl = Boolean(state.active && state.owner === 'ai');
    const humanControl = Boolean(state.active && state.owner === 'human');
    const minimized = collapsed && !humanControl;
    shield.classList.toggle('on', aiControl || Boolean(state.read_only_view));
    bar.classList.toggle('is-ai', aiControl);
    bar.classList.toggle('is-human', humanControl);
    bar.classList.toggle('is-min', minimized);

    const key = [
      collapsed ? 1 : 0, aiControl ? 1 : 0, humanControl ? 1 : 0,
      state.allowed ? 1 : 0, state.read_only_view ? 1 : 0, state.reason || '',
      round.supported ? 1 : 0, round.active ? 1 : 0, round.round_id || '', round.account_key || '',
      busy ? 1 : 0
    ].join('\0');
    if (key === lastKey) return;
    lastKey = key;

    const activeEl = shadow.activeElement;
    const keepFocus = Boolean(activeEl && activeEl.tagName === 'INPUT');
    const selStart = keepFocus ? activeEl.selectionStart : null;
    const selEnd = keepFocus ? activeEl.selectionEnd : null;

    bar.replaceChildren();

    if (minimized) {
      const icon = aiControl ? '🤖' : state.read_only_view ? '👁' : state.allowed ? '🤝' : '🤖';
      const baseTip = aiControl ? 'AI 正在操作（点击展开）' : state.read_only_view ? '只读看屏中（点击展开）' : state.allowed ? 'AI 协同已开启（点击展开）' : '人机协同（点击展开）';
      const roundTip = round.supported ? (' · ' + (round.active ? ('轮次：' + (round.account_key || round.round_id)) : '未开轮次')) : '';
      const pill = mkBtn(icon, 'pill', () => { collapsed = false; render(); });
      pill.title = baseTip + roundTip;
      pill.setAttribute('aria-label', pill.title);
      bar.appendChild(pill);
      clampPos();
      return;
    }

    const row = document.createElement('div');
    row.className = 'row';
    const grip = document.createElement('span');
    grip.className = 'grip';
    grip.textContent = '⋮⋮';
    grip.title = '按住拖动悬浮条';
    row.appendChild(grip);

    if (aiControl) {
      const lbl = document.createElement('span');
      lbl.className = 'lbl ai';
      lbl.textContent = '🤖 AI 操作中';
      row.appendChild(lbl);
      if (state.allowed) row.appendChild(mkBtn('✋ 接管', 'warn', () => sendCollab('takeover', '人工从看屏页接管')));
      row.appendChild(mkBtn('终止 AI', 'danger', () => sendCollab('abort', '人工中止协同')));
    } else if (humanControl) {
      const lbl = document.createElement('span');
      lbl.className = 'lbl human';
      lbl.textContent = '👤 等待配合';
      row.appendChild(lbl);
      row.appendChild(mkBtn('✅ 交回 AI', 'ok', () => sendCollab('resume_ai', '人工已完成处理')));
      row.appendChild(mkBtn('终止 AI', 'danger', () => sendCollab('abort', '人工中止协同')));
    } else {
      row.appendChild(mkBtn(
        state.allowed ? '🤝 AI 协同：开' : 'AI 协同：关',
        state.allowed ? 'on' : '',
        () => sendCollab('set_allowed', '')
      ));
    }

    row.appendChild(mkBtn(
      state.read_only_view ? '👁 只读：开' : '👁 只读：关',
      state.read_only_view ? 'ro' : '',
      () => sendCollab('toggle_readonly', '')
    ));

    if (!humanControl) {
      row.appendChild(mkBtn('−', 'ghost', () => { collapsed = true; render(); }));
    }
    bar.appendChild(row);

    if (humanControl && state.reason) {
      const note = document.createElement('div');
      note.className = 'reason';
      note.textContent = '原因：' + state.reason;
      bar.appendChild(note);
    }

    if (round.supported) {
      const rrow = document.createElement('div');
      rrow.className = 'rrow';
      const badge = document.createElement('span');
      badge.className = 'rbadge';
      badge.textContent = round.active ? ('🔄 ' + (round.account_key || round.round_id)) : '⏸ 未开轮次';
      rrow.appendChild(badge);
      let input = null;
      if (!aiControl) {
        input = document.createElement('input');
        input.type = 'text';
        input.className = 'rinput';
        input.placeholder = '粘性账号 key';
        input.value = accountDraft;
        input.disabled = busy;
        input.addEventListener('input', () => { accountDraft = input.value; });
        rrow.appendChild(input);
        rrow.appendChild(mkBtn('切轮', 'on', () => {
          const k = (accountDraft || '').trim();
          if (!k) { flash('请输入粘性账号 key'); return; }
          sendRound({ action: 'open', account_key: k });
        }));
        if (round.active) {
          rrow.appendChild(mkBtn('收轮', 'danger', () => sendRound({ action: 'close' })));
        }
      }
      bar.appendChild(rrow);
      if (keepFocus && input) {
        input.focus();
        if (selStart !== null && selEnd !== null) {
          try { input.setSelectionRange(selStart, selEnd); } catch {}
        }
      }
    }
    clampPos();
  }

  async function poll() {
    if (document.hidden || busy) return;
    try {
      const r = await fetch(base + '_bp/collab', { credentials: 'same-origin', cache: 'no-store' });
      if (r.ok) {
        const next = await r.json();
        const wasAI = Boolean(state.active && state.owner === 'ai');
        const wasHuman = Boolean(state.active && state.owner === 'human');
        const nextAI = Boolean(next.active && next.owner === 'ai');
        const nextHuman = Boolean(next.active && next.owner === 'human');
        state = next;
        if ((nextHuman && !wasHuman) || (nextAI && !wasAI)) collapsed = false;
      }
      if (round.supported) {
        const rr = await fetch(base + '_bp/round', { credentials: 'same-origin', cache: 'no-store' });
        if (rr.ok) {
          round = Object.assign({ supported: true }, await rr.json());
        }
      }
      render();
    } catch {}
  }

  render();
  poll();
  setInterval(poll, 2000);
})();
