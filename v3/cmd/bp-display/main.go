package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

const viewerHTML = `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1,user-scalable=no,viewport-fit=cover,interactive-widget=overlays-content">
<title>远程浏览器画面 · noVNC (TigerVNC / Xvnc)</title>
<style>
*{box-sizing:border-box}
html,body{margin:0;width:100%;height:100%;height:100dvh;background:#1e2227;color:#e5e7eb;overflow:hidden;touch-action:none;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC",sans-serif}
#screen{position:fixed;left:0;top:0;width:100%;height:100%;background:#1e2227;overflow:hidden;touch-action:none}
#nv-kbd-fab{position:fixed;right:16px;bottom:calc(16px + env(safe-area-inset-bottom,0px));z-index:215;width:44px;height:44px;border-radius:999px;border:1px solid #4b5563;background:rgba(38,43,49,.92);backdrop-filter:blur(8px);-webkit-backdrop-filter:blur(8px);color:#f3f4f6;cursor:grab;display:none;align-items:center;justify-content:center;padding:0;box-shadow:0 8px 22px rgba(0,0,0,.45);transition:background .12s,border-color .12s;touch-action:none;user-select:none}
body.nv-touch #nv-kbd-fab{display:flex}
#nv-kbd-fab.active{background:#047857;border-color:#10b981;color:#fff}
#nv-kbd-fab svg{width:20px;height:20px;stroke:currentColor;fill:none;stroke-width:1.9;stroke-linecap:round;stroke-linejoin:round;pointer-events:none}
#nv-dock{position:fixed;left:0;top:50%;transform:translateY(-50%);z-index:210;display:flex;align-items:center}
#nv-rail{display:flex;flex-direction:column;align-items:center;gap:4px;width:46px;padding:8px 5px;background:#2b3036;border:1px solid #454d57;border-left:0;border-radius:0 10px 10px 0;box-shadow:4px 0 18px rgba(0,0,0,.45);transition:margin-left .18s ease}
#nv-dock.collapsed #nv-rail{margin-left:-46px}
#nv-handle{width:18px;height:52px;border:1px solid #454d57;border-left:0;border-radius:0 7px 7px 0;background:#353b43;color:#d1d5db;cursor:pointer;display:flex;align-items:center;justify-content:center;font-size:11px;padding:0;box-shadow:3px 0 10px rgba(0,0,0,.35)}
#nv-handle:hover{background:#47505a;color:#fff}
.nv-brand{font-size:9px;font-weight:800;letter-spacing:.04em;color:#86efac;padding:2px 0 4px;border-bottom:1px solid #3f464f;width:100%;text-align:center;line-height:1.1}
.nv-dot{display:inline-block;width:7px;height:7px;border-radius:999px;background:#fbbf24;margin-bottom:2px}
.nv-dot.ok{background:#22c55e;box-shadow:0 0 6px rgba(34,197,94,.75)}
.nv-dot.err{background:#ef4444}
.nv-ico{width:34px;height:34px;border:1px solid transparent;border-radius:7px;background:transparent;color:#d1d5db;cursor:pointer;display:flex;align-items:center;justify-content:center;padding:0;transition:background .12s,color .12s,border-color .12s}
.nv-ico:hover{background:#3b424b;color:#fff}
.nv-ico.active{background:#047857;border-color:#10b981;color:#fff}
.nv-ico svg{width:18px;height:18px;stroke:currentColor;fill:none;stroke-width:1.9;stroke-linecap:round;stroke-linejoin:round}
.nv-sep{width:24px;height:1px;background:#404852;margin:2px 0}
.nv-flyout{position:fixed;left:54px;top:50%;transform:translateY(-50%);z-index:215;width:258px;padding:12px;border-radius:10px;background:#262b31;border:1px solid #49525d;box-shadow:0 12px 32px rgba(0,0,0,.55);display:none;flex-direction:column;gap:9px;font-size:12px;color:#e5e7eb}
.nv-flyout.open{display:flex}
.nv-fh{display:flex;align-items:center;justify-content:space-between;padding-bottom:7px;border-bottom:1px solid #3c434d;font-size:12.5px;font-weight:700;color:#f9fafb}
.nv-fx{border:0;background:transparent;color:#9ca3af;cursor:pointer;font-size:14px;padding:0 4px}
.nv-fx:hover{color:#fff}
.nv-row{display:flex;align-items:center;justify-content:space-between;gap:8px}
.nv-row select,.nv-row input[type="range"]{background:#1b1f24;color:#f3f4f6;border:1px solid #4b5563;border-radius:6px;padding:4px 6px;font-size:12px}
.nv-row input[type="range"]{width:116px;padding:0}
.nv-chk{display:flex;align-items:center;gap:8px;cursor:pointer}
.nv-grid{display:grid;grid-template-columns:1fr 1fr;gap:6px}
.nv-btn{padding:6px 8px;border-radius:6px;border:1px solid #4b5563;background:#343b44;color:#f3f4f6;font-size:11.5px;font-weight:600;cursor:pointer}
.nv-btn:hover{background:#434c57}
.nv-btn.ok{background:#059669;border-color:#047857;color:#fff}
.nv-btn.ok:hover{background:#047857}
.nv-clip{width:100%;min-height:82px;resize:vertical;border-radius:6px;border:1px solid #4b5563;background:#181c20;color:#e5e7eb;padding:7px;font-size:12px;font-family:ui-monospace,SFMono-Regular,monospace}
.nv-clip-img{width:100%;max-height:140px;object-fit:contain;border-radius:6px;border:1px solid #4b5563;background:#14171a;display:none}
.nv-clip-img.on{display:block}
#badge{position:fixed;top:12px;left:50%;transform:translateX(-50%);z-index:150;padding:5px 12px;border-radius:999px;font-size:12px;background:rgba(38,43,49,.9);color:#e5e7eb;border:1px solid #4b5563;pointer-events:none;transition:opacity .35s}
</style>
</head>
<body>
<div id="badge">正在连接 noVNC (TigerVNC / Xvnc)…</div>
<div id="nv-dock" class="collapsed">
  <nav id="nv-rail" aria-label="noVNC 工具栏">
    <div class="nv-brand" title="TigerVNC / Xvnc 无损会话"><span id="nv-dot" class="nv-dot"></span><br>VNC</div>
    <button type="button" class="nv-ico" id="nv-kbd-btn" title="呼出/收起软键盘">
      <svg viewBox="0 0 24 24"><rect x="2" y="6" width="20" height="12" rx="2"/><path d="M6 10h.01M10 10h.01M14 10h.01M18 10h.01M8 14h8"/></svg>
    </button>
    <button type="button" class="nv-ico" data-fly="nv-fly-keys" title="VNC 快捷组合键">
      <svg viewBox="0 0 24 24"><rect x="2" y="5" width="20" height="14" rx="2"/><path d="M6 10h.01M10 10h.01M14 10h.01M18 10h.01M7 14h10"/></svg>
    </button>
    <button type="button" class="nv-ico" data-fly="nv-fly-clip" title="双向剪贴板">
      <svg viewBox="0 0 24 24"><rect x="8" y="3" width="8" height="4" rx="1"/><path d="M16 5h2a2 2 0 0 1 2 2v13a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2h2"/></svg>
    </button>
    <button type="button" class="nv-ico" data-fly="nv-fly-cfg" title="VNC 画面与画质设置">
      <svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33h.01a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82v.01a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>
    </button>
    <div class="nv-sep"></div>
    <button type="button" class="nv-ico" id="nv-fs" title="全屏切换">
      <svg viewBox="0 0 24 24"><path d="M8 3H5a2 2 0 0 0-2 2v3m18 0V5a2 2 0 0 0-2-2h-3m0 18h3a2 2 0 0 0 2-2v-3M3 16v3a2 2 0 0 0 2 2h3"/></svg>
    </button>
    <button type="button" class="nv-ico" id="nv-reconnect" title="重新连接 VNC">
      <svg viewBox="0 0 24 24"><path d="M21 12a9 9 0 1 1-2.64-6.36"/><polyline points="21 3 21 9 15 9"/></svg>
    </button>
  </nav>
  <button type="button" id="nv-handle" title="收起/展开 noVNC 工具条">▶</button>
</div>

<section id="nv-fly-keys" class="nv-flyout" aria-label="VNC 组合键">
  <div class="nv-fh"><span>noVNC 快捷组合键</span><button type="button" class="nv-fx">×</button></div>
  <div class="nv-grid">
    <button type="button" class="nv-btn" data-key="cad">Ctrl+Alt+Del</button>
    <button type="button" class="nv-btn" data-key="esc">Esc</button>
    <button type="button" class="nv-btn" data-key="tab">Tab</button>
    <button type="button" class="nv-btn" data-key="f5">F5 刷新</button>
    <button type="button" class="nv-btn" data-key="ctrlc">Ctrl+C</button>
    <button type="button" class="nv-btn" data-key="ctrlv">Ctrl+V</button>
  </div>
</section>

<section id="nv-fly-clip" class="nv-flyout" aria-label="noVNC 剪贴板">
  <div class="nv-fh"><span>noVNC 双向剪贴板 (文本/图片)</span><button type="button" class="nv-fx">×</button></div>
  <img id="nv-clip-preview" class="nv-clip-img" alt="剪贴板图片预览">
  <textarea id="nv-clip-text" class="nv-clip" placeholder="已支持 Ctrl/Cmd+C/V 自动同步文本与截图/图片；也可在此粘贴图片或文本发送到远程…"></textarea>
  <div class="nv-grid">
    <button type="button" class="nv-btn ok" id="nv-clip-send">发送到远程</button>
    <button type="button" class="nv-btn" id="nv-clip-copy">读取并复制</button>
  </div>
</section>

<section id="nv-fly-cfg" class="nv-flyout" aria-label="noVNC 显示设置">
  <div class="nv-fh"><span>TigerVNC / Xvnc 设置</span><button type="button" class="nv-fx">×</button></div>
  <div class="nv-row"><span>连接状态</span><strong id="nv-status" style="color:#86efac">连接中</strong></div>
  <label class="nv-chk"><input type="checkbox" id="nv-scale-vp" checked> 适应窗口缩放 (Scale Viewport)</label>
  <label class="nv-chk"><input type="checkbox" id="nv-resize" checked> 动态调整远程分辨率</label>
  <div class="nv-row">
    <span>共享 UI 缩放</span>
    <select id="nv-ui-scale">
      <option value="0">自动 (Auto)</option>
      <option value="100">100%</option>
      <option value="125">125%</option>
      <option value="150">150%</option>
      <option value="175">175%</option>
      <option value="200">200%</option>
      <option value="250">250%</option>
      <option value="300">300%</option>
    </select>
  </div>
  <div class="nv-row">
    <span>JPEG 画质 (<span id="nv-q-val">8</span>)</span>
    <input type="range" id="nv-quality" min="0" max="9" value="8">
  </div>
  <div class="nv-row">
    <span>Zlib 压缩 (<span id="nv-c-val">2</span>)</span>
    <input type="range" id="nv-compress" min="0" max="9" value="2">
  </div>
</section>

<div id="screen"></div>
<button type="button" id="nv-kbd-fab" aria-label="呼出或收起手机键盘" title="呼出/收起手机键盘">
  <svg viewBox="0 0 24 24"><rect x="2" y="6" width="20" height="12" rx="2"/><path d="M6 10h.01M10 10h.01M14 10h.01M18 10h.01M8 14h8"/></svg>
</button>
<textarea id="nv-ime" autocomplete="off" autocorrect="off" autocapitalize="off" spellcheck="false" inputmode="text" aria-label="中文输入法桥接" style="position:fixed;left:0;top:0;width:1px;height:1px;opacity:0.01;font-size:16px;border:0;padding:0;resize:none;background:transparent;color:transparent;caret-color:transparent;pointer-events:none"></textarea>
<script type="module">
import RFB from './core/rfb.js';
import KeyTable from './core/input/keysym.js';
const badge = document.getElementById('badge');
const dock = document.getElementById('nv-dock');
const handle = document.getElementById('nv-handle');
const dot = document.getElementById('nv-dot');
const statusEl = document.getElementById('nv-status');
const scaleVP = document.getElementById('nv-scale-vp');
const resizeChk = document.getElementById('nv-resize');
const uiScale = document.getElementById('nv-ui-scale');
const qualityRange = document.getElementById('nv-quality');
const compressRange = document.getElementById('nv-compress');
const qVal = document.getElementById('nv-q-val');
const cVal = document.getElementById('nv-c-val');
const clipText = document.getElementById('nv-clip-text');
const clipPreview = document.getElementById('nv-clip-preview');
const screenEl = document.getElementById('screen');
const imeInput = document.getElementById('nv-ime');
const kbdFab = document.getElementById('nv-kbd-fab');
const kbdBtn = document.getElementById('nv-kbd-btn');
const base = location.pathname.endsWith('/') ? location.pathname : location.pathname + '/';
const proto = location.protocol === 'https:' ? 'wss://' : 'ws://';
const isTouchDevice = () => Boolean(window.matchMedia && window.matchMedia('(pointer: coarse)').matches);
const isPhoneViewport = () => {
  const shortEdge = Math.min(window.screen ? window.screen.width : window.innerWidth, window.screen ? window.screen.height : window.innerHeight);
  return isTouchDevice() && shortEdge > 0 && shortEdge <= 900;
};
if (isTouchDevice()) document.body.classList.add('nv-touch');
if (isPhoneViewport()) {
  resizeChk.checked = true;
  scaleVP.checked = true;
  qualityRange.value = '6';
  qVal.textContent = '6';
  compressRange.value = '4';
  cVal.textContent = '4';
}
let rfb = null;
let reconnectTimer = null;
let reconnectAttempt = 0;
let isConnected = false;
let isConnecting = false;
let isDisconnected = false;
let scalingRev = 0;
let imeComposing = false;
let touchKbdOpen = false;
const KBD_SENTINEL = '\u200B';
let lastCompEndAt = 0;
let lastRemoteClip = '';
let lastClipImgURL = '';
let lastClipBlob = null;
let lastRightClickAt = 0;
let screenPointerActive = false;

let kbdFabPos = { right: 16, bottom: 16 };
let kbdFabDrag = null;
let kbdFabMoved = false;
let kbdFabSuppressClickUntil = 0;
try {
  const savedPos = JSON.parse(window.localStorage.getItem('bp_kbd_fab_pos') || 'null');
  if (savedPos && Number.isFinite(savedPos.right) && Number.isFinite(savedPos.bottom)) {
    kbdFabPos = { right: savedPos.right, bottom: savedPos.bottom };
  }
} catch {}

function applyKbdFabPos(kbInset) {
  if (!kbdFab) return;
  const w = kbdFab.offsetWidth || 44;
  const h = kbdFab.offsetHeight || 44;
  const maxR = Math.max(8, (window.innerWidth || 360) - w - 8);
  const maxB = Math.max(8, (window.innerHeight || 640) - h - 8);
  kbdFabPos.right = Math.max(8, Math.min(maxR, Math.round(kbdFabPos.right)));
  kbdFabPos.bottom = Math.max(8, Math.min(maxB, Math.round(kbdFabPos.bottom)));
  const effectiveBottom = kbInset > 60 ? Math.min(maxB, Math.max(kbdFabPos.bottom, kbInset + 12)) : kbdFabPos.bottom;
  kbdFab.style.right = kbdFabPos.right + 'px';
  kbdFab.style.bottom = effectiveBottom + 'px';
}

function syncViewportBox() {
  const vv = window.visualViewport;
  const fullH = Math.max(window.innerHeight || 0, document.documentElement.clientHeight || 0);
  const kbInset = vv ? Math.max(0, Math.round(fullH - vv.height - vv.offsetTop)) : 0;
  applyKbdFabPos(kbInset);
  if (touchKbdOpen || kbInset >= 120) return;
  if (!vv) {
    screenEl.style.top = '0px';
    screenEl.style.left = '0px';
    screenEl.style.width = '100%';
    screenEl.style.height = '100%';
  } else {
    screenEl.style.top = Math.max(0, Math.round(vv.offsetTop)) + 'px';
    screenEl.style.left = Math.max(0, Math.round(vv.offsetLeft)) + 'px';
    screenEl.style.width = Math.max(100, Math.round(vv.width)) + 'px';
    screenEl.style.height = Math.max(100, Math.round(vv.height)) + 'px';
  }
  if (rfb && scaleVP.checked) {
    rfb.scaleViewport = false;
    rfb.scaleViewport = true;
  }
}
syncViewportBox();
if (window.visualViewport) {
  window.visualViewport.addEventListener('resize', syncViewportBox);
  window.visualViewport.addEventListener('scroll', syncViewportBox);
}
window.addEventListener('orientationchange', () => {
  setTimeout(() => {
    syncViewportBox();
    scheduleRemoteResize(120);
  }, 160);
});

function computeMobileRemoteSize() {
  const vw = Math.max(200, Math.round(window.innerWidth || screenEl.clientWidth));
  const vh = Math.max(200, Math.round(window.innerHeight || screenEl.clientHeight));
  const minSide = Math.min(vw, vh);
  const maxSide = Math.max(vw, vh);
  let factor = Math.max(1, 720 / minSide);
  if (maxSide * factor > 2048) factor = 2048 / maxSide;
  const w = Math.max(640, Math.round((vw * factor) / 2) * 2);
  const h = Math.max(640, Math.round((vh * factor) / 2) * 2);
  return { w, h };
}

function armTouchSentinel() {
  if (!touchKbdOpen) {
    imeInput.value = '';
    return;
  }
  imeInput.value = KBD_SENTINEL;
  try { imeInput.setSelectionRange(1, 1); } catch {}
}

function setTouchKeyboardState(open) {
  touchKbdOpen = Boolean(open);
  if (kbdFab) kbdFab.classList.toggle('active', touchKbdOpen);
  if (kbdBtn) kbdBtn.classList.toggle('active', touchKbdOpen);
  if (!touchKbdOpen) setTimeout(syncViewportBox, 120);
}

function isLocalEditable(el) {
  if (!el || el === document.body || el === document.documentElement) return false;
  if (el === imeInput) return false;
  if (el.id === 'bp-collab-host' || el.id === 'bp-cred-host') return true;
  if (el.closest && el.closest('.nv-flyout, #nv-dock, #nv-kbd-fab, #bp-collab-host, #bp-cred-host')) return true;
  const tag = el.tagName;
  return tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || Boolean(el.isContentEditable);
}

function focusIME(force, allowTouch) {
  if (!allowTouch && isTouchDevice()) return;
  if (document.querySelector('.nv-flyout.open')) return;
  if (!force && isLocalEditable(document.activeElement)) return;
  try { imeInput.focus({ preventScroll: true }); } catch {}
}

function toggleTouchKeyboard() {
  if (document.querySelector('.nv-flyout.open')) closeFlyouts();
  if (touchKbdOpen && document.activeElement === imeInput) {
    imeInput.blur();
    setTouchKeyboardState(false);
    return;
  }
  setTouchKeyboardState(true);
  armTouchSentinel();
  try { imeInput.focus({ preventScroll: true }); } catch {}
}
if (kbdFab) {
  kbdFab.addEventListener('pointerdown', e => {
    if (e.button !== undefined && e.button !== 0) return;
    e.stopPropagation();
    kbdFabDrag = { id: e.pointerId, x: e.clientX, y: e.clientY, right: kbdFabPos.right, bottom: kbdFabPos.bottom };
    kbdFabMoved = false;
    try { kbdFab.setPointerCapture(e.pointerId); } catch {}
  });
  kbdFab.addEventListener('pointermove', e => {
    if (!kbdFabDrag || e.pointerId !== kbdFabDrag.id) return;
    const dx = e.clientX - kbdFabDrag.x;
    const dy = e.clientY - kbdFabDrag.y;
    if (!kbdFabMoved && Math.hypot(dx, dy) < 6) return;
    kbdFabMoved = true;
    kbdFabPos.right = kbdFabDrag.right - dx;
    kbdFabPos.bottom = kbdFabDrag.bottom - dy;
    applyKbdFabPos(0);
  });
  const finishKbdDrag = e => {
    if (!kbdFabDrag || e.pointerId !== kbdFabDrag.id) return;
    if (kbdFabMoved) {
      kbdFabSuppressClickUntil = Date.now() + 350;
      try { window.localStorage.setItem('bp_kbd_fab_pos', JSON.stringify(kbdFabPos)); } catch {}
    }
    kbdFabDrag = null;
    try { kbdFab.releasePointerCapture(e.pointerId); } catch {}
  };
  kbdFab.addEventListener('pointerup', finishKbdDrag);
  kbdFab.addEventListener('pointercancel', finishKbdDrag);
  kbdFab.addEventListener('click', () => {
    if (Date.now() < kbdFabSuppressClickUntil) return;
    toggleTouchKeyboard();
  });
}
if (kbdBtn) kbdBtn.addEventListener('click', toggleTouchKeyboard);

function sendCtrlChord(keysym, code) {
  if (!rfb) return;
  rfb.sendKey(KeyTable.XK_Control_L, 'ControlLeft', true);
  rfb.sendKey(keysym, code, true);
  rfb.sendKey(keysym, code, false);
  rfb.sendKey(KeyTable.XK_Control_L, 'ControlLeft', false);
}

function setClipPreview(blob) {
  if (lastClipImgURL) { URL.revokeObjectURL(lastClipImgURL); lastClipImgURL = ''; }
  lastClipBlob = blob || null;
  if (!blob) {
    clipPreview.removeAttribute('src');
    clipPreview.classList.remove('on');
    return;
  }
  lastClipImgURL = URL.createObjectURL(blob);
  clipPreview.src = lastClipImgURL;
  clipPreview.classList.add('on');
}

function blobToBase64(blob) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      const res = String(reader.result || '');
      const idx = res.indexOf(',');
      resolve(idx >= 0 ? res.slice(idx + 1) : '');
    };
    reader.onerror = reject;
    reader.readAsDataURL(blob);
  });
}

function base64ToBlob(b64, mime) {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new Blob([bytes], { type: mime || 'image/png' });
}

async function normalizeToPNGBlob(blob) {
  if (blob.type === 'image/png') return blob;
  const url = URL.createObjectURL(blob);
  try {
    const img = await new Promise((resolve, reject) => {
      const el = new Image();
      el.onload = () => resolve(el);
      el.onerror = reject;
      el.src = url;
    });
    const c = document.createElement('canvas');
    c.width = img.naturalWidth || img.width;
    c.height = img.naturalHeight || img.height;
    c.getContext('2d').drawImage(img, 0, 0);
    return await new Promise(resolve => c.toBlob(b => resolve(b || blob), 'image/png'));
  } finally {
    URL.revokeObjectURL(url);
  }
}

async function copyImageToLocalClipboard(blob) {
  if (!blob || !navigator.clipboard || !navigator.clipboard.write || typeof ClipboardItem !== 'function') return false;
  try {
    await navigator.clipboard.write([new ClipboardItem({ 'image/png': blob })]);
    return true;
  } catch {
    return false;
  }
}

async function copyToLocalClipboard(text) {
  if (!text) return false;
  if (navigator.clipboard && navigator.clipboard.writeText) {
    try { await navigator.clipboard.writeText(text); return true; } catch {}
  }
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.setAttribute('readonly', '');
  ta.style.cssText = 'position:fixed;top:-9999px;left:-9999px;opacity:0';
  document.body.appendChild(ta);
  ta.select();
  let ok = false;
  try { ok = document.execCommand('copy'); } catch {}
  ta.remove();
  return ok;
}

async function pushRemoteClipboard(text) {
  if (typeof text !== 'string') return;
  lastRemoteClip = text;
  clipText.value = text;
  setClipPreview(null);
  if (rfb) {
    try { rfb.clipboardPasteFrom(text); } catch {}
  }
  try {
    await fetch(base + '_bp/clipboard', {
      method: 'POST', credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ text })
    });
  } catch {}
}

async function pushRemoteImage(blob) {
  if (!blob) return false;
  const png = await normalizeToPNGBlob(blob);
  if (!png || png.size > 10 * 1024 * 1024) {
    flashBadge('图片超过 10 MiB 剪贴板限制');
    return false;
  }
  const b64 = await blobToBase64(png);
  if (!b64) return false;
  setClipPreview(png);
  try {
    const r = await fetch(base + '_bp/clipboard', {
      method: 'POST', credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mime: 'image/png', image_base64: b64 })
    });
    return r.ok;
  } catch {
    return false;
  }
}

async function pullRemoteClipboard(writeLocal) {
  try {
    const r = await fetch(base + '_bp/clipboard', { credentials: 'same-origin', cache: 'no-store' });
    if (!r.ok) return null;
    const d = await r.json();
    if (d.kind === 'image' && d.image_base64) {
      const blob = base64ToBlob(d.image_base64, d.mime || 'image/png');
      setClipPreview(blob);
      const copied = writeLocal ? await copyImageToLocalClipboard(blob) : false;
      return { kind: 'image', blob, copied };
    }
    const text = typeof d.text === 'string' ? d.text : '';
    if (text) {
      setClipPreview(null);
      lastRemoteClip = text;
      clipText.value = text;
      const copied = writeLocal ? await copyToLocalClipboard(text) : false;
      return { kind: 'text', text, copied };
    }
    return null;
  } catch {
    return null;
  }
}

async function sendIMEText(text) {
  if (!text) return;
  try {
    await fetch(base + '_bp/ime', {
      method: 'POST', credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ text })
    });
  } catch {}
}

function extractPastedImage(clipboardData) {
  if (!clipboardData || !clipboardData.items) return null;
  for (const item of clipboardData.items) {
    if (item.type && item.type.startsWith('image/')) {
      const file = item.getAsFile();
      if (file) return file;
    }
  }
  return null;
}

function forwardCanvasKey(type, e) {
  const canvas = screenEl.querySelector('canvas');
  if (!canvas) return;
  const ev = new KeyboardEvent(type, {
    key: e.key, code: e.code, location: e.location,
    ctrlKey: e.ctrlKey, shiftKey: e.shiftKey, altKey: e.altKey, metaKey: e.metaKey,
    repeat: e.repeat, bubbles: true, cancelable: true
  });
  try { Object.defineProperty(ev, 'keyCode', { value: e.keyCode }); } catch {}
  try { Object.defineProperty(ev, 'which', { value: e.which }); } catch {}
  canvas.dispatchEvent(ev);
}

screenEl.addEventListener('pointerdown', e => {
  screenPointerActive = true;
  if (e.button === 2) lastRightClickAt = Date.now();
  if (document.querySelector('.nv-flyout.open')) closeFlyouts();
  if (e.pointerType === 'touch') {
    if (touchKbdOpen && document.activeElement === imeInput) {
      imeInput.blur();
      setTouchKeyboardState(false);
    }
    return;
  }
  focusIME(true);
}, true);
window.addEventListener('pointerup', e => {
  if (!screenPointerActive) return;
  screenPointerActive = false;
  if (e.pointerType !== 'touch') setTimeout(() => focusIME(true), 0);
  if (e.button === 0 && Date.now() - lastRightClickAt < 10000) {
    lastRightClickAt = 0;
    setTimeout(() => pullRemoteClipboard(true), 250);
  }
}, true);
window.addEventListener('pointercancel', () => { screenPointerActive = false; }, true);
window.addEventListener('focus', () => { focusIME(); });
window.addEventListener('blur', () => {
  imeComposing = false;
  imeInput.value = '';
  setTouchKeyboardState(false);
});
imeInput.addEventListener('blur', () => {
  imeComposing = false;
  imeInput.value = '';
  setTouchKeyboardState(false);
});
imeInput.addEventListener('beforeinput', e => {
  if (!rfb || imeComposing || !touchKbdOpen) return;
  if (e.inputType === 'deleteContentBackward') {
    e.preventDefault();
    rfb.sendKey(KeyTable.XK_BackSpace, 'Backspace');
    armTouchSentinel();
    return;
  }
  if (e.inputType === 'insertLineBreak') {
    e.preventDefault();
    rfb.sendKey(KeyTable.XK_Return, 'Return');
    armTouchSentinel();
  }
});

imeInput.addEventListener('compositionstart', () => { imeComposing = true; });
imeInput.addEventListener('compositionend', e => {
  imeComposing = false;
  lastCompEndAt = Date.now();
  const raw = (e && typeof e.data === 'string' && e.data) ? e.data : imeInput.value;
  const text = raw.replace(/\u200B/g, '');
  armTouchSentinel();
  if (text) sendIMEText(text);
});
imeInput.addEventListener('input', () => {
  if (imeComposing) return;
  const raw = imeInput.value;
  if (touchKbdOpen && raw === '') {
    armTouchSentinel();
    if (rfb) rfb.sendKey(KeyTable.XK_BackSpace, 'Backspace');
    return;
  }
  const text = raw.replace(/\u200B/g, '');
  armTouchSentinel();
  if (!text || Date.now() - lastCompEndAt <= 60) return;
  if (text === '\n') {
    if (rfb) rfb.sendKey(KeyTable.XK_Return, 'Return');
    return;
  }
  sendIMEText(text);
});
async function handleRemotePaste(e) {
  e.preventDefault();
  imeInput.value = '';
  const imgFile = extractPastedImage(e.clipboardData);
  if (imgFile) {
    const ok = await pushRemoteImage(imgFile);
    if (ok) {
      sendCtrlChord(KeyTable.XK_v, 'KeyV');
      flashBadge('已粘贴图片到远程');
    }
    return;
  }
  const text = (e.clipboardData && e.clipboardData.getData('text/plain')) || '';
  if (text) await pushRemoteClipboard(text);
  sendCtrlChord(KeyTable.XK_v, 'KeyV');
}
imeInput.addEventListener('paste', handleRemotePaste);
document.addEventListener('paste', e => {
  if (!rfb || e.target === imeInput || isLocalEditable(e.target)) return;
  focusIME();
  handleRemotePaste(e);
});
clipText.addEventListener('paste', async e => {
  const imgFile = extractPastedImage(e.clipboardData);
  if (!imgFile) return;
  e.preventDefault();
  if (await pushRemoteImage(imgFile)) flashBadge('已发送图片到远程剪贴板');
});
function handleRemoteKeyDown(e) {
  if (!rfb) return;
  if (e.isComposing || e.keyCode === 229 || e.key === 'Process') return;
  if (imeComposing) imeComposing = false;
  const low = (e.key || '').toLowerCase();
  if ((e.ctrlKey || e.metaKey) && !e.altKey && low === 'v') return;
  if (e.metaKey && !e.ctrlKey && !e.altKey) {
    const macMap = { c: [KeyTable.XK_c, 'KeyC'], x: [KeyTable.XK_x, 'KeyX'], a: [KeyTable.XK_a, 'KeyA'], z: [KeyTable.XK_z, 'KeyZ'] };
    if (macMap[low]) {
      e.preventDefault();
      sendCtrlChord(macMap[low][0], macMap[low][1]);
      if (low === 'c' || low === 'x') setTimeout(() => pullRemoteClipboard(true), 150);
      return;
    }
  }
  if (!e.ctrlKey && !e.altKey && !e.metaKey && e.key && e.key.length === 1 && e.key.codePointAt(0) > 0x7f) {
    e.preventDefault();
    imeInput.value = '';
    sendIMEText(e.key);
    return;
  }
  e.preventDefault();
  forwardCanvasKey('keydown', e);
  if (e.ctrlKey && !e.altKey && (low === 'c' || low === 'x')) {
    setTimeout(() => pullRemoteClipboard(true), 150);
  }
}
function handleRemoteKeyUp(e) {
  if (!rfb) return;
  if (imeComposing || e.isComposing || e.keyCode === 229 || e.key === 'Process' || Date.now() - lastCompEndAt < 80) return;
  const low = (e.key || '').toLowerCase();
  if ((e.ctrlKey || e.metaKey) && !e.altKey && low === 'v') return;
  e.preventDefault();
  forwardCanvasKey('keyup', e);
}
imeInput.addEventListener('keydown', handleRemoteKeyDown);
imeInput.addEventListener('keyup', handleRemoteKeyUp);
document.addEventListener('keydown', e => {
  if (!rfb || !e.isTrusted || e.target === imeInput) return;
  if (e.target === screenEl.querySelector('canvas') || isLocalEditable(e.target)) return;
  focusIME();
  handleRemoteKeyDown(e);
});
document.addEventListener('keyup', e => {
  if (!rfb || !e.isTrusted || e.target === imeInput) return;
  if (e.target === screenEl.querySelector('canvas') || isLocalEditable(e.target)) return;
  handleRemoteKeyUp(e);
});

function closeFlyouts() {
  document.querySelectorAll('.nv-flyout.open').forEach(el => el.classList.remove('open'));
  document.querySelectorAll('.nv-ico.active').forEach(el => el.classList.remove('active'));
}
handle.addEventListener('click', () => {
  const collapsed = dock.classList.toggle('collapsed');
  handle.textContent = collapsed ? '▶' : '◀';
  if (collapsed) closeFlyouts();
});
document.querySelectorAll('[data-fly]').forEach(btn => {
  btn.addEventListener('click', () => {
    const id = btn.dataset.fly;
    const panel = document.getElementById(id);
    if (!panel) return;
    const wasOpen = panel.classList.contains('open');
    closeFlyouts();
    if (!wasOpen) {
      panel.classList.add('open');
      btn.classList.add('active');
      if (id === 'nv-fly-clip') pullRemoteClipboard(false);
    }
  });
});
document.querySelectorAll('.nv-fx').forEach(btn => btn.addEventListener('click', () => { closeFlyouts(); focusIME(true); }));

function connect() {
  if (reconnectTimer) {
    clearTimeout(reconnectTimer);
    reconnectTimer = null;
  }
  const prev = rfb;
  const prevDisconnected = isDisconnected;
  rfb = null;
  isConnected = false;
  isConnecting = true;
  isDisconnected = false;
  if (prev && !prevDisconnected) {
    try { prev.disconnect(); } catch {}
  }
  const container = document.getElementById('screen');
  container.replaceChildren();
  dot.className = 'nv-dot';
  statusEl.textContent = '连接中';
  badge.style.opacity = '1';
  badge.textContent = '正在连接 noVNC (TigerVNC / Xvnc)…';
  const cur = new RFB(container, proto + location.host + base + 'websockify');
  rfb = cur;
  cur.focusOnClick = false;
  cur.background = '#1e2227';
  cur.clipViewport = false;
  cur.scaleViewport = scaleVP.checked;
  if (isPhoneViewport()) {
    cur._requestRemoteResize = function () {
      clearTimeout(this._resizeTimeout);
      this._resizeTimeout = null;
      if (!this._resizeSession || this._viewOnly || !this._supportsSetDesktopSize || touchKbdOpen) return;
      const { w, h } = computeMobileRemoteSize();
      if (this._fbWidth > 0 && this._fbHeight > 0 && Math.abs(w - this._fbWidth) < 24 && Math.abs(h - this._fbHeight) < 120) return;
      RFB.messages.setDesktopSize(this._sock, w, h, this._screenID, this._screenFlags);
    };
  }
  cur.resizeSession = resizeChk.checked;
  cur.qualityLevel = Number(qualityRange.value);
  cur.compressionLevel = Number(compressRange.value);
  cur.addEventListener('connect', () => {
    if (cur !== rfb) return;
    isConnecting = false;
    isConnected = true;
    reconnectAttempt = 0;
    dot.className = 'nv-dot ok';
    statusEl.textContent = '已连接 (RFB)';
    badge.textContent = '已连接 noVNC (TigerVNC / Xvnc)';
    setTimeout(() => { badge.style.opacity = '0'; }, 1500);
    syncViewportBox();
    scheduleRemoteResize(120);
    focusIME();
  });
  cur.addEventListener('disconnect', e => {
    if (cur !== rfb) return;
    isConnecting = false;
    isConnected = false;
    isDisconnected = true;
    dot.className = 'nv-dot err';
    statusEl.textContent = '已断开';
    badge.style.opacity = '1';
    const delay = Math.min(8000, 1000 * Math.pow(2, Math.min(reconnectAttempt, 3)));
    reconnectAttempt += 1;
    const reason = (e && e.detail && e.detail.clean) ? '连接已关闭' : '连接中断';
    badge.textContent = 'VNC ' + reason + '，' + Math.round(delay / 1000) + ' 秒后自动重连（点击刷新立即重连）';
    reconnectTimer = setTimeout(() => {
      reconnectTimer = null;
      if (!document.hidden && !isConnected && !isConnecting) connect();
    }, delay);
  });
  cur.addEventListener('clipboard', e => {
    if (cur !== rfb) return;
    if (e.detail && typeof e.detail.text === 'string' && e.detail.text !== lastRemoteClip) {
      lastRemoteClip = e.detail.text;
      clipText.value = e.detail.text;
      copyToLocalClipboard(e.detail.text);
    }
  });
}

document.querySelectorAll('[data-key]').forEach(btn => {
  btn.addEventListener('click', () => {
    if (!rfb) return;
    const k = btn.dataset.key;
    if (k === 'cad') { rfb.sendCtrlAltDel(); return; }
    if (k === 'esc') { rfb.sendKey(KeyTable.XK_Escape, 'Escape'); return; }
    if (k === 'tab') { rfb.sendKey(KeyTable.XK_Tab, 'Tab'); return; }
    if (k === 'f5') { rfb.sendKey(KeyTable.XK_F5, 'F5'); return; }
    if (k === 'ctrlc' || k === 'ctrlv') {
      const sym = k === 'ctrlc' ? KeyTable.XK_c : KeyTable.XK_v;
      const code = k === 'ctrlc' ? 'KeyC' : 'KeyV';
      rfb.sendKey(KeyTable.XK_Control_L, 'ControlLeft', true);
      rfb.sendKey(sym, code, true);
      rfb.sendKey(sym, code, false);
      rfb.sendKey(KeyTable.XK_Control_L, 'ControlLeft', false);
    }
  });
});

let resizeSyncTimers = [];
function scheduleRemoteResize(...delays) {
  resizeSyncTimers.forEach(clearTimeout);
  resizeSyncTimers = [];
  if (!rfb || !resizeChk.checked) return;
  delays.forEach(ms => {
    resizeSyncTimers.push(setTimeout(() => {
      if (!rfb || !resizeChk.checked || document.hidden) return;
      if (screenEl.clientWidth < 100 || screenEl.clientHeight < 100) return;
      rfb.resizeSession = false;
      rfb.resizeSession = true;
    }, ms));
  });
}

scaleVP.addEventListener('change', () => { if (rfb) rfb.scaleViewport = scaleVP.checked; });
resizeChk.addEventListener('change', () => {
  if (!rfb) return;
  rfb.resizeSession = resizeChk.checked;
  if (resizeChk.checked) scheduleRemoteResize(60);
});
window.addEventListener('resize', () => scheduleRemoteResize(650));
document.addEventListener('fullscreenchange', () => scheduleRemoteResize(100, 500));
document.addEventListener('webkitfullscreenchange', () => scheduleRemoteResize(100, 500));
qualityRange.addEventListener('input', () => {
  qVal.textContent = qualityRange.value;
  if (rfb) rfb.qualityLevel = Number(qualityRange.value);
});
compressRange.addEventListener('input', () => {
  cVal.textContent = compressRange.value;
  if (rfb) rfb.compressionLevel = Number(compressRange.value);
});
document.getElementById('nv-clip-send').addEventListener('click', async () => {
  if (lastClipBlob && !clipText.value) {
    if (await pushRemoteImage(lastClipBlob)) flashBadge('已发送图片到远程剪贴板');
    return;
  }
  if (!clipText.value) return;
  await pushRemoteClipboard(clipText.value);
  flashBadge('已发送到远程剪贴板');
});
document.getElementById('nv-clip-copy').addEventListener('click', async () => {
  const res = await pullRemoteClipboard(true);
  if (res && res.kind === 'image') {
    flashBadge(res.copied ? '已复制远程图片到本地剪贴板' : '已读取远程图片（请允许剪贴板写入权限）');
    return;
  }
  const text = (res && res.text) || clipText.value;
  if (!text) { flashBadge('远程剪贴板为空'); return; }
  await copyToLocalClipboard(text);
  flashBadge('已复制到本地剪贴板');
});
document.getElementById('nv-fs').addEventListener('click', () => {
  if (!document.fullscreenElement) { document.documentElement.requestFullscreen?.(); return; }
  document.exitFullscreen?.();
});
document.getElementById('nv-reconnect').addEventListener('click', () => {
  reconnectAttempt = 0;
  connect();
});
function reconnectIfNeeded() {
  if (document.hidden || isConnected || isConnecting) return;
  reconnectAttempt = 0;
  connect();
}
document.addEventListener('visibilitychange', () => {
  if (!document.hidden) {
    syncViewportBox();
    reconnectIfNeeded();
    focusIME();
  }
});
window.addEventListener('online', reconnectIfNeeded);
window.addEventListener('pageshow', () => {
  syncViewportBox();
  reconnectIfNeeded();
});

function flashBadge(msg) {
  badge.textContent = msg;
  badge.style.opacity = '1';
  setTimeout(() => { badge.style.opacity = '0'; }, 1800);
}

async function loadScaling() {
  try {
    const r = await fetch(base + '_bp/scaling', { credentials: 'same-origin' });
    if (!r.ok) return;
    const d = await r.json();
    scalingRev = Number(d.revision || 0);
    uiScale.value = String(d.percent || 0);
    uiScale.disabled = Boolean(d.locked);
    uiScale.title = d.locked ? '固定 DPR 指纹模板已锁定系统 UI 缩放' : '调整远程桌面与浏览器内部 DPI 缩放';
  } catch {}
}
uiScale.addEventListener('change', async () => {
  try {
    const percent = Number(uiScale.value);
    const r = await fetch(base + '_bp/scaling', {
      method: 'POST', credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ percent, revision: scalingRev })
    });
    if (r.ok) {
      const d = await r.json();
      scalingRev = Number(d.revision || scalingRev);
      flashBadge(percent === 0 ? '已恢复自动 DPI 缩放' : ('已应用 ' + percent + '% UI 缩放'));
      return;
    }
    await loadScaling();
    flashBadge('当前模板已锁定缩放或版本已更新');
  } catch {}
});
loadScaling();
connect();
</script>
</body>
</html>`

const openboxRC = `<?xml version="1.0" encoding="UTF-8"?>
<openbox_config xmlns="http://openbox.org/3.4/rc">
  <applications>
    <application class="*">
      <decor>no</decor>
      <maximized>yes</maximized>
    </application>
  </applications>
</openbox_config>`

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func resolveBinary(primary, fallback string) string {
	if path, err := exec.LookPath(primary); err == nil {
		return path
	}
	if path, err := exec.LookPath(fallback); err == nil {
		return path
	}
	return primary
}

func run() error {
	display := os.Getenv("DISPLAY")
	if display == "" {
		display = ":99"
	}
	viewSock := os.Getenv("DISPLAY_SOCKET")
	if viewSock == "" {
		viewSock = os.Getenv("SELKIES_VIEW_SOCKET")
	}
	if viewSock == "" {
		return errors.New("DISPLAY_SOCKET is required")
	}
	geometry := parseGeometry(os.Args[1:])
	runDir := filepath.Dir(viewSock)
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		return err
	}
	vncSock := filepath.Join(runDir, "vnc.sock")
	_ = os.Remove(vncSock)
	_ = os.Remove(viewSock)
	rcPath := filepath.Join(runDir, "openbox-rc.xml")
	if err := os.WriteFile(rcPath, []byte(openboxRC), 0o600); err != nil {
		return err
	}
	xvnc := exec.Command(resolveBinary("Xvnc", "Xtigervnc"), xvncArgs(display, vncSock, geometry)...)
	xvnc.Stdout = os.Stderr
	xvnc.Stderr = os.Stderr
	if err := xvnc.Start(); err != nil {
		return err
	}
	defer stopProcess(xvnc)
	if err := waitSocket(vncSock, 5*time.Second); err != nil {
		return err
	}
	xsettingsPath := filepath.Join(runDir, ".xsettingsd")
	if err := writeXsettings(xsettingsPath, 98304, 1); err != nil {
		return err
	}
	xsettings := exec.Command("xsettingsd", "-c", xsettingsPath)
	xsettings.Env = append(os.Environ(), "DISPLAY="+display)
	if err := xsettings.Start(); err != nil && !errors.Is(err, exec.ErrNotFound) {
		return err
	}
	defer stopProcess(xsettings)
	wm := exec.Command("openbox", "--config-file", rcPath)
	wm.Env = append(os.Environ(), "DISPLAY="+display)
	_ = wm.Start()
	defer stopProcess(wm)
	clipBridge := exec.Command(resolveBinary("vncconfig", "tigervncconfig"), "-nowin")
	clipBridge.Env = append(os.Environ(), "DISPLAY="+display, "LANG=C.UTF-8")
	if err := clipBridge.Start(); err != nil && !errors.Is(err, exec.ErrNotFound) {
		return err
	}
	defer stopProcess(clipBridge)

	novncDir := os.Getenv("BP_NOVNC_DIR")
	if novncDir == "" {
		novncDir = "/usr/share/novnc"
	}
	fileServer := http.FileServer(http.Dir(novncDir))
	var imeMu sync.Mutex
	mux := http.NewServeMux()
	mux.HandleFunc("/_internal/scaling", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var request struct {
			Percent int `json:"percent"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&request) != nil {
			http.Error(w, "invalid scaling payload", http.StatusBadRequest)
			return
		}
		if request.Percent != 0 && (request.Percent < 100 || request.Percent > 300 || request.Percent%25 != 0) {
			http.Error(w, "invalid scaling value", http.StatusBadRequest)
			return
		}
		dpi, err := applyX11Scaling(display, xsettingsPath, xsettings, request.Percent)
		if err != nil {
			http.Error(w, "display scaling failed", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(struct {
			Percent int `json:"percent"`
			DPI     int `json:"dpi"`
		}{Percent: request.Percent, DPI: dpi})
	})
	mux.HandleFunc("/_internal/ime", func(w http.ResponseWriter, r *http.Request) {
		handleInternalIME(w, r, display, &imeMu)
	})
	mux.HandleFunc("/_internal/clipboard", func(w http.ResponseWriter, r *http.Request) {
		handleInternalClipboard(w, r, display)
	})
	mux.HandleFunc("/websockify", func(w http.ResponseWriter, r *http.Request) {
		serveWS(w, r, vncSock)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" || r.URL.Path == "/index.html" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			_, _ = io.WriteString(w, viewerHTML)
			return
		}
		fileServer.ServeHTTP(w, r)
	})
	listener, err := net.Listen("unix", viewSock)
	if err != nil {
		return err
	}
	defer os.Remove(viewSock)
	_ = os.Chmod(viewSock, 0o600)
	server := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	serveErr := make(chan error, 1)
	go func() { serveErr <- server.Serve(listener) }()
	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = server.Shutdown(shutCtx)
		return nil
	case err := <-serveErr:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

func xvncArgs(display, vncSock, geometry string) []string {
	return []string{display, "-rfbport", "-1", "-rfbunixpath", vncSock, "-SecurityTypes", "None",
		"-geometry", geometry, "-depth", "24", "-AlwaysShared", "-AcceptSetDesktopSize=1", "-nolisten", "tcp"}
}

func handleInternalIME(w http.ResponseWriter, r *http.Request, display string, mu *sync.Mutex) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Text string `json:"text"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req) != nil || req.Text == "" || len(req.Text) > 4096 {
		http.Error(w, "invalid ime payload", http.StatusBadRequest)
		return
	}
	mu.Lock()
	defer mu.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "xdotool", "type", "--clearmodifiers", "--delay", "12", "--", req.Text)
	cmd.Env = append(os.Environ(), "DISPLAY="+display, "LANG=C.UTF-8")
	if err := cmd.Run(); err != nil {
		http.Error(w, "ime input failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, `{"ok":true}`)
}

const maxClipboardImageBytes = 10 << 20

func handleInternalClipboard(w http.ResponseWriter, r *http.Request, display string) {
	if r.Method == http.MethodGet {
		if pngBytes := readX11ClipboardPNG(r.Context(), display); len(pngBytes) > 0 {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(struct {
				Kind        string `json:"kind"`
				MIME        string `json:"mime"`
				ImageBase64 string `json:"image_base64"`
			}{Kind: "image", MIME: "image/png", ImageBase64: base64.StdEncoding.EncodeToString(pngBytes)})
			return
		}
		text := readX11Clipboard(r.Context(), display)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(struct {
			Kind string `json:"kind"`
			Text string `json:"text"`
		}{Kind: "text", Text: text})
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Text        string `json:"text"`
		MIME        string `json:"mime"`
		ImageBase64 string `json:"image_base64"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<20)).Decode(&req) != nil {
		http.Error(w, "invalid clipboard payload", http.StatusBadRequest)
		return
	}
	if req.ImageBase64 != "" {
		raw, err := base64.StdEncoding.DecodeString(req.ImageBase64)
		if err != nil || len(raw) == 0 || len(raw) > maxClipboardImageBytes {
			http.Error(w, "invalid clipboard image", http.StatusBadRequest)
			return
		}
		mime := req.MIME
		if mime != "image/png" {
			mime = "image/png"
		}
		if err := writeX11ClipboardBytes(r.Context(), display, mime, raw); err != nil {
			http.Error(w, "clipboard image write failed", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
		return
	}
	if err := writeX11Clipboard(r.Context(), display, req.Text); err != nil {
		http.Error(w, "clipboard write failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, `{"ok":true}`)
}

func readX11ClipboardPNG(ctx context.Context, display string) []byte {
	readCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	targets := exec.CommandContext(readCtx, "xclip", "-selection", "clipboard", "-t", "TARGETS", "-o")
	targets.Env = append(os.Environ(), "DISPLAY="+display, "LANG=C.UTF-8")
	out, err := targets.Output()
	if err != nil {
		return nil
	}
	hasPNG := false
	for _, line := range strings.Split(string(out), "\n") {
		if strings.TrimSpace(line) == "image/png" {
			hasPNG = true
			break
		}
	}
	if !hasPNG {
		return nil
	}
	cmd := exec.CommandContext(readCtx, "xclip", "-selection", "clipboard", "-t", "image/png", "-o")
	cmd.Env = append(os.Environ(), "DISPLAY="+display, "LANG=C.UTF-8")
	data, err := cmd.Output()
	if err != nil || len(data) == 0 || len(data) > maxClipboardImageBytes {
		return nil
	}
	return data
}

func readX11Clipboard(ctx context.Context, display string) string {
	readCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(readCtx, "xclip", "-selection", "clipboard", "-t", "UTF8_STRING", "-o")
	cmd.Env = append(os.Environ(), "DISPLAY="+display, "LANG=C.UTF-8")
	out, err := cmd.Output()
	if err == nil && len(out) > 0 {
		return string(out)
	}
	fallback := exec.CommandContext(readCtx, "xclip", "-selection", "clipboard", "-o")
	fallback.Env = append(os.Environ(), "DISPLAY="+display, "LANG=C.UTF-8")
	out, err = fallback.Output()
	if err != nil {
		return ""
	}
	return string(out)
}

func writeX11ClipboardBytes(ctx context.Context, display, mime string, data []byte) error {
	writeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	devNull, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer devNull.Close()
	cmd := exec.CommandContext(writeCtx, "xclip", "-selection", "clipboard", "-t", mime, "-i")
	cmd.Env = append(os.Environ(), "DISPLAY="+display, "LANG=C.UTF-8")
	cmd.Stdin = bytes.NewReader(data)
	cmd.Stdout = devNull
	cmd.Stderr = devNull
	return cmd.Run()
}

func writeX11Clipboard(ctx context.Context, display, text string) error {
	writeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	devNull, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer devNull.Close()
	for _, selection := range []string{"clipboard", "primary"} {
		cmd := exec.CommandContext(writeCtx, "xclip", "-selection", selection, "-i")
		cmd.Env = append(os.Environ(), "DISPLAY="+display, "LANG=C.UTF-8")
		cmd.Stdin = strings.NewReader(text)
		cmd.Stdout = devNull
		cmd.Stderr = devNull
		if runErr := cmd.Run(); runErr != nil && selection == "clipboard" {
			return runErr
		}
	}
	return nil
}

func applyX11Scaling(display, xsettingsPath string, xsettings *exec.Cmd, percent int) (int, error) {
	dpi := 96
	if percent != 0 {
		dpi = (96*percent + 50) / 100
	}
	if err := writeXsettings(xsettingsPath, dpi*1024, 1); err != nil {
		return 0, err
	}
	xrdb := exec.Command("xrdb", "-merge")
	xrdb.Env = append(os.Environ(), "DISPLAY="+display)
	xrdb.Stdin = strings.NewReader(fmt.Sprintf("Xft.dpi: %d\n", dpi))
	_ = xrdb.Run()
	if xsettings != nil && xsettings.Process != nil {
		_ = xsettings.Process.Signal(syscall.SIGHUP)
	}
	return dpi, nil
}

func writeXsettings(path string, dpi, scaleFactor int) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".xsettingsd-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if err := file.Chmod(0o600); err != nil {
		file.Close()
		return err
	}
	if _, err := fmt.Fprintf(file, "Xft/DPI %d\nGdk/WindowScalingFactor %d\n", dpi, scaleFactor); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
}

func parseGeometry(args []string) string {
	width := "1920"
	height := "1080"
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if strings.HasPrefix(arg, "--width=") {
			width = strings.TrimPrefix(arg, "--width=")
		}
		if strings.HasPrefix(arg, "--height=") {
			height = strings.TrimPrefix(arg, "--height=")
		}
		if arg == "-geometry" && i+1 < len(args) {
			return args[i+1]
		}
	}
	return width + "x" + height
}

func waitSocket(path string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); err == nil {
			return nil
		}
		time.Sleep(40 * time.Millisecond)
	}
	return fmt.Errorf("timed out waiting for VNC socket %s", path)
}

func stopProcess(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Signal(syscall.SIGTERM)
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		_ = cmd.Process.Kill()
	}
}

func serveWS(w http.ResponseWriter, r *http.Request, vncSock string) {
	key := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	if key == "" {
		http.Error(w, "missing websocket key", http.StatusBadRequest)
		return
	}
	vncConn, err := net.DialTimeout("unix", vncSock, 3*time.Second)
	if err != nil {
		http.Error(w, "vnc backend unavailable", http.StatusBadGateway)
		return
	}
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		vncConn.Close()
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	wsConn, rw, err := hijacker.Hijack()
	if err != nil {
		vncConn.Close()
		return
	}
	_ = wsConn.SetDeadline(time.Time{})
	defer wsConn.Close()
	defer vncConn.Close()
	sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	accept := base64.StdEncoding.EncodeToString(sum[:])
	protoHeader := ""
	if strings.Contains(r.Header.Get("Sec-WebSocket-Protocol"), "binary") {
		protoHeader = "Sec-WebSocket-Protocol: binary\r\n"
	}
	_, _ = fmt.Fprintf(rw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n%s\r\n", accept, protoHeader)
	if err := rw.Flush(); err != nil {
		return
	}
	writer := &wsWriter{conn: wsConn}
	done := make(chan error, 2)
	go func() {
		done <- pumpClientToVNC(rw.Reader, writer, vncConn)
	}()
	go func() {
		done <- pumpVNCToClient(vncConn, writer)
	}()
	stopPing := make(chan struct{})
	pingDone := make(chan error, 1)
	go func() {
		ticker := time.NewTicker(wsPingInterval)
		defer ticker.Stop()
		for {
			select {
			case <-stopPing:
				pingDone <- nil
				return
			case <-ticker.C:
				if err := writer.writeFrame(0x89, nil); err != nil {
					wsConn.Close()
					vncConn.Close()
					pingDone <- err
					return
				}
			}
		}
	}()
	firstErr := <-done
	close(stopPing)
	wsConn.Close()
	vncConn.Close()
	secondErr := <-done
	pingErr := <-pingDone
	for _, pumpErr := range []error{firstErr, secondErr, pingErr} {
		if pumpErr == nil || errors.Is(pumpErr, io.EOF) || errors.Is(pumpErr, net.ErrClosed) {
			continue
		}
		fmt.Fprintf(os.Stderr, "bp-display websocket: %v\n", pumpErr)
	}
}

var (
	wsPingInterval = 15 * time.Second
	wsWriteTimeout = 45 * time.Second
)

type wsWriter struct {
	mu   sync.Mutex
	conn net.Conn
}

func (w *wsWriter) writeFrame(firstByte byte, payload []byte) error {
	length := uint64(len(payload))
	headerLength := 2
	switch {
	case length < 126:
	case length <= 65535:
		headerLength = 4
	default:
		headerLength = 10
	}
	frame := make([]byte, headerLength+len(payload))
	frame[0] = firstByte
	switch {
	case length < 126:
		frame[1] = byte(length)
	case length <= 65535:
		frame[1] = 126
		binary.BigEndian.PutUint16(frame[2:4], uint16(length))
	default:
		frame[1] = 127
		binary.BigEndian.PutUint64(frame[2:10], length)
	}
	copy(frame[headerLength:], payload)
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.conn.SetWriteDeadline(time.Now().Add(wsWriteTimeout)); err != nil {
		return err
	}
	n, err := w.conn.Write(frame)
	_ = w.conn.SetWriteDeadline(time.Time{})
	if err != nil {
		return err
	}
	if n != len(frame) {
		return io.ErrShortWrite
	}
	return nil
}

func pumpClientToVNC(reader *bufio.Reader, writer *wsWriter, vncConn net.Conn) error {
	var hdr [2]byte
	for {
		if _, err := io.ReadFull(reader, hdr[:]); err != nil {
			return err
		}
		opcode := hdr[0] & 0x0f
		masked := (hdr[1] & 0x80) != 0
		length := uint64(hdr[1] & 0x7f)
		switch length {
		case 126:
			var ext [2]byte
			if _, err := io.ReadFull(reader, ext[:]); err != nil {
				return err
			}
			length = uint64(binary.BigEndian.Uint16(ext[:]))
		case 127:
			var ext [8]byte
			if _, err := io.ReadFull(reader, ext[:]); err != nil {
				return err
			}
			length = binary.BigEndian.Uint64(ext[:])
		}
		if length > 16<<20 {
			return fmt.Errorf("websocket frame exceeds limit")
		}
		var mask [4]byte
		if masked {
			if _, err := io.ReadFull(reader, mask[:]); err != nil {
				return err
			}
		}
		payload := make([]byte, length)
		if _, err := io.ReadFull(reader, payload); err != nil {
			return err
		}
		if masked {
			for i := range payload {
				payload[i] ^= mask[i&3]
			}
		}
		if opcode == 8 {
			return writer.writeFrame(0x88, nil)
		}
		if opcode == 9 {
			if err := writer.writeFrame(0x8A, payload); err != nil {
				return err
			}
			continue
		}
		if opcode == 10 {
			continue
		}
		if opcode == 0 || opcode == 1 || opcode == 2 {
			if _, err := vncConn.Write(payload); err != nil {
				return err
			}
		}
	}
}

func pumpVNCToClient(vncConn net.Conn, writer *wsWriter) error {
	buf := make([]byte, 32768)
	for {
		n, err := vncConn.Read(buf)
		if n > 0 {
			if writeErr := writer.writeFrame(0x82, buf[:n]); writeErr != nil {
				return writeErr
			}
		}
		if err != nil {
			return err
		}
	}
}
