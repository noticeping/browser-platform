'use strict';
(() => {
  if (window.__bpMobileAssistInstalled) return;
  window.__bpMobileAssistInstalled = true;

  const isCoarse = !!(window.matchMedia && window.matchMedia('(pointer: coarse)').matches);
  const shortEdge = Math.min(window.screen ? window.screen.width : window.innerWidth, window.screen ? window.screen.height : window.innerHeight);
  const isPhone = isCoarse && shortEdge > 0 && shortEdge <= 900;
  const isVNCPage = !!document.getElementById('nv-dock');

  // On mobile phones opening a Selkies stream for the first time, default UI scaling to 100% (96 DPI)
  // and enable local viewport scaling for manual/fixed resolutions without affecting desktop 200% preferences.
  if (isPhone && !isVNCPage) {
    try {
      const prefix = (window.location.origin + window.location.pathname).replace(/[^a-zA-Z0-9._-]/g, '_');
      const dpiKey = prefix + '_scaling_dpi';
      if (window.localStorage.getItem(dpiKey) === null) {
        window.localStorage.setItem(dpiKey, '96');
      }
      const scaleKey = prefix + '_scaleLocallyManual';
      if (window.localStorage.getItem(scaleKey) === null) {
        window.localStorage.setItem(scaleKey, 'true');
      }
    } catch {}
  }

  if (!isCoarse || isVNCPage) return;

  // Dedicated mobile IME bridge input marked with `allow-native-input` so Selkies' window-capture
  // _handleKeyDown does NOT call preventDefault() on keyCode 229 / composing events (which broke
  // mobile letters and Chinese IME while letting digits pass).
  const SENTINEL = '\u200B';
  const XK_BACKSPACE = 65288;
  const XK_RETURN = 65293;
  const KEYBOARD_BTN_SELECTOR = '[data-virtual-keyboard-button], .virtual-keyboard-button, button[aria-label*="虚拟键盘"], button[aria-label*="Virtual Keyboard"], button[aria-label*="键盘"]';

  let bpIme = null;
  let composing = false;
  let lastCompText = '';
  let lastCompAt = 0;
  let lastSpecialKey = 0;
  let lastSpecialAt = 0;

  function sendRaw(msg) {
    const input = window.webrtcInput;
    if (!input || typeof input.send !== 'function') return false;
    try {
      input.send(msg);
      return true;
    } catch {
      return false;
    }
  }

  function sendKeyTap(keysym) {
    const now = Date.now();
    if (lastSpecialKey === keysym && now - lastSpecialAt < 45) return;
    lastSpecialKey = keysym;
    lastSpecialAt = now;
    sendRaw('kd,' + keysym);
    sendRaw('ku,' + keysym);
  }

  function sendCommitText(text) {
    if (!text) return;
    const lines = text.replace(/\r\n/g, '\n').replace(/\r/g, '\n').split('\n');
    for (let i = 0; i < lines.length; i++) {
      if (lines[i]) sendRaw('co,end,' + lines[i]);
      if (i + 1 < lines.length) {
        lastSpecialKey = 0;
        sendKeyTap(XK_RETURN);
      }
    }
  }

  function armSentinel() {
    if (!bpIme) return;
    bpIme.value = SENTINEL;
    try { bpIme.setSelectionRange(1, 1); } catch {}
  }

  function ensureMobileIME() {
    if (bpIme && bpIme.isConnected) return bpIme;
    bpIme = document.createElement('textarea');
    bpIme.id = 'bp-selkies-ime';
    bpIme.className = 'allow-native-input';
    bpIme.setAttribute('autocomplete', 'off');
    bpIme.setAttribute('autocorrect', 'off');
    bpIme.setAttribute('autocapitalize', 'off');
    bpIme.setAttribute('spellcheck', 'false');
    bpIme.setAttribute('inputmode', 'text');
    bpIme.setAttribute('enterkeyhint', 'send');
    bpIme.setAttribute('aria-label', '移动端输入法桥接');
    Object.assign(bpIme.style, {
      position: 'fixed',
      left: '0px',
      top: '0px',
      width: '1px',
      height: '1px',
      opacity: '0.01',
      fontSize: '16px',
      border: '0',
      padding: '0',
      margin: '0',
      resize: 'none',
      background: 'transparent',
      color: 'transparent',
      caretColor: 'transparent',
      pointerEvents: 'none',
      zIndex: '2049',
    });

    bpIme.addEventListener('compositionstart', () => {
      composing = true;
    });

    bpIme.addEventListener('compositionend', e => {
      composing = false;
      const raw = (e && typeof e.data === 'string' && e.data) ? e.data : bpIme.value;
      const text = raw.replace(/\u200B/g, '');
      armSentinel();
      if (text) {
        lastCompText = text;
        lastCompAt = Date.now();
        sendCommitText(text);
      }
    });

    bpIme.addEventListener('keydown', e => {
      if (composing || e.isComposing || e.keyCode === 229) return;
      if (e.key === 'Backspace' || e.keyCode === 8) {
        e.preventDefault();
        sendKeyTap(XK_BACKSPACE);
        armSentinel();
        return;
      }
      if (e.key === 'Enter' || e.keyCode === 13) {
        e.preventDefault();
        sendKeyTap(XK_RETURN);
        armSentinel();
      }
    });

    bpIme.addEventListener('beforeinput', e => {
      if (composing) return;
      if (e.inputType === 'deleteContentBackward') {
        e.preventDefault();
        sendKeyTap(XK_BACKSPACE);
        armSentinel();
        return;
      }
      if (e.inputType === 'insertLineBreak' || e.inputType === 'insertParagraph') {
        e.preventDefault();
        sendKeyTap(XK_RETURN);
        armSentinel();
      }
    });

    bpIme.addEventListener('input', () => {
      if (composing) return;
      const raw = bpIme.value;
      if (raw === '') {
        armSentinel();
        sendKeyTap(XK_BACKSPACE);
        return;
      }
      const text = raw.replace(/\u200B/g, '');
      armSentinel();
      if (!text) return;
      if (text === lastCompText && Date.now() - lastCompAt < 80) return;
      sendCommitText(text);
    });

    bpIme.addEventListener('paste', e => {
      e.preventDefault();
      const text = (e.clipboardData && e.clipboardData.getData('text/plain')) || '';
      armSentinel();
      if (text) sendCommitText(text);
    });

    bpIme.addEventListener('blur', () => {
      composing = false;
      bpIme.value = '';
    });

    document.body.appendChild(bpIme);
    return bpIme;
  }

  function toggleMobileKeyboard() {
    const el = ensureMobileIME();
    if (document.activeElement === el) {
      el.blur();
      return;
    }
    composing = false;
    armSentinel();
    try { el.focus({ preventScroll: true }); } catch {}
    const vk = typeof navigator !== 'undefined' ? navigator.virtualKeyboard : null;
    if (vk && typeof vk.show === 'function') {
      try { vk.show(); } catch {}
    }
  }

  // Make Selkies' floating virtual-keyboard button draggable and persist its position.
  const FLOAT_KBD_SELECTOR = '[data-virtual-keyboard-button], .virtual-keyboard-button';
  let floatPos = { right: 16, bottom: 16 };
  let floatDrag = null;
  let floatMoved = false;
  let floatSuppressClickUntil = 0;
  try {
    const saved = JSON.parse(window.localStorage.getItem('bp_kbd_fab_pos') || 'null');
    if (saved && Number.isFinite(saved.right) && Number.isFinite(saved.bottom)) {
      floatPos = { right: saved.right, bottom: saved.bottom };
    }
  } catch {}

  function applySelkiesFloatPos(btn) {
    if (!btn) return;
    const w = btn.offsetWidth || 40;
    const h = btn.offsetHeight || 40;
    const maxR = Math.max(8, (window.innerWidth || 360) - w - 8);
    const maxB = Math.max(8, (window.innerHeight || 640) - h - 8);
    floatPos.right = Math.max(8, Math.min(maxR, Math.round(floatPos.right)));
    floatPos.bottom = Math.max(8, Math.min(maxB, Math.round(floatPos.bottom)));
    btn.style.touchAction = 'none';
    btn.style.userSelect = 'none';
    btn.style.right = floatPos.right + 'px';
    btn.style.bottom = floatPos.bottom + 'px';
  }

  function syncSelkiesFloatButton(force) {
    const btn = document.querySelector(FLOAT_KBD_SELECTOR);
    if (!btn) return;
    if (!force && btn.dataset.bpKbdPos === '1') return;
    btn.dataset.bpKbdPos = '1';
    applySelkiesFloatPos(btn);
  }

  document.addEventListener('pointerdown', event => {
    const btn = event.target && event.target.closest ? event.target.closest(FLOAT_KBD_SELECTOR) : null;
    if (!btn) return;
    if (event.button !== undefined && event.button !== 0) return;
    applySelkiesFloatPos(btn);
    floatDrag = { btn, id: event.pointerId, x: event.clientX, y: event.clientY, right: floatPos.right, bottom: floatPos.bottom };
    floatMoved = false;
    try { btn.setPointerCapture(event.pointerId); } catch {}
  }, true);

  document.addEventListener('pointermove', event => {
    if (!floatDrag || event.pointerId !== floatDrag.id) return;
    const dx = event.clientX - floatDrag.x;
    const dy = event.clientY - floatDrag.y;
    if (!floatMoved && Math.hypot(dx, dy) < 6) return;
    floatMoved = true;
    floatPos.right = floatDrag.right - dx;
    floatPos.bottom = floatDrag.bottom - dy;
    applySelkiesFloatPos(floatDrag.btn);
  }, true);

  const finishFloatDrag = event => {
    if (!floatDrag || event.pointerId !== floatDrag.id) return;
    if (floatMoved) {
      floatSuppressClickUntil = Date.now() + 350;
      try { window.localStorage.setItem('bp_kbd_fab_pos', JSON.stringify(floatPos)); } catch {}
    }
    try { floatDrag.btn.releasePointerCapture(event.pointerId); } catch {}
    floatDrag = null;
  };
  document.addEventListener('pointerup', finishFloatDrag, true);
  document.addEventListener('pointercancel', finishFloatDrag, true);
  window.addEventListener('resize', () => syncSelkiesFloatButton(true));
  window.addEventListener('orientationchange', () => setTimeout(() => syncSelkiesFloatButton(true), 160));
  if (typeof MutationObserver === 'function') {
    const obs = new MutationObserver(() => syncSelkiesFloatButton(false));
    if (document.body) {
      obs.observe(document.body, { childList: true, subtree: true });
    } else {
      document.addEventListener('DOMContentLoaded', () => {
        syncSelkiesFloatButton(true);
        obs.observe(document.body, { childList: true, subtree: true });
      }, { once: true });
    }
  }

  // Intercept Selkies' keyboard button before its React onClick dispatches async postMessage('showVirtualKeyboard'),
  // keeping focus synchronously on our allow-native-input bridge inside the user tap gesture.
  document.addEventListener('click', event => {
    const target = event.target && event.target.closest ? event.target.closest(KEYBOARD_BTN_SELECTOR) : null;
    if (!target) return;
    event.preventDefault();
    event.stopImmediatePropagation();
    if (Date.now() < floatSuppressClickUntil) return;
    toggleMobileKeyboard();
  }, true);

  document.addEventListener('touchstart', event => {
    if (!bpIme || document.activeElement !== bpIme) return;
    const target = event.target;
    if (target && target.closest && target.closest(KEYBOARD_BTN_SELECTOR)) return;
    if (target && target.closest && target.closest('#bp-cred-host, #bp-collab-host, [data-soft-keys]')) return;
    bpIme.blur();
  }, { capture: true, passive: true });
})();
