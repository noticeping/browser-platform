'use strict';
(() => {
  // 0. Desktop Sidebar Collapse Persistence & Keyboard Support
  const sidebarToggle = document.getElementById('sidebar-toggle');
  if (sidebarToggle) {
    const mobileMQ = matchMedia('(max-width: 960px)');
    const restoreDesktop = () => {
      if (!mobileMQ.matches) {
        try {
          sidebarToggle.checked = localStorage.getItem('bp_sidebar_collapsed') === '1';
        } catch {}
      } else {
        sidebarToggle.checked = false;
      }
    };
    sidebarToggle.addEventListener('change', () => {
      if (!mobileMQ.matches) {
        try {
          localStorage.setItem('bp_sidebar_collapsed', sidebarToggle.checked ? '1' : '0');
        } catch {}
      }
    });
    document.querySelectorAll('.sidebar-toggle-btn, .sidebar-collapse-btn').forEach(btn => {
      btn.addEventListener('keydown', e => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          sidebarToggle.checked = !sidebarToggle.checked;
          sidebarToggle.dispatchEvent(new Event('change'));
        }
      });
    });
    mobileMQ.addEventListener('change', restoreDesktop);
    restoreDesktop();
  }

  // 1. Top-Layer Popover Row Menus ([data-row-menu]) + Modal Dialog Triggers
  let activeRowMenu = null;
  const closeRowMenu = () => {
    if (!activeRowMenu) return;
    const { trigger, menu } = activeRowMenu;
    activeRowMenu = null;
    if (typeof menu.hidePopover === 'function' && menu.matches(':popover-open')) menu.hidePopover();
    menu.classList.remove('is-open');
    trigger.setAttribute('aria-expanded', 'false');
  };

  document.addEventListener('click', event => {
    const menuTrigger = event.target?.closest?.('[data-row-menu]');
    if (menuTrigger) {
      event.preventDefault();
      event.stopPropagation();
      const menu = document.getElementById(menuTrigger.dataset.rowMenu || '');
      if (!menu) return;
      const same = activeRowMenu?.menu === menu;
      closeRowMenu();
      if (same) return;
      const native = typeof menu.showPopover === 'function';
      if (native) menu.showPopover();
      if (!native) menu.classList.add('is-open');
      const anchor = menuTrigger.getBoundingClientRect();
      const box = menu.getBoundingClientRect();
      const left = Math.max(12, Math.min(anchor.right - box.width, innerWidth - box.width - 12));
      const below = anchor.bottom + 6;
      const top = below + box.height <= innerHeight - 12 ? below : anchor.top - box.height - 6;
      menu.style.left = `${left}px`;
      menu.style.top = `${Math.max(12, Math.min(top, innerHeight - box.height - 12))}px`;
      menuTrigger.setAttribute('aria-expanded', 'true');
      activeRowMenu = { trigger: menuTrigger, menu };
      return;
    }

    document.querySelectorAll('details.row-menu[open]').forEach(menu => {
      if (!menu.contains(event.target)) menu.open = false;
    });

    const opener = event.target?.closest?.('[data-modal-open]');
    if (opener) {
      closeRowMenu();
      const dialog = document.getElementById(opener.dataset.modalOpen);
      if (dialog && typeof dialog.showModal === 'function') {
        event.preventDefault();
        const tabBar = dialog.querySelector('[data-modal-tabs]');
        if (tabBar) {
          const targetTab = opener.dataset.modalOpenTab || tabBar.querySelector('[data-modal-tab]')?.dataset.modalTab || 'basic';
          tabBar.querySelector(`[data-modal-tab="${targetTab}"]`)?.click();
        }
        dialog.showModal();
        const focusRoot = dialog.querySelector('[data-modal-tab-panel]:not([hidden])') || dialog;
        focusRoot.querySelector('input:not([type="hidden"]), select, textarea')?.focus();
      }
      return;
    }

    if (event.target?.closest?.('.row-menu-item')) {
      closeRowMenu();
      return;
    }
    if (activeRowMenu && !event.target?.closest?.('.row-menu-popover')) closeRowMenu();

    const closer = event.target?.closest?.('[data-modal-close]');
    if (closer) {
      const dialog = closer.closest('dialog');
      if (dialog) {
        event.preventDefault();
        dialog.close();
      }
    }
  });

  document.addEventListener('keydown', event => {
    if (event.key === 'Escape') {
      closeRowMenu();
      document.querySelectorAll('details.row-menu[open]').forEach(menu => { menu.open = false; });
    }
  });
  document.addEventListener('scroll', closeRowMenu, true);
  addEventListener('resize', closeRowMenu);

  // 1b. Node Contact Floating Popovers ([data-node-contact])
  document.querySelectorAll('[data-node-contact]').forEach(trigger => {
    const detail = document.getElementById(trigger.getAttribute('popovertarget') || '');
    if (!detail) return;
    const native = typeof detail.showPopover === 'function';
    let pinned = false;
    let timer = null;
    const isOpen = () => (native ? detail.matches(':popover-open') : detail.classList.contains('is-open'));
    const position = () => {
      const anchor = trigger.getBoundingClientRect();
      const box = detail.getBoundingClientRect();
      const left = Math.max(12, Math.min(anchor.left, innerWidth - box.width - 12));
      const below = anchor.bottom + 6;
      const top = below + box.height <= innerHeight - 12 ? below : anchor.top - box.height - 6;
      detail.style.left = `${left}px`;
      detail.style.top = `${Math.max(12, Math.min(top, innerHeight - box.height - 12))}px`;
    };
    const show = pin => {
      clearTimeout(timer);
      if (pin) pinned = true;
      if (!isOpen()) {
        if (native) detail.showPopover();
        if (!native) detail.classList.add('is-open');
      }
      position();
    };
    const hide = () => {
      clearTimeout(timer);
      pinned = false;
      if (!isOpen()) return;
      if (native) detail.hidePopover();
      if (!native) detail.classList.remove('is-open');
    };
    const scheduleHide = () => {
      if (pinned) return;
      clearTimeout(timer);
      timer = setTimeout(() => {
        if (!pinned && !detail.matches(':hover') && !trigger.matches(':hover')) hide();
      }, 200);
    };
    trigger.removeAttribute('popovertarget');
    trigger.addEventListener('pointerenter', e => { if (e.pointerType !== 'touch') show(false); });
    trigger.addEventListener('pointerleave', scheduleHide);
    trigger.addEventListener('click', e => { e.stopPropagation(); if (isOpen() && pinned) { hide(); return; } show(true); });
    detail.addEventListener('pointerenter', () => clearTimeout(timer));
    detail.addEventListener('pointerleave', scheduleHide);
    document.addEventListener('click', e => { if (isOpen() && !detail.contains(e.target) && !trigger.contains(e.target)) hide(); });
    document.addEventListener('scroll', () => { if (isOpen()) hide(); }, true);
  });

  // 1c. Transitional Auto-Refresh ([data-auto-refresh])
  const refreshTarget = document.querySelector('[data-auto-refresh]');
  if (refreshTarget) {
    const intervalMs = Math.max(2000, parseInt(refreshTarget.dataset.autoRefresh || '3000', 10) || 3000);
    setInterval(() => {
      if (document.hidden || activeRowMenu || document.querySelector('dialog[open]')) return;
      const activeTag = document.activeElement?.tagName;
      if (activeTag === 'INPUT' || activeTag === 'TEXTAREA' || activeTag === 'SELECT') return;
      location.reload();
    }, intervalMs);
  }

  // 2. Section Tabs ([data-tab-group] + [data-tab-target], supports ?tab=<name> & data-tab-param)
  const queryParams = new URLSearchParams(location.search);
  document.querySelectorAll('[data-tab-group]').forEach(bar => {
    const group = bar.dataset.tabGroup;
    const paramName = bar.dataset.tabParam || 'tab';
    const queryTab = queryParams.get(paramName);
    const buttons = [...bar.querySelectorAll('[data-tab-target]')];
    const panes = [...document.querySelectorAll(`[data-tab-pane="${group}"]`)];
    const activate = targetName => {
      buttons.forEach(btn => {
        const active = btn.dataset.tabTarget === targetName;
        btn.classList.toggle('active', active);
        btn.setAttribute('aria-selected', String(active));
        if (active && typeof btn.scrollIntoView === 'function' && window.innerWidth <= 760) {
          btn.scrollIntoView({ behavior: 'smooth', inline: 'center', block: 'nearest' });
        }
      });
      panes.forEach(pane => {
        pane.hidden = pane.dataset.paneName !== targetName;
      });
    };
    buttons.forEach(btn => btn.addEventListener('click', () => activate(btn.dataset.tabTarget)));
    const ownerPane = bar.closest('[data-tab-pane]');
    if (ownerPane && ownerPane.hidden) return;
    let initial = queryTab;
    if (!initial && bar.dataset.tabAutoParams) {
      for (const rule of bar.dataset.tabAutoParams.split(';')) {
        const [paneName, keys] = rule.split(':');
        if (paneName && keys && keys.split(',').some(k => queryParams.has(k.trim()))) {
          initial = paneName.trim();
          break;
        }
      }
    }
    if (initial && buttons.some(btn => btn.dataset.tabTarget === initial)) {
      activate(initial);
    }
  });

  // 2b. Backup Target Kind Switcher ([data-backup-kind-select] + [data-backup-kind-panel])
  document.querySelectorAll('[data-backup-kind-select]').forEach(sel => {
    const scope = sel.closest('form') || document;
    const panels = [...scope.querySelectorAll('[data-backup-kind-panel]')];
    const sync = () => {
      const kind = sel.value;
      panels.forEach(panel => { panel.hidden = panel.dataset.backupKindPanel !== kind; });
    };
    sel.addEventListener('change', sync);
    sync();
  });

  // 2b2. Node Direct Mode Switcher ([data-node-direct-mode] + [data-node-direct-panel]) & Quick Fill
  document.querySelectorAll('[data-node-direct-mode]').forEach(sel => {
    const scope = sel.closest('form') || document;
    const panels = [...scope.querySelectorAll('[data-node-direct-panel]')];
    const sync = () => {
      const mode = sel.value;
      panels.forEach(panel => {
        const targets = (panel.dataset.nodeDirectPanel || '').split(',').map(s => s.trim());
        panel.hidden = !targets.includes(mode);
      });
    };
    sel.addEventListener('change', sync);
    sync();
  });
  document.addEventListener('click', ev => {
    const btn = ev.target?.closest?.('[data-fill-target]');
    if (!btn) return;
    const input = document.getElementById(btn.dataset.fillTarget || '');
    if (!input) return;
    input.value = btn.dataset.fillValue || '';
    input.focus();
  });

  // 2c. Confirm Prompt on Sensitive Forms ([data-confirm])
  document.addEventListener('submit', ev => {
    const form = ev.target;
    if (!(form instanceof HTMLFormElement) || !form.dataset.confirm) return;
    if (!window.confirm(form.dataset.confirm)) ev.preventDefault();
  });

  // 3. Instant Table Filter & Sort ([data-filter-root])
  document.querySelectorAll('[data-filter-root]').forEach(root => {
    const search = root.querySelector('[data-filter-search]');
    const stateSel = root.querySelector('[data-filter-state]');
    const nodeSel = root.querySelector('[data-filter-node]');
    const engineSel = root.querySelector('[data-filter-engine]');
    const sortSel = root.querySelector('[data-filter-sort]');
    const countEl = root.querySelector('[data-filter-count]');
    const tagPills = [...root.querySelectorAll('[data-filter-tag]')];
    const rows = [...root.querySelectorAll('[data-filter-row]')];
    const tbody = rows[0]?.parentElement;
    rows.forEach((r, idx) => { r.dataset.origIdx = String(idx); });
    const stateRank = { running: 0, fenced: 1, stopped: 2 };
    let activeTag = '';

    const apply = () => {
      const q = (search?.value || '').trim().toLowerCase();
      const st = stateSel?.value || '';
      const nd = nodeSel?.value || '';
      const eng = engineSel?.value || '';
      const sortMode = sortSel?.value || '';
      if (tbody && sortSel) {
        const sorted = [...rows].sort((a, b) => {
          if (sortMode === 'status') {
            const diff = (stateRank[a.dataset.state] ?? 9) - (stateRank[b.dataset.state] ?? 9);
            if (diff !== 0) return diff;
            return (a.dataset.label || '').localeCompare(b.dataset.label || '', 'zh-CN');
          }
          if (sortMode === 'name') return (a.dataset.label || '').localeCompare(b.dataset.label || '', 'zh-CN');
          if (sortMode === 'node') return (a.dataset.nodeLabel || '').localeCompare(b.dataset.nodeLabel || '', 'zh-CN');
          return Number(a.dataset.origIdx) - Number(b.dataset.origIdx);
        });
        sorted.forEach(r => tbody.appendChild(r));
      }
      let visible = 0;
      rows.forEach(row => {
        const text = (row.dataset.search || '').toLowerCase();
        const rowState = row.dataset.state || '';
        const rowNode = row.dataset.node || '';
        const rowEngine = row.dataset.engine || '';
        const rowTags = (row.dataset.tags || '').split(',').filter(Boolean);
        const okQ = !q || text.includes(q);
        const okState = !st || rowState === st;
        const okNode = !nd || rowNode === nd;
        const okEngine = !eng || rowEngine === eng;
        const okTag = !activeTag || (activeTag === '__untagged__' ? rowTags.length === 0 : rowTags.includes(activeTag));
        const show = okQ && okState && okNode && okEngine && okTag;
        row.hidden = !show;
        if (show) visible++;
      });
      if (countEl) countEl.textContent = `显示 ${visible} / ${rows.length} 项`;
    };

    search?.addEventListener('input', apply);
    stateSel?.addEventListener('change', apply);
    nodeSel?.addEventListener('change', apply);
    engineSel?.addEventListener('change', apply);
    sortSel?.addEventListener('change', apply);
    tagPills.forEach(pill => pill.addEventListener('click', () => {
      const val = pill.dataset.filterTag || '';
      activeTag = activeTag === val ? '' : val;
      tagPills.forEach(p => p.classList.toggle('active', (p.dataset.filterTag || '') === activeTag));
      apply();
    }));
    apply();
  });

  // 4. Copy to clipboard ([data-copy-text] or [data-copy-target])
  document.addEventListener('click', async event => {
    const btn = event.target?.closest?.('[data-copy-text], [data-copy-target]');
    if (!btn || !navigator.clipboard) return;
    const targetEl = btn.dataset.copyTarget ? document.getElementById(btn.dataset.copyTarget) : null;
    const text = btn.dataset.copyText || targetEl?.textContent || '';
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text.trim());
      const prev = btn.textContent;
      btn.textContent = '已复制';
      setTimeout(() => { btn.textContent = prev; }, 1400);
    } catch {
      // Clipboard API unavailable on insecure non-localhost context.
    }
  });

  // 5. Drag & Drop .bpbundle file input ([data-dropzone])
  document.querySelectorAll('[data-dropzone]').forEach(zone => {
    const input = zone.querySelector('input[type="file"]');
    const label = zone.querySelector('[data-dropzone-label]');
    if (!input) return;
    const updateLabel = () => {
      const file = input.files?.[0];
      if (file && label) {
        const mib = (file.size / (1024 * 1024)).toFixed(2);
        label.textContent = `已选择：${file.name} (${mib} MiB)`;
      }
    };
    zone.addEventListener('click', e => {
      if (e.target !== input) input.click();
    });
    zone.addEventListener('dragover', e => { e.preventDefault(); zone.classList.add('dragover'); });
    zone.addEventListener('dragleave', () => zone.classList.remove('dragover'));
    zone.addEventListener('drop', e => {
      e.preventDefault();
      zone.classList.remove('dragover');
      if (e.dataTransfer?.files?.length) {
        input.files = e.dataTransfer.files;
        updateLabel();
      }
    });
    input.addEventListener('change', updateLabel);
  });

  // 6. Cmd+K / Ctrl+K Quick Jump Palette
  const cmdTrigger = document.querySelector('[data-cmd-open]');
  const cmdDialog = document.getElementById('bp-cmd-dialog');
  if (cmdTrigger && cmdDialog && typeof cmdDialog.showModal === 'function') {
    cmdTrigger.hidden = false;
    const cmdInput = cmdDialog.querySelector('[data-cmd-input]');
    const cmdList = cmdDialog.querySelector('[data-cmd-results]');
    const items = [];
    document.querySelectorAll('.sidebar-nav a.tab-item').forEach(a => {
      items.push({title: a.textContent.trim(), sub: '导航菜单', href: a.getAttribute('href')});
    });
    document.querySelectorAll('[data-cmd-link]').forEach(a => {
      items.push({title: a.dataset.cmdTitle || a.textContent.trim(), sub: a.dataset.cmdSub || '实例直达', href: a.getAttribute('href')});
    });
    const renderItems = q => {
      const needle = q.trim().toLowerCase();
      cmdList.replaceChildren();
      items.filter(it => !needle || it.title.toLowerCase().includes(needle) || it.sub.toLowerCase().includes(needle))
        .slice(0, 20)
        .forEach(it => {
          const link = document.createElement('a');
          link.className = 'button cmd-item';
          link.href = it.href;
          const left = document.createElement('strong');
          left.textContent = it.title;
          const right = document.createElement('small');
          right.className = 'cell-sub';
          right.textContent = it.sub;
          link.append(left, right);
          cmdList.append(link);
        });
    };
    const openCmd = () => {
      renderItems('');
      if (!cmdDialog.open) cmdDialog.showModal();
      if (cmdInput) { cmdInput.value = ''; cmdInput.focus(); }
    };
    cmdTrigger.addEventListener('click', openCmd);
    cmdInput?.addEventListener('input', () => renderItems(cmdInput.value));
    document.addEventListener('keydown', e => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        openCmd();
      }
    });
  }

  // 7. Live Palette / Theme Radio Preview
  document.querySelectorAll('input[name="palette"]').forEach(radio => {
    radio.addEventListener('change', () => {
      if (radio.checked) document.documentElement.dataset.palette = radio.value;
    });
  });
  document.querySelectorAll('input[name="theme"]').forEach(radio => {
    radio.addEventListener('change', () => {
      if (radio.checked) document.documentElement.dataset.theme = radio.value;
    });
  });

  // 8. Visual Add-Node Command & Unit Generator Wizard ([data-node-wizard])
  document.querySelectorAll('[data-node-wizard]').forEach(wiz => {
    const centerOrigin = wiz.dataset.centerOrigin || location.origin;
    const managedDNSEnabled = wiz.dataset.managedDnsEnabled === '1';
    const managedDNSZone = (wiz.dataset.managedDnsZone || '').trim();
    const defaultTLSPort = Number(wiz.dataset.defaultTlsPort) || 28443;
    const defaultMTLS = `https://${new URL(centerOrigin, location.origin).hostname}:29900`;
    const modeRadios = [...wiz.querySelectorAll('[data-wiz-mode]')];
    const displayRadios = [...wiz.querySelectorAll('[data-wiz-display]')];
    const displayWrap = wiz.querySelector('[data-wiz-display-wrap]');
    const privRadios = [...wiz.querySelectorAll('[data-wiz-priv]')];
    const privWrap = wiz.querySelector('[data-wiz-priv-wrap]');
    const pathGrid = wiz.querySelector('[data-wiz-path-grid]');
    const installWrap = wiz.querySelector('[data-wiz-install-wrap]');
    const installDirInput = wiz.querySelector('[data-wiz-install-dir]');
    const dirLabel = wiz.querySelector('[data-wiz-dir-label]');
    const pathHint = wiz.querySelector('[data-wiz-path-hint]');
    const nameInput = wiz.querySelector('[data-wiz-name]');
    const ingressSel = wiz.querySelector('[data-wiz-ingress]');
    const domainInput = wiz.querySelector('[data-wiz-domain]');
    const tlsPortInput = wiz.querySelector('[data-wiz-tls-port]');
    const builtinTLSChk = wiz.querySelector('[data-wiz-builtin-tls]');
    const tlsPortPreview = wiz.querySelector('[data-wiz-tls-port-preview]');
    const mtlsInput = wiz.querySelector('[data-wiz-mtls]');
    const tokenInput = wiz.querySelector('[data-wiz-token]');
    const dirInput = wiz.querySelector('[data-wiz-dir]');
    const replaceChk = wiz.querySelector('[data-wiz-replace]');
    const advSummary = wiz.querySelector('[data-wiz-advanced-summary]');
    const badgeEl = wiz.querySelector('[data-wiz-tier-badge]');
    const sizeBarEl = wiz.querySelector('[data-wiz-size-bar]');
    const sizeVerEl = wiz.querySelector('[data-wiz-size-ver]');
    const sizePrimaryEl = wiz.querySelector('[data-wiz-size-primary]');
    const sizeDetailEl = wiz.querySelector('[data-wiz-size-detail]');
    const pkgSizes = (() => {
      try { return JSON.parse(wiz.dataset.wizSizes || '{}'); } catch { return {}; }
    })();
    const outEl = wiz.querySelector('[data-wiz-output]');
    const tabBtns = [...wiz.querySelectorAll('[data-wiz-tab]')];
    const dlBtn = wiz.querySelector('[data-wiz-download]');
    const dlLabel = wiz.querySelector('[data-wiz-download-label]');
    const followupBox = wiz.querySelector('[data-wiz-followup]');
    const followupTitle = wiz.querySelector('[data-wiz-followup-title]');
    const followupOut = wiz.querySelector('[data-wiz-followup-output]');
    const noteEl = wiz.querySelector('[data-wiz-note]');
    if (mtlsInput && !mtlsInput.value) mtlsInput.value = defaultMTLS;

    const IMAGE_PREFIX = 'ghcr.io/noticeping';
    const RELEASE_BASE = 'https://github.com/noticeping/browser-platform/releases/latest/download';
    const defaultDirs = {
      docker: '/var/lib/bp-node',
      aio: './bp-node-data',
      'native:nonroot': '$HOME/bp-node',
      'native:root': '/var/lib/bp-node',
      macos: '$HOME/.bp-node',
      windows: '$env:LOCALAPPDATA\\bp-node'
    };
    const dirState = { ...defaultDirs };
    let activeTab = 'primary';
    let lastDownload = { filename: '', mime: 'text/plain;charset=utf-8', content: '' };

    const checkedValue = (radios, fallback) => {
      const hit = radios.find(el => el.checked);
      return hit ? hit.value : fallback;
    };
    const trimSlash = raw => {
      const v = (raw || '').trim();
      if (!v || v === '/' || /^[A-Za-z]:\\$/.test(v)) return v;
      return v.replace(/[\\/]+$/, '');
    };
    const toSystemdUserPath = raw => {
      const v = trimSlash(raw) || '$HOME/bp-node';
      if (v === '$HOME' || v === '${HOME}' || v === '~') return '%h';
      if (v.startsWith('$HOME/')) return '%h/' + v.slice(6);
      if (v.startsWith('${HOME}/')) return '%h/' + v.slice(8);
      if (v.startsWith('~/')) return '%h/' + v.slice(2);
      return v;
    };
    const currentDirKey = () => {
      const mode = checkedValue(modeRadios, 'docker');
      return mode === 'native' ? `native:${checkedValue(privRadios, 'nonroot')}` : mode;
    };
    const setTab = tab => {
      activeTab = tab;
      tabBtns.forEach(btn => {
        const active = btn.dataset.wizTab === tab;
        btn.classList.toggle('active', active);
        btn.setAttribute('aria-selected', String(active));
      });
    };
    const slugContainer = raw => {
      const cleaned = raw.toLowerCase().replace(/[^a-z0-9_.-]+/g, '-').replace(/^-+|-+$/g, '');
      return cleaned || 'bp-node';
    };

    const syncPathFields = () => {
      const mode = checkedValue(modeRadios, 'docker');
      const priv = checkedValue(privRadios, 'nonroot');
      const key = currentDirKey();
      const isNativeRoot = mode === 'native' && priv === 'root';
      const isDesktopOS = mode === 'macos' || mode === 'windows';
      if (displayWrap) displayWrap.hidden = isDesktopOS;
      if (privWrap) privWrap.hidden = mode !== 'native';
      if (installWrap) installWrap.hidden = !isNativeRoot;
      if (pathGrid) pathGrid.classList.toggle('is-three-col', isNativeRoot);
      if (dirInput) {
        dirInput.value = dirState[key] ?? defaultDirs[key] ?? '/var/lib/bp-node';
        dirInput.placeholder = defaultDirs[key] || '/var/lib/bp-node';
      }
      if (dirLabel) {
        if (mode === 'macos') {
          dirLabel.innerHTML = 'macOS 部署根目录（<code>$BP_ROOT</code>，普通用户目录免 sudo）';
        } else if (mode === 'windows') {
          dirLabel.innerHTML = 'Windows 部署根目录（<code>$BpRoot</code>，当前登录用户目录）';
        } else if (mode === 'native' && priv === 'nonroot') {
          dirLabel.innerHTML = '部署根目录（<code>$BP_ROOT</code>，可改为任意有权限目录）';
        } else if (isNativeRoot) {
          dirLabel.innerHTML = '数据目录（<code>--dir</code>）';
        } else {
          dirLabel.innerHTML = '宿主机数据目录（映射到容器 <code>/data</code>）';
        }
      }
      if (pathHint) {
        if (mode === 'macos') {
          pathHint.textContent = '二进制、SQLite、密钥、胶囊与 .app 浏览器内核全部收敛在该目录（需 APFS/HFS+ 本地盘，自动启用 Direct 本机窗口与回环 MCP）。';
        } else if (mode === 'windows') {
          pathHint.textContent = '程序、数据、胶囊与预编译内核全部收敛在该目录（需本地 NTFS 盘，自动收紧当前用户 ACL 并启用 Direct 弹窗与 JobObject 排空）。';
        } else if (mode === 'docker') {
          pathHint.textContent = '所有 SQLite、密钥、胶囊与浏览器内核统一落在宿主机该目录，并透传至 BP_HOST_DATA_DIR（需本地盘，不支持 NFS/SMB）。';
        } else if (mode === 'aio') {
          pathHint.textContent = '单容器全部数据与内核收敛于此目录，免挂 docker.sock（需本地盘，不支持 NFS/SMB）。';
        } else if (priv === 'nonroot') {
          pathHint.textContent = '二进制、数据、日志与临时文件全部收敛在 $BP_ROOT/{bin,data,logs,tmp}，全程无需 sudo（需本地盘，不支持 NFS/SMB）。';
        } else {
          pathHint.textContent = '二进制安装至 <程序安装目录>/bin，状态与内核存于数据目录；若想单目录收敛，可填同一父目录（如 /srv/bp-node 与 /srv/bp-node/data）。';
        }
      }
    };

    const setDownload = (filename, mime, content) => {
      lastDownload = { filename, mime, content };
      if (dlBtn) dlBtn.hidden = !filename;
      if (dlLabel && filename) dlLabel.textContent = `下载 ${filename}`;
    };

    const parseTLSPort = raw => {
      const n = Number.parseInt(String(raw || '').trim(), 10);
      if (n === 443 || (n >= 1024 && n <= 65535)) return n;
      return defaultTLSPort;
    };

    const fmtMiB = bytes => (bytes > 0 ? `${(bytes / 1048576).toFixed(1)} MiB` : '—');

    const renderPackageSizes = (mode, display, priv) => {
      if (!sizeBarEl || !sizePrimaryEl || !sizeDetailEl) return;
      const archives = pkgSizes.archives || {};
      const images = pkgSizes.images || {};
      const img = (key, arch) => Number(images[key]?.[arch] || 0);
      const arc = name => Number(archives[name] || 0);
      if (sizeVerEl) {
        sizeVerEl.textContent = pkgSizes.version ? `${pkgSizes.version} 实测` : '实测基线';
      }
      if (mode === 'docker') {
        const wKey = `bp-worker:${display}`;
        const amd64 = img('bp-node', 'amd64') + img('bp-relay', 'amd64') + img(wKey, 'amd64');
        const arm64 = img('bp-node', 'arm64') + img('bp-relay', 'arm64') + img(wKey, 'arm64');
        sizePrimaryEl.textContent = `首次镜像拉取合计：amd64 ${fmtMiB(amd64)} · arm64 ${fmtMiB(arm64)}`;
        sizeDetailEl.textContent = `压缩层分项（amd64）：bp-node ${fmtMiB(img('bp-node', 'amd64'))} + bp-relay ${fmtMiB(img('bp-relay', 'amd64'))} + ${wKey} ${fmtMiB(img(wKey, 'amd64'))}（不含外置浏览器内核）；算力最低 2C / 2.5 GiB / 20 GiB 盘`;
        return;
      }
      if (mode === 'aio') {
        const aKey = `bp-node-aio:${display}`;
        const amd64 = img(aKey, 'amd64');
        const arm64 = img(aKey, 'arm64');
        sizePrimaryEl.textContent = `单容器镜像拉取（${aKey}）：amd64 ${fmtMiB(amd64)} · arm64 ${fmtMiB(arm64)}`;
        sizeDetailEl.textContent = `免挂 docker.sock（解压约 ${display === 'selkies' ? '900' : '800'} MiB，不含外置浏览器内核）；算力最低 2C / 2 GiB / 15 GiB 盘，启动务必带 --shm-size=1g`;
        return;
      }
      if (mode === 'native') {
        const amd64 = arc('bp-node-linux-amd64.tar.gz');
        const arm64 = arc('bp-node-linux-arm64.tar.gz');
        sizePrimaryEl.textContent = `Linux 程序压缩包：amd64 ${fmtMiB(amd64)} · arm64 ${fmtMiB(arm64)}`;
        const selkiesExtra = display === 'selkies' ? ' + Selkies 官方包 ~25 MiB' : '';
        if (priv === 'nonroot') {
          sizeDetailEl.textContent = `含 bp-node / bp-display / bp-selkies；非 Root 裸机首次构建用户态 sysroot 另需 ~120–250 MiB${selkiesExtra}；仅作纯跳板时只需 bp-node 单文件（~15 MiB，1C / 512 MiB 即可），算力最低 2C / 2 GiB / 15 GiB 盘`;
          return;
        }
        sizeDetailEl.textContent = `含 bp-node / bp-display / bp-selkies（解压约 23 MiB${selkiesExtra}，不含外置浏览器内核）；仅作纯跳板时只需 bp-node 单文件（~15 MiB，1C / 512 MiB 即可），算力最低 2C / 2 GiB / 15 GiB 盘`;
        return;
      }
      if (mode === 'macos') {
        const arm64 = arc('bp-node-darwin-arm64.tar.gz');
        const amd64 = arc('bp-node-darwin-amd64.tar.gz');
        sizePrimaryEl.textContent = `macOS 程序压缩包：Apple Silicon (arm64) ${fmtMiB(arm64)} · Intel (amd64) ${fmtMiB(amd64)}`;
        sizeDetailEl.textContent = '单文件 bp-node 免容器直跑，浏览器 .app 内核接入后按需安装；建议 2 核+ / 4 GiB 内存 / 10 GiB 可用盘';
        return;
      }
      const winAmd64 = arc('bp-node-windows-amd64.tar.gz');
      sizePrimaryEl.textContent = `Windows 程序压缩包：amd64 ${fmtMiB(winAmd64)}`;
      sizeDetailEl.textContent = '单文件 bp-node.exe 免容器直跑，浏览器内核接入后按需安装；建议 2 核+ / 4 GiB 内存 / 10 GiB 可用盘';
    };

    const renderCmd = () => {
      const mode = checkedValue(modeRadios, 'docker');
      const display = checkedValue(displayRadios, 'xvnc');
      const priv = checkedValue(privRadios, 'nonroot');
      renderPackageSizes(mode, display, priv);
      const nodeName = (nameInput?.value || 'edge-node-01').trim();
      const containerName = slugContainer(nodeName);
      const ingress = ingressSel?.value || 'tunnel';
      const domain = (domainInput?.value || 'https://node01.example.com').trim();
      const tlsPort = parseTLSPort(tlsPortInput?.value);
      const mtlsURL = (mtlsInput?.value || defaultMTLS).trim();
      const token = (tokenInput?.value || 'bpenroll1.<请先点击第1步签发>').trim();
      const dataDir = trimSlash(dirInput?.value) || defaultDirs[currentDirKey()] || '/var/lib/bp-node';
      const installDir = trimSlash(installDirInput?.value) || '/opt/bp-v3';
      const replaceFlag = replaceChk?.checked ? ' --replace-center' : '';
      const mtlsFlag = mtlsURL ? ` --mtls-url ${mtlsURL}` : '';
      const isHeadless = ingress === 'headless';
      const isDirect = ingress === 'direct';
      const isBuiltinTLS = ingress === 'managed_builtin';
      const portBind = '127.0.0.1:17980:17980';
      const dockerPortsYaml = isHeadless
        ? []
        : (isBuiltinTLS
            ? ['    ports:', `      - "${portBind}"`, `      - "${tlsPort}:${tlsPort}"`]
            : ['    ports:', `      - "${portBind}"`]);
      const dockerListenYaml = isHeadless ? ['      - --listen', '      - ""'] : ['      - --listen', '      - 0.0.0.0:17980'];
      const dockerOriginYaml = isDirect
        ? ['      - --origin', `      - ${domain}`]
        : (isBuiltinTLS ? ['      - --tls-listen', `      - :${tlsPort}`] : []);
      const dockerServeFlags = isHeadless
        ? '--listen ""'
        : (isDirect
            ? `--listen 0.0.0.0:17980 --origin ${domain}`
            : (isBuiltinTLS ? `--listen 0.0.0.0:17980 --tls-listen :${tlsPort}` : '--listen 0.0.0.0:17980'));
      const nativeServeFlags = isHeadless
        ? '--listen ""'
        : (isDirect
            ? `--listen 127.0.0.1:17980 --origin ${domain}`
            : (isBuiltinTLS ? `--listen 127.0.0.1:17980 --tls-listen :${tlsPort}` : '--listen 127.0.0.1:17980'));
      if (domainInput) domainInput.disabled = !isDirect;
      if (tlsPortInput) tlsPortInput.disabled = !isBuiltinTLS;
      if (builtinTLSChk) builtinTLSChk.checked = isBuiltinTLS;
      if (tlsPortPreview) tlsPortPreview.textContent = String(tlsPort);

      if (advSummary) {
        const flags = [];
        if (isBuiltinTLS) flags.push(`受管内置 HTTPS (--tls-listen :${tlsPort})`);
        if (isDirect) flags.push(`预配直连 (${domain})`);
        if (isHeadless) flags.push('纯出站零端口 (--listen="")');
        if (mtlsURL && mtlsURL !== defaultMTLS) flags.push(`mTLS: ${mtlsURL}`);
        if (replaceChk?.checked) flags.push('换绑旧中心');
        advSummary.textContent = flags.length
          ? `已修改：${flags.join(' · ')}`
          : (managedDNSEnabled && managedDNSZone
              ? `默认通过中心转发看屏（本机仅回环监听 17980；中心已启用受管 DNS *.${managedDNSZone}，可一键预开内置 HTTPS）`
              : '默认通过中心转发看屏（本机仅回环监听 17980，后续在「节点管理」填直连域名即可免重启热切直连）');
      }

      const labels = mode === 'macos'
        ? { primary: '终端快速启动 (--detach)', secondary: 'io.bp.node.plist (launchd 用户代理 · 推荐)' }
        : (mode === 'windows'
            ? { primary: 'PowerShell 快速启动 (--detach)', secondary: '登录自启计划任务 (InteractiveToken · 推荐)' }
            : (mode === 'native'
                ? (priv === 'root'
                    ? { primary: '直接后台启动 (nohup · 临时)', secondary: 'bp-node.service (systemd 系统服务 · 推荐)' }
                    : { primary: '直接后台启动 (nohup · 临时)', secondary: 'bp-node.service (systemd --user · 推荐)' })
                : { primary: 'docker run 命令', secondary: 'compose.yaml' }));
      tabBtns.forEach(btn => {
        btn.textContent = labels[btn.dataset.wizTab] || btn.textContent;
      });

      if (badgeEl) {
        if (mode === 'macos') {
          badgeEl.className = 'badge info';
          badgeEl.textContent = 'Direct · macOS 原生桌面免容器直跑（本机窗口 + 回环 CDP/BiDi 后台 MCP）';
        } else if (mode === 'windows') {
          badgeEl.className = 'badge info';
          badgeEl.textContent = 'Direct · Windows 原生桌面免容器直跑（交互桌面会话 + JobObject 排空）';
        } else if (mode === 'docker') {
          badgeEl.className = 'badge success';
          badgeEl.textContent = 'Tier 1 · 内核级 Docker 内部隔离网段 + 独立 Relay 防漏强隔离';
        } else if (mode === 'aio') {
          badgeEl.className = 'badge warning';
          badgeEl.textContent = 'Tier 2 · 单容器一体包应用层代理沙箱（免挂 docker.sock）';
        } else if (priv === 'root') {
          badgeEl.className = 'badge warning';
          badgeEl.textContent = 'Tier 2 · 宿主机原生 Root 部署（支持自定义安装目录与 systemd）';
        } else {
          badgeEl.className = 'badge warning';
          badgeEl.textContent = 'Tier 2 · 宿主机原生非 Root 部署（单目录收敛，免 sudo）';
        }
      }

      setDownload('', 'text/plain;charset=utf-8', '');
      if (followupBox) followupBox.hidden = true;
      if (noteEl) { noteEl.hidden = true; noteEl.textContent = ''; }
      if (!outEl) return;

      const builtinTLSNote = isNonRoot => {
        if (!isBuiltinTLS) return '';
        const zoneHint = managedDNSEnabled && managedDNSZone
          ? `（当前委派区 <code>*.${managedDNSZone}</code>）`
          : '（需先在「管理员设置 → 直连 DNS」启用委派区）';
        const nonRootPortWarn = isNonRoot && tlsPort < 1024
          ? ` <strong>注意：</strong>非 Root 进程无法直接监听 <code>${tlsPort}</code> 端口，请改用 <code>28443</code> 等大于 1024 的端口。`
          : '';
        return `<div><strong>受管内置直连 HTTPS 要点：</strong>`
          + `① 请在节点宿主机放行公网 <code>TCP ${tlsPort}</code>（原有回环 <code>127.0.0.1:17980</code> 与宿主机 Caddy 保持零冲突）；`
          + `② 执行 <code>enroll</code> 上线后，在「节点管理 → 配置直连」选择<strong>受管 DNS + 节点内置自动 HTTPS</strong>${zoneHint}并确认端口 <code>${tlsPort}</code>，节点即自动申请并热加载 Let's Encrypt 证书。${nonRootPortWarn}</div>`;
      };
      const showBuiltinTLSNote = () => {
        if (!noteEl || !isBuiltinTLS) return;
        noteEl.hidden = false;
        noteEl.innerHTML = builtinTLSNote(false);
      };

      const enrollTail = `--center ${centerOrigin}${mtlsFlag} --token ${token}${replaceFlag}`;

      if (mode === 'macos') {
        const macRoot = dataDir || '$HOME/.bp-node';
        const plistListenArgs = isHeadless
          ? ['    <string>--listen=</string>']
          : (isDirect
              ? ['    <string>--listen</string>', '    <string>127.0.0.1:17980</string>', '    <string>--origin</string>', `    <string>${domain}</string>`]
              : (isBuiltinTLS
                  ? ['    <string>--listen</string>', '    <string>127.0.0.1:17980</string>', '    <string>--tls-listen</string>', `    <string>:${tlsPort}</string>`]
                  : ['    <string>--listen</string>', '    <string>127.0.0.1:17980</string>']));
        const macServeFlag = isHeadless
          ? '--listen=""'
          : (isDirect
              ? `--listen 127.0.0.1:17980 --origin ${domain}`
              : (isBuiltinTLS ? `--listen 127.0.0.1:17980 --tls-listen :${tlsPort}` : '--listen 127.0.0.1:17980'));
        if (activeTab === 'secondary') {
          const plistText = [
            '<?xml version="1.0" encoding="UTF-8"?>',
            '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
            '<plist version="1.0">',
            '<dict>',
            '  <key>Label</key>',
            '  <string>io.bp.node</string>',
            '  <key>LimitLoadToSessionType</key>',
            '  <string>Aqua</string>',
            '  <key>ProcessType</key>',
            '  <string>Interactive</string>',
            '  <key>ProgramArguments</key>',
            '  <array>',
            '    <string>__BP_ROOT__/bin/bp-node</string>',
            '    <string>serve</string>',
            '    <string>--dir</string>',
            '    <string>__BP_ROOT__/data</string>',
            ...plistListenArgs,
            '    <string>--backend</string>',
            '    <string>native</string>',
            '  </array>',
            '  <key>RunAtLoad</key>',
            '  <true/>',
            '  <key>KeepAlive</key>',
            '  <true/>',
            '  <key>StandardOutPath</key>',
            '  <string>__BP_ROOT__/logs/bp-node.log</string>',
            '  <key>StandardErrorPath</key>',
            '  <string>__BP_ROOT__/logs/bp-node.log</string>',
            '</dict>',
            '</plist>'
          ].join('\n');
          outEl.textContent = plistText;
          setDownload('io.bp.node.plist', 'application/xml;charset=utf-8', plistText);
          if (followupBox && followupOut) {
            followupBox.hidden = false;
            if (followupTitle) followupTitle.textContent = '下载或保存 io.bp.node.plist 后，在 macOS 终端按顺序安装 LaunchAgent 并完成注册：';
            followupOut.textContent = [
              `export BP_ROOT="${macRoot}"`,
              'mkdir -p "$BP_ROOT"/{bin,data,logs} "$HOME/Library/LaunchAgents"',
              'ARCH=$(uname -m | sed \'s/x86_64/amd64/\')',
              `curl -fsSL "${RELEASE_BASE}/bp-node-darwin-\${ARCH}.tar.gz" | tar -xz -C "$BP_ROOT/bin"`,
              'xattr -dr com.apple.quarantine "$BP_ROOT/bin" 2>/dev/null || true',
              'chmod +x "$BP_ROOT/bin/bp-node"',
              'sed "s|__BP_ROOT__|$BP_ROOT|g" io.bp.node.plist > "$HOME/Library/LaunchAgents/io.bp.node.plist"',
              'launchctl bootout "gui/$(id -u)/io.bp.node" 2>/dev/null || true',
              'launchctl bootstrap "gui/$(id -u)" "$HOME/Library/LaunchAgents/io.bp.node.plist"',
              '',
              '# 等待 1 秒后执行一次性注册（注册后前往「节点管理 → 引擎」一键安装 macOS 预编译内核）',
              `sleep 1 && "$BP_ROOT/bin/bp-node" enroll --dir "$BP_ROOT/data" --name "${nodeName}" \\`,
              `  ${enrollTail}`
            ].join('\n');
          }
        } else {
          outEl.textContent = [
            `export BP_ROOT="${macRoot}"`,
            'mkdir -p "$BP_ROOT"/{bin,data,logs}',
            'ARCH=$(uname -m | sed \'s/x86_64/amd64/\')',
            `curl -fsSL "${RELEASE_BASE}/bp-node-darwin-\${ARCH}.tar.gz" | tar -xz -C "$BP_ROOT/bin"`,
            'xattr -dr com.apple.quarantine "$BP_ROOT/bin" 2>/dev/null || true',
            'chmod +x "$BP_ROOT/bin/bp-node"',
            '',
            '# 免容器后台守护启动（自动开启 Direct 本机桌面弹窗与回环 MCP 控制）',
            `"$BP_ROOT/bin/bp-node" serve --detach --dir "$BP_ROOT/data" ${macServeFlag} --backend native`,
            '',
            '# 等待 1 秒后执行一次性注册',
            `sleep 1 && "$BP_ROOT/bin/bp-node" enroll --dir "$BP_ROOT/data" --name "${nodeName}" \\`,
            `  ${enrollTail}`
          ].join('\n');
        }
        if (noteEl) {
          noteEl.hidden = false;
          noteEl.innerHTML = '<div><strong>macOS 原生桌面节点要点：</strong>'
            + '① 全程免 Docker、免 <code>sudo</code>，必须在<strong>已登录图形桌面用户（Aqua Session）</strong>下运行，以便直接弹出 <code>Chromix.app</code> / <code>Camoufox.app</code> 原生窗口；'
            + '② 注册上线后进入「节点管理 → 引擎」即可在线一键拉取并校验 Apple Silicon (<code>darwin/arm64</code>) 或 Intel (<code>darwin/amd64</code>) 预编译内核，自动保留完整 <code>.app</code> Bundle 与可执行权限；'
            + '③ 后台 MCP 与 FP5 自检通过本机 <code>127.0.0.1</code> 回环协议无感运行，在桌面点击窗口红叉关闭即自动排空进程并封存 <code>.bpbundle</code> 胶囊。</div>'
            + builtinTLSNote(true);
        }
        return;
      }

      if (mode === 'windows') {
        const winRoot = dataDir || '$env:LOCALAPPDATA\\bp-node';
        const winServeFlag = isHeadless
          ? '--listen=""'
          : (isDirect
              ? `--listen 127.0.0.1:17980 --origin ${domain}`
              : (isBuiltinTLS ? `--listen 127.0.0.1:17980 --tls-listen :${tlsPort}` : '--listen 127.0.0.1:17980'));
        const psEnrollTail = `--center "${centerOrigin}"${mtlsURL ? ` --mtls-url "${mtlsURL}"` : ''} --token "${token}"${replaceFlag}`;
        if (activeTab === 'secondary') {
          const psTaskScript = [
            `$BpRoot = "${winRoot}"`,
            'New-Item -ItemType Directory -Force -Path "$BpRoot\\bin", "$BpRoot\\data" | Out-Null',
            `Invoke-WebRequest -Uri "${RELEASE_BASE}/bp-node-windows-amd64.tar.gz" -OutFile "$BpRoot\\bp-node.tar.gz"`,
            'tar -xzf "$BpRoot\\bp-node.tar.gz" -C "$BpRoot\\bin"',
            'Remove-Item "$BpRoot\\bp-node.tar.gz" -Force',
            '',
            '# 注册仅在当前桌面用户登录时运行的交互式计划任务（严禁使用无桌面 Session 0 系统服务）',
            `$Action = New-ScheduledTaskAction -Execute "$BpRoot\\bin\\bp-node.exe" -Argument "serve --detach --dir \`"$BpRoot\\data\`" ${winServeFlag} --backend native"`,
            '$Trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME',
            '$Principal = New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive -RunLevel Limited',
            '$Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero)',
            'Register-ScheduledTask -TaskName "BrowserPlatformNode" -Action $Action -Trigger $Trigger -Principal $Principal -Settings $Settings -Force | Out-Null',
            'Start-ScheduledTask -TaskName "BrowserPlatformNode"',
            'Start-Sleep -Seconds 2',
            `& "$BpRoot\\bin\\bp-node.exe" enroll --dir "$BpRoot\\data" --name "${nodeName}" ${psEnrollTail}`
          ].join('\n');
          outEl.textContent = psTaskScript;
          setDownload('install-bp-node-task.ps1', 'text/plain;charset=utf-8', psTaskScript);
        } else {
          outEl.textContent = [
            `$BpRoot = "${winRoot}"`,
            'New-Item -ItemType Directory -Force -Path "$BpRoot\\bin", "$BpRoot\\data" | Out-Null',
            `Invoke-WebRequest -Uri "${RELEASE_BASE}/bp-node-windows-amd64.tar.gz" -OutFile "$BpRoot\\bp-node.tar.gz"`,
            'tar -xzf "$BpRoot\\bp-node.tar.gz" -C "$BpRoot\\bin"',
            'Remove-Item "$BpRoot\\bp-node.tar.gz" -Force',
            '',
            '# 免黑框后台守护启动（自动设置当前用户 NTFS ACL 并启用 Direct 桌面弹窗与 JobObject 排空）',
            `& "$BpRoot\\bin\\bp-node.exe" serve --detach --dir "$BpRoot\\data" ${winServeFlag} --backend native`,
            '',
            'Start-Sleep -Seconds 1',
            `& "$BpRoot\\bin\\bp-node.exe" enroll --dir "$BpRoot\\data" --name "${nodeName}" \``,
            `  ${psEnrollTail}`
          ].join('\n');
        }
        if (noteEl) {
          noteEl.hidden = false;
          noteEl.innerHTML = '<div><strong>Windows 原生桌面节点要点：</strong>'
            + '① <strong>严禁注册为 Windows 系统服务（Session 0 无交互桌面）</strong>：无桌面 Session 0 无法渲染原生浏览器窗口且会导致 GPU / DPAPI 异常，请务必在已登录桌面用户下使用 <code>--detach</code> 或 <code>Interactive</code>（仅用户登录时运行）计划任务；'
            + '② 启动时自动对数据目录施加当前登录用户专属 NTFS DACL，子进程通过 <code>CREATE_SUSPENDED</code> 原子绑定 <code>JobObject</code>，点击窗口 <code>❌</code> 关闭后完整等待渲染/网络子进程退出落盘再自动封存胶囊；'
            + '③ 上线后在「节点管理 → 引擎」可一键安装 <code>windows/amd64</code> 预编译 <code>Chromix</code> / <code>Camoufox</code> 内核，支持网页端一键平滑替换 <code>.exe</code> 升级。</div>'
            + builtinTLSNote(true);
        }
        return;
      }

      if (mode === 'aio') {
        const aioTag = display === 'selkies' ? 'v3-selkies' : 'v3-xvnc';
        const image = `${IMAGE_PREFIX}/bp-node-aio:${aioTag}`;
        showBuiltinTLSNote();
        if (activeTab === 'secondary') {
          const yaml = [
            'services:',
            '  bp-node:',
            `    image: ${image}`,
            `    container_name: ${containerName}`,
            '    restart: unless-stopped',
            '    shm_size: 1gb',
            ...dockerPortsYaml,
            '    volumes:',
            `      - ${dataDir}:/data`,
            '    command:',
            '      - serve',
            '      - --dir',
            '      - /data',
            ...dockerListenYaml,
            ...dockerOriginYaml,
            '      - --backend',
            '      - native'
          ].join('\n');
          outEl.textContent = yaml;
          setDownload('compose.yaml', 'text/yaml;charset=utf-8', yaml);
          if (followupBox && followupOut) {
            followupBox.hidden = false;
            if (followupTitle) followupTitle.textContent = '下载或保存为 compose.yaml 后，在同目录执行启动与一次性注册：';
            followupOut.textContent = [
              'docker compose up -d',
              `docker compose exec bp-node bp-node enroll --dir /data --name "${nodeName}" \\`,
              `  ${enrollTail}`
            ].join('\n');
          }
          return;
        }
        const aioBind = isHeadless
          ? ''
          : (isBuiltinTLS ? `-p ${portBind} -p ${tlsPort}:${tlsPort} ` : `-p ${portBind} `);
        outEl.textContent = [
          `docker run -d --name ${containerName} --restart unless-stopped --shm-size=1g \\`,
          `  ${aioBind}-v ${dataDir}:/data \\`,
          `  ${image} \\`,
          `  serve --dir /data ${dockerServeFlags} --backend native`,
          `docker exec ${containerName} bp-node enroll --dir /data --name "${nodeName}" \\`,
          `  ${enrollTail}`
        ].join('\n');
        return;
      }

      if (mode === 'native') {
        if (priv === 'nonroot') {
          const rootDir = dataDir || '$HOME/bp-node';
          if (activeTab === 'secondary') {
            const unitRoot = toSystemdUserPath(rootDir);
            const serviceText = [
              '[Unit]',
              `Description=Browser Platform Node (${nodeName})`,
              'After=network-online.target',
              '',
              '[Service]',
              'Type=simple',
              `ExecStart=${unitRoot}/bin/bp-node-user serve --dir ${unitRoot}/data ${nativeServeFlags} --backend native`,
              'Restart=on-failure',
              'RestartSec=3',
              '',
              '[Install]',
              'WantedBy=default.target'
            ].join('\n');
            outEl.textContent = serviceText;
            setDownload('bp-node.service', 'text/plain;charset=utf-8', serviceText);
            if (followupBox && followupOut) {
              followupBox.hidden = false;
              if (followupTitle) followupTitle.textContent = '下载或保存为 bp-node.service 后，在普通用户下零 sudo 构建用户态 sysroot、启用服务并注册：';
              followupOut.textContent = [
                `export BP_ROOT="${rootDir}"`,
                'mkdir -p "$BP_ROOT"/{bin,data,logs,tmp} ~/.config/systemd/user',
                'ARCH=$(uname -m | sed \'s/x86_64/amd64/;s/aarch64/arm64/\')',
                `curl -fsSL "${RELEASE_BASE}/bp-node-linux-\${ARCH}.tar.gz" | tar -xz -C "$BP_ROOT/bin"`,
                'chmod +x "$BP_ROOT/bin/bp-node" "$BP_ROOT/bin/"bp-* "$BP_ROOT/bin/install-node.sh"',
                `"$BP_ROOT/bin/install-node.sh" --user --prefix "$BP_ROOT" --bin-dir "$BP_ROOT/bin" --display ${display}`,
                'cp bp-node.service ~/.config/systemd/user/bp-node.service',
                'systemctl --user daemon-reload && systemctl --user enable --now bp-node',
                '',
                '# 等待 1 秒后执行一次性注册',
                `sleep 1 && "$BP_ROOT/bin/bp-node-user" enroll --dir "$BP_ROOT/data" --name "${nodeName}" \\`,
                `  ${enrollTail}`
              ].join('\n');
            }
          } else {
            const nativeFlagLines = isHeadless
              ? ['  --listen "" \\']
              : (isDirect
                  ? ['  --listen 127.0.0.1:17980 \\', `  --origin ${domain} \\`]
                  : (isBuiltinTLS
                      ? ['  --listen 127.0.0.1:17980 \\', `  --tls-listen :${tlsPort} \\`]
                      : ['  --listen 127.0.0.1:17980 \\']));
            outEl.textContent = [
              `export BP_ROOT="${rootDir}"`,
              'mkdir -p "$BP_ROOT"/{bin,data,logs,tmp}',
              'ARCH=$(uname -m | sed \'s/x86_64/amd64/;s/aarch64/arm64/\')',
              `curl -fsSL "${RELEASE_BASE}/bp-node-linux-\${ARCH}.tar.gz" | tar -xz -C "$BP_ROOT/bin"`,
              'chmod +x "$BP_ROOT/bin/bp-node" "$BP_ROOT/bin/"bp-* "$BP_ROOT/bin/install-node.sh"',
              '# Debian/Ubuntu 裸机零 Root 自动构建纯用户态 sysroot（若宿主机已由管理员预装依赖，可跳过此行直接用 bp-node 启动）',
              `"$BP_ROOT/bin/install-node.sh" --user --prefix "$BP_ROOT" --bin-dir "$BP_ROOT/bin" --display ${display}`,
              '',
              '# 后台启动节点（程序、用户态 sysroot、数据与浏览器内核全部收敛在 $BP_ROOT，全程零 root/sudo）',
              'nohup "$BP_ROOT/bin/bp-node-user" serve \\',
              '  --dir "$BP_ROOT/data" \\',
              ...nativeFlagLines,
              '  --backend native > "$BP_ROOT/logs/bp-node.log" 2>&1 &',
              '',
              '# 等待 1 秒后执行一次性注册',
              `sleep 1 && "$BP_ROOT/bin/bp-node-user" enroll --dir "$BP_ROOT/data" --name "${nodeName}" \\`,
              `  ${enrollTail}`
            ].join('\n');
          }
          if (noteEl) {
            noteEl.hidden = false;
            noteEl.innerHTML = '<div><strong>非 Root / 单目录部署要点：</strong>'
              + '① 全程零 <code>root</code>/<code>sudo</code>，<code>bp-node</code>、用户态 <code>sysroot</code>、数据与浏览器内核（默认 <code>--no-sandbox</code>）全部收敛在 <code>$BP_ROOT</code>（需本地盘，不支持 NFS/SMB），卸载只需删除该目录，执行 <code>enroll</code> 后约 2 秒自动入网无需重启；'
              + '② <strong>Debian 12/13 与 Ubuntu 24.04 裸机</strong>可直接执行 <code>install-node.sh --user</code> 免 root 拉取 <code>.deb</code> 解包至 <code>$BP_ROOT/sysroot</code>（支持 <code>xvnc</code> / <code>selkies</code> / <code>both</code>，仅对 <code>Xvnc</code>/<code>Xvfb</code> 套极薄 <code>proot</code>，浏览器与 Selkies 编码器原生直跑）；非 Debian/Ubuntu（如 Alpine / RHEL）或禁用 <code>ptrace</code> 的受限容器请改用 <strong>AIO 单容器</strong>（Docker / Rootless Podman）；'
              + '③ 使用 <code>systemd --user</code> 时，如需退出 SSH 后持续运行，需开启用户 linger（<code>loginctl enable-linger "$USER"</code>）或改用 <code>nohup</code> / <code>tmux</code>。</div>'
              + builtinTLSNote(true);
          }
          return;
        }

        // mode === 'native' && priv === 'root'
        const binDir = `${installDir}/bin`;
        showBuiltinTLSNote();
        if (activeTab === 'secondary') {
          const envLines = display === 'selkies'
            ? [
                `Environment=BP_SELKIES_LAUNCHER=${binDir}/bp-selkies`,
                'Environment=BP_SELKIES_BIN=/opt/selkies/bin/selkies'
              ]
            : [
                `Environment=BP_XVNC_LAUNCHER=${binDir}/bp-display`,
                'Environment=BP_NOVNC_DIR=/usr/share/novnc'
              ];
          const serviceText = [
            '[Unit]',
            `Description=Browser Platform Node (${nodeName})`,
            'After=network-online.target',
            'Wants=network-online.target',
            '',
            '[Service]',
            'Type=simple',
            ...envLines,
            'Environment=BP_WAIT_DISPLAY_SOCKET=1',
            `ExecStart=${binDir}/bp-node serve --dir ${dataDir} ${nativeServeFlags} --backend native`,
            'Restart=on-failure',
            'RestartSec=3',
            'LimitNOFILE=65536',
            '',
            '[Install]',
            'WantedBy=multi-user.target'
          ].join('\n');
          outEl.textContent = serviceText;
          setDownload('bp-node.service', 'text/plain;charset=utf-8', serviceText);
          if (followupBox && followupOut) {
            followupBox.hidden = false;
            if (followupTitle) followupTitle.textContent = '下载或保存为 bp-node.service 后，按顺序安装系统依赖、启用服务并执行注册：';
            followupOut.textContent = [
              'ARCH=$(uname -m | sed \'s/x86_64/amd64/;s/aarch64/arm64/\')',
              `sudo install -d -m 755 "${binDir}" "${dataDir}"`,
              `curl -fsSL "${RELEASE_BASE}/bp-node-linux-\${ARCH}.tar.gz" | sudo tar -xz --no-same-owner -C "${binDir}"`,
              `sudo "${binDir}/install-node.sh" --display ${display} --bin-dir "${binDir}"`,
              'sudo install -m 644 bp-node.service /etc/systemd/system/bp-node.service',
              'sudo systemctl daemon-reload && sudo systemctl enable --now bp-node',
              '',
              '# 等待 1 秒后执行一次性注册（注册后约 2 秒自动入网，无需重启）',
              `sleep 1 && sudo "${binDir}/bp-node" enroll --dir "${dataDir}" --name "${nodeName}" \\`,
              `  ${enrollTail}`
            ].join('\n');
          }
          return;
        }
        const launcherEnv = display === 'selkies'
          ? `BP_SELKIES_LAUNCHER="${binDir}/bp-selkies" BP_SELKIES_BIN=/opt/selkies/bin/selkies`
          : `BP_XVNC_LAUNCHER="${binDir}/bp-display" BP_NOVNC_DIR=/usr/share/novnc`;
        outEl.textContent = [
          'ARCH=$(uname -m | sed \'s/x86_64/amd64/;s/aarch64/arm64/\')',
          `sudo install -d -m 755 "${binDir}" "${dataDir}"`,
          `curl -fsSL "${RELEASE_BASE}/bp-node-linux-\${ARCH}.tar.gz" | sudo tar -xz --no-same-owner -C "${binDir}"`,
          `sudo "${binDir}/install-node.sh" --display ${display} --bin-dir "${binDir}"`,
          `sudo sh -c '${launcherEnv} BP_WAIT_DISPLAY_SOCKET=1 nohup "${binDir}/bp-node" serve --dir "${dataDir}" ${nativeServeFlags} --backend native > "${dataDir}/bp-node.log" 2>&1 &'`,
          `sleep 1 && sudo "${binDir}/bp-node" enroll --dir "${dataDir}" --name "${nodeName}" \\`,
          `  ${enrollTail}`
        ].join('\n');
        return;
      }

      // mode === 'docker' (DooD Tier 1)
      showBuiltinTLSNote();
      const workerKey = display === 'selkies' ? 'BP_DOCKER_WORKER_IMAGE_SELKIES' : 'BP_DOCKER_WORKER_IMAGE_XVNC';
      const workerImg = display === 'selkies'
        ? `${IMAGE_PREFIX}/bp-worker:v3-selkies`
        : `${IMAGE_PREFIX}/bp-worker:v3-xvnc`;
      if (activeTab === 'secondary') {
        const yaml = [
          'services:',
          '  bp-node:',
          `    image: ${IMAGE_PREFIX}/bp-node:v3`,
          `    container_name: ${containerName}`,
          '    restart: unless-stopped',
          ...dockerPortsYaml,
          '    volumes:',
          `      - ${dataDir}:/data`,
          '      - /var/run/docker.sock:/var/run/docker.sock',
          '    environment:',
          `      BP_HOST_DATA_DIR: ${dataDir}`,
          `      BP_DOCKER_RELAY_IMAGE: ${IMAGE_PREFIX}/bp-relay:v3`,
          `      ${workerKey}: ${workerImg}`,
          '      BP_WAIT_DISPLAY_SOCKET: "1"',
          '    command:',
          '      - serve',
          '      - --dir',
          '      - /data',
          ...dockerListenYaml,
          ...dockerOriginYaml,
          '      - --backend',
          '      - docker'
        ].join('\n');
        outEl.textContent = yaml;
        setDownload('compose.yaml', 'text/yaml;charset=utf-8', yaml);
        if (followupBox && followupOut) {
          followupBox.hidden = false;
          if (followupTitle) followupTitle.textContent = '下载或保存为 compose.yaml 后，在同目录执行启动与一次性注册：';
          followupOut.textContent = [
            'docker compose up -d',
            `docker compose exec bp-node bp-node enroll --dir /data --name "${nodeName}" \\`,
            `  ${enrollTail}`
          ].join('\n');
        }
        return;
      }
      const doodPortLine = isHeadless
        ? []
        : (isBuiltinTLS ? [`  -p ${portBind} \\`, `  -p ${tlsPort}:${tlsPort} \\`] : [`  -p ${portBind} \\`]);
      outEl.textContent = [
        `docker run -d --name ${containerName} --restart unless-stopped \\`,
        ...doodPortLine,
        `  -v ${dataDir}:/data \\`,
        '  -v /var/run/docker.sock:/var/run/docker.sock \\',
        `  -e BP_HOST_DATA_DIR=${dataDir} \\`,
        `  -e BP_DOCKER_RELAY_IMAGE=${IMAGE_PREFIX}/bp-relay:v3 \\`,
        `  -e ${workerKey}=${workerImg} \\`,
        '  -e BP_WAIT_DISPLAY_SOCKET=1 \\',
        `  ${IMAGE_PREFIX}/bp-node:v3 \\`,
        `  serve --dir /data ${dockerServeFlags} --backend docker`,
        `docker exec ${containerName} bp-node enroll --dir /data --name "${nodeName}" \\`,
        `  ${enrollTail}`
      ].join('\n');
    };

    modeRadios.forEach(radio => radio.addEventListener('change', () => {
      syncPathFields();
      renderCmd();
    }));
    privRadios.forEach(radio => radio.addEventListener('change', () => {
      syncPathFields();
      renderCmd();
    }));
    displayRadios.forEach(radio => radio.addEventListener('change', renderCmd));
    builtinTLSChk?.addEventListener('change', () => {
      if (!ingressSel) return;
      ingressSel.value = builtinTLSChk.checked ? 'managed_builtin' : 'tunnel';
      renderCmd();
    });
    dirInput?.addEventListener('input', () => {
      dirState[currentDirKey()] = dirInput.value;
      renderCmd();
    });
    tabBtns.forEach(btn => btn.addEventListener('click', () => {
      setTab(btn.dataset.wizTab || 'primary');
      renderCmd();
    }));
    dlBtn?.addEventListener('click', () => {
      if (!lastDownload.filename || !lastDownload.content) return;
      const blob = new Blob([lastDownload.content + '\n'], { type: lastDownload.mime });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = lastDownload.filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    });
    [installDirInput, nameInput, ingressSel, domainInput, tlsPortInput, mtlsInput, tokenInput, replaceChk].forEach(el => {
      el?.addEventListener('input', renderCmd);
      el?.addEventListener('change', renderCmd);
    });
    syncPathFields();
    renderCmd();
  });

  // 9. Interactive Token Scope & Expiry Pickers ([data-scope-picker])
  document.querySelectorAll('[data-scope-picker]').forEach(picker => {
    const modeSel = picker.querySelector('[data-scope-mode]');
    const panels = [...picker.querySelectorAll('[data-scope-panel]')];
    const credChk = picker.querySelector('input[name="allow_credential_fill"]');
    const autoChk = picker.querySelector('input[name="allow_automation_sessions"]');
    const capWrap = picker.querySelector('[data-automation-cap-wrap]');
    const capInput = picker.querySelector('input[name="max_automation_sessions"]');
    const syncAutoCap = () => {
      if (!capWrap || !autoChk) return;
      const enabled = autoChk.checked;
      capWrap.hidden = !enabled;
      if (capInput) capInput.disabled = !enabled;
    };
    const syncScope = (fromChange) => {
      const mode = modeSel?.value || 'all';
      panels.forEach(panel => { panel.hidden = panel.dataset.scopePanel !== mode; });
      const noManaged = mode === 'none';
      if (credChk) {
        if (noManaged) credChk.checked = false;
        credChk.disabled = noManaged;
      }
      if (fromChange && noManaged && autoChk) {
        autoChk.checked = true;
      }
      syncAutoCap();
    };
    modeSel?.addEventListener('change', () => syncScope(true));
    autoChk?.addEventListener('change', syncAutoCap);
    syncScope(false);
    const tagInput = picker.querySelector('[data-scope-tags-input]');
    picker.querySelectorAll('[data-add-tag]').forEach(btn => {
      btn.addEventListener('click', () => {
        if (!tagInput) return;
        const tag = btn.dataset.addTag || '';
        const list = tagInput.value.split(',').map(v => v.trim()).filter(Boolean);
        if (tag && !list.includes(tag)) list.push(tag);
        tagInput.value = list.join(', ');
      });
    });
    const expSel = picker.querySelector('[data-expiry-mode]');
    const expWrap = picker.querySelector('[data-expiry-date-wrap]');
    const syncExpiry = () => {
      if (!expWrap || !expSel) return;
      expWrap.hidden = expSel.value !== 'date';
    };
    expSel?.addEventListener('change', syncExpiry);
    syncExpiry();
  });

  // 10. Structured Proxy Form Toggles ([data-proxy-form]) & Display Mode Toggle ([data-display-form])
  document.querySelectorAll('[data-proxy-form]').forEach(form => {
    const protoSel = form.querySelector('[data-proxy-proto]');
    const authSel = form.querySelector('[data-proxy-auth]');
    const credWrap = form.querySelector('[data-proxy-creds]');
    const caWrap = form.querySelector('[data-proxy-ca]');
    const syncProxy = () => {
      const noAuth = (authSel?.value || 'none') === 'none';
      if (credWrap) credWrap.hidden = noAuth;
      if (caWrap) caWrap.hidden = (protoSel?.value || '') !== 'https';
    };
    protoSel?.addEventListener('change', syncProxy);
    authSel?.addEventListener('change', syncProxy);
    syncProxy();

    const altList = form.querySelector('[data-alt-endpoints]');
    const altTpl = form.querySelector('[data-alt-endpoint-template]');
    const addBtn = form.querySelector('[data-add-alt-endpoint]');
    const syncAltAdd = () => {
      if (!altList || !addBtn) return;
      addBtn.disabled = altList.querySelectorAll('[data-alt-endpoint-row]').length >= 8;
    };
    addBtn?.addEventListener('click', () => {
      if (!altList || !altTpl) return;
      if (altList.querySelectorAll('[data-alt-endpoint-row]').length >= 8) return;
      const frag = altTpl.content.cloneNode(true);
      altList.appendChild(frag);
      syncAltAdd();
    });
    altList?.addEventListener('click', e => {
      const removeBtn = e.target.closest('[data-remove-alt-endpoint]');
      if (!removeBtn) return;
      removeBtn.closest('[data-alt-endpoint-row]')?.remove();
      syncAltAdd();
    });
    syncAltAdd();

    const routeSel = form.querySelector('[data-proxy-route-mode]');
    const directHint = form.querySelector('[data-direct-only-hint]');
    const syncRouteMode = () => {
      if (directHint && routeSel) directHint.hidden = routeSel.value !== 'direct_only';
    };
    routeSel?.addEventListener('change', syncRouteMode);
    syncRouteMode();

    const jumpList = form.querySelector('[data-jump-overrides]');
    const jumpTpl = form.querySelector('[data-jump-override-template]');
    const addJumpBtn = form.querySelector('[data-add-jump-override]');
    addJumpBtn?.addEventListener('click', () => {
      if (!jumpList || !jumpTpl) return;
      jumpList.appendChild(jumpTpl.content.cloneNode(true));
    });
    jumpList?.addEventListener('click', e => {
      const removeBtn = e.target.closest('[data-remove-jump-override]');
      if (!removeBtn) return;
      removeBtn.closest('[data-jump-override-row]')?.remove();
    });

    const tabBar = form.querySelector('[data-modal-tabs]');
    if (tabBar) {
      const tabButtons = [...tabBar.querySelectorAll('[data-modal-tab]')];
      const tabPanels = [...form.querySelectorAll('[data-modal-tab-panel]')];
      const selectTab = name => {
        tabButtons.forEach(btn => {
          const active = btn.dataset.modalTab === name;
          btn.classList.toggle('is-active', active);
          btn.setAttribute('aria-selected', active ? 'true' : 'false');
        });
        tabPanels.forEach(panel => {
          panel.hidden = panel.dataset.modalTabPanel !== name;
        });
      };
      tabButtons.forEach(btn => {
        btn.addEventListener('click', () => selectTab(btn.dataset.modalTab));
      });
      form.addEventListener('invalid', e => {
        const panel = e.target?.closest?.('[data-modal-tab-panel]');
        if (panel && panel.hidden && panel.dataset.modalTabPanel) {
          selectTab(panel.dataset.modalTabPanel);
        }
      }, true);
    }

    const dialog = form.closest('dialog');
    form.addEventListener('submit', () => {
      if (dialog) dialog.dataset.submittingForm = '1';
    });
    dialog?.addEventListener('close', () => {
      if (dialog.dataset.reloadOnClose === '1' && dialog.dataset.submittingForm !== '1') {
        window.location.reload();
      }
    });

    const probeBtn = form.querySelector('[data-proxy-route-probe]');
    const probeStatus = form.querySelector('[data-proxy-probe-status]');
    const probeResults = form.querySelector('[data-proxy-probe-results]');
    const appendText = (parent, tag, className, text) => {
      const el = document.createElement(tag);
      if (className) el.className = className;
      el.textContent = text;
      parent.appendChild(el);
      return el;
    };
    probeBtn?.addEventListener('click', async () => {
      const url = probeBtn.dataset.proxyRouteProbe;
      const checkedNodes = [...form.querySelectorAll('[data-probe-node]:checked')].map(el => el.value).filter(Boolean);
      if (!url || checkedNodes.length === 0) {
        if (probeStatus) probeStatus.textContent = '请至少勾选一台在线节点';
        return;
      }
      const params = new URLSearchParams();
      const csrfVal = form.querySelector('input[name="csrf"]')?.value || '';
      params.set('csrf', csrfVal);
      params.set('use_draft', '1');
      if (routeSel) params.set('route_mode', routeSel.value);
      checkedNodes.forEach(id => params.append('node_id', id));
      form.querySelectorAll('[data-jump-override-row]').forEach(row => {
        const fromVal = row.querySelector('select[name="jump_from_node"]')?.value || '';
        const toVal = row.querySelector('select[name="jump_to_node"]')?.value || '';
        if (fromVal || toVal) {
          params.append('jump_from_node', fromVal);
          params.append('jump_to_node', toVal);
        }
      });

      probeBtn.disabled = true;
      if (probeStatus) probeStatus.textContent = '正在实测所选节点的直连与跳板穿透延时，请稍候…';
      try {
        const resp = await fetch(url, {
          method: 'POST',
          headers: { Accept: 'application/json', 'X-Requested-With': 'fetch', 'Content-Type': 'application/x-www-form-urlencoded' },
          body: params.toString()
        });
        const payload = await resp.json().catch(() => ({}));
        if (!resp.ok) {
          if (probeStatus) probeStatus.textContent = `测通失败：${payload.error || `HTTP ${resp.status}`}`;
          return;
        }
        if (dialog) dialog.dataset.reloadOnClose = '1';
        const rows = Array.isArray(payload.results) ? payload.results : [];
        if (probeStatus) probeStatus.textContent = `实测完成（${payload.checked_at || ''}，关闭弹窗将同步刷新列表）`;
        if (probeResults) {
          probeResults.textContent = '';
          probeResults.hidden = rows.length === 0;
          rows.forEach(item => {
            const card = appendText(probeResults, 'div', 'probe-cmp-item', '');
            const head = appendText(card, 'div', 'probe-cmp-head', '');
            appendText(head, 'span', 'probe-cmp-node', item.node_name || item.node_id);
            const routeTone = item.jump_node_id ? (item.jump_ok ? 'info' : 'warning') : (item.direct_ok ? 'success' : 'danger');
            appendText(head, 'span', `badge ${routeTone}`, item.route_summary || item.route_reason || '默认入口');

            const grid = appendText(card, 'div', 'probe-cmp-grid', '');
            const directLine = appendText(grid, 'div', 'probe-cmp-line', '');
            appendText(directLine, 'span', 'probe-cmp-tag', '直连实测');
            if (item.direct_ok) {
              let txt = `端到端 ${item.direct_latency_ms} ms · 建连 ${item.direct_dial_ms} ms`;
              if (item.direct_exit_ip) txt += ` · 出口 ${item.direct_exit_ip}`;
              if (item.direct_country) txt += ` (${item.direct_country})`;
              appendText(directLine, 'span', 'mono', txt);
            } else {
              appendText(directLine, 'span', 'probe-cmp-err', `失败：${item.direct_error || '连接失败'}`);
            }

            if (item.jump_probed) {
              const jumpLine = appendText(grid, 'div', 'probe-cmp-line', '');
              appendText(jumpLine, 'span', 'probe-cmp-tag', `跳板 ${item.jump_node_name || ''}`.trim());
              if (item.jump_ok) {
                let txt = `端到端 ${item.jump_latency_ms} ms · 建连 ${item.jump_dial_ms} ms`;
                if (item.jump_exit_ip) txt += ` · 出口 ${item.jump_exit_ip}`;
                appendText(jumpLine, 'span', 'mono', txt);
                if (item.direct_ok && typeof item.end_to_end_delta_ms === 'number' && item.end_to_end_delta_ms !== 0) {
                  const faster = item.end_to_end_delta_ms > 0;
                  const deltaText = faster ? `端到端降 ${item.end_to_end_delta_ms} ms` : `端到端增 ${Math.abs(item.end_to_end_delta_ms)} ms`;
                  appendText(jumpLine, 'span', faster ? 'badge success' : 'badge warning', deltaText);
                }
              } else {
                appendText(jumpLine, 'span', 'probe-cmp-err', `穿透失败：${item.jump_error || '跳板连接失败'}`);
              }
            }
          });
        }
      } catch (err) {
        if (probeStatus) probeStatus.textContent = `网络错误：${err?.message || err}`;
      } finally {
        probeBtn.disabled = false;
      }
    });
  });

  document.querySelectorAll('[data-display-form]').forEach(form => {
    const modeSel = form.querySelector('[data-display-mode]');
    const dprSel = form.querySelector('[data-display-dpr]');
    const syncDisplay = () => {
      if (!modeSel || !dprSel) return;
      const isAuto = modeSel.value === 'auto';
      [...dprSel.options].forEach(opt => {
        opt.disabled = isAuto ? opt.value !== 'system' : opt.value === 'system';
      });
      if (isAuto && dprSel.value !== 'system') dprSel.value = 'system';
      if (!isAuto && dprSel.value === 'system') dprSel.value = 'fixed-1';
    };
    modeSel?.addEventListener('change', syncDisplay);
    syncDisplay();
  });

  // 11. Batch Table Checkboxes ([data-batch-root]) & Secret Reveal Toggle ([data-secret-toggle])
  document.querySelectorAll('[data-batch-root]').forEach(root => {
    const allBox = root.querySelector('[data-batch-all]');
    const items = () => [...root.querySelectorAll('[data-batch-item]')];
    const countEl = root.querySelector('[data-batch-count]');
    const selectedBtn = root.querySelector('[data-batch-selected-btn]');
    const syncBatch = () => {
      const boxes = items();
      const checked = boxes.filter(b => b.checked).length;
      if (allBox) {
        allBox.checked = boxes.length > 0 && checked === boxes.length;
        allBox.indeterminate = checked > 0 && checked < boxes.length;
      }
      if (countEl) countEl.textContent = checked > 0 ? `已选 ${checked} 项` : `共 ${boxes.length} 项`;
      if (selectedBtn) selectedBtn.disabled = checked === 0;
    };
    allBox?.addEventListener('change', () => {
      items().forEach(b => { b.checked = allBox.checked; });
      syncBatch();
    });
    root.addEventListener('change', e => {
      if (e.target?.matches?.('[data-batch-item]')) syncBatch();
    });
    syncBatch();
  });

  document.addEventListener('click', event => {
    const toggle = event.target?.closest?.('[data-secret-toggle]');
    if (!toggle) return;
    const box = toggle.closest('.secret-reveal-box');
    if (!box) return;
    const masked = box.classList.toggle('is-masked');
    toggle.textContent = masked ? '显示明文' : '隐藏明文';
  });

  // 12. Auto-open modal ([data-auto-open-modal]) e.g. ?clone=<id>, Quick Tag Chips & Live Broker Secret Copy
  const autoModalId = document.querySelector('[data-auto-open-modal]')?.dataset.autoOpenModal;
  if (autoModalId) {
    const dlg = document.getElementById(autoModalId);
    if (dlg && typeof dlg.showModal === 'function' && !dlg.open) dlg.showModal();
  }

  document.addEventListener('click', event => {
    const tagBtn = event.target?.closest?.('[data-tag-append]');
    if (tagBtn) {
      const targetId = tagBtn.dataset.tagTarget || '';
      const input = targetId ? document.getElementById(targetId) : tagBtn.closest('form')?.querySelector('input[name="tags"]');
      if (!input) return;
      const val = tagBtn.dataset.tagAppend || '';
      const list = input.value.split(',').map(v => v.trim()).filter(Boolean);
      if (val && !list.includes(val)) list.push(val);
      input.value = list.join(', ');
    }
  });

  document.addEventListener('click', async event => {
    const btn = event.target?.closest?.('[data-cred-copy]');
    if (!btn) return;
    const browserId = btn.dataset.browserId || '';
    const itemId = btn.dataset.itemId || '';
    const field = btn.dataset.credCopy || '';
    const target = btn.dataset.target || '';
    if (!browserId || !itemId || !field) return;
    const prev = btn.textContent;
    btn.disabled = true;
    btn.textContent = '解析中…';
    try {
      const resp = await fetch('/api/direct-credentials/resolve', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ browser_id: browserId, item_id: itemId, field, target, reason: 'center-ui-copy' })
      });
      if (!resp.ok) throw new Error('HTTP ' + resp.status);
      const data = await resp.json();
      if (!data.value) throw new Error('empty');
      await navigator.clipboard.writeText(data.value);
      btn.textContent = field === 'totp' && data.expires_in_seconds ? `已复制 (${data.expires_in_seconds}s)` : '已复制';
    } catch {
      btn.textContent = '解析失败';
    } finally {
      btn.disabled = false;
      setTimeout(() => { btn.textContent = prev; }, 1800);
    }
  });

  // 13. Node-Aware Engine, Display Driver & OS Persona Picker ([data-node-caps-form])
  const osPersonaWarningText = (goos, persona) => {
    const mapGOOS = { darwin: 'macos', windows: 'windows', linux: 'linux' };
    const nativePersona = mapGOOS[goos] || '';
    if (!nativePersona || !persona || nativePersona === persona) return '';
    const hostLabel = { darwin: 'macOS', windows: 'Windows', linux: 'Linux' }[goos] || goos;
    const personaLabel = { macos: 'macOS', windows: 'Windows', linux: 'Linux' }[persona] || persona;
    return `跨平台人格提示：目标节点底层系统为 ${hostLabel}，但实例选择了 ${personaLabel} 人格；JS/UA/ClientHints 按 ${personaLabel} 伪装，底层 TCP/IP 协议栈与系统字体栅格仍为 ${hostLabel}（强风控站点建议对齐同系统节点）。`;
  };

  document.querySelectorAll('[data-node-caps-form]').forEach(form => {
    const nodeSel = form.querySelector('[data-node-select]');
    const engineSel = form.querySelector('[data-node-engine-select]');
    const driverSel = form.querySelector('[data-node-driver-select]');
    const personaSel = form.querySelector('[data-os-persona-select], select[name="os_persona"]');
    const engineHint = form.querySelector('[data-node-engine-hint]');
    const driverHint = form.querySelector('[data-node-driver-hint]');
    const personaWarn = form.querySelector('[data-os-persona-warn]');
    const pureWrap = form.querySelector('[data-direct-pure-wrap]');
    const pureInput = form.querySelector('[data-direct-pure-input]');
    if (!nodeSel && !form.dataset.nodeGoos) return;

    const syncCaps = () => {
      const opt = nodeSel?.selectedOptions && nodeSel.selectedOptions[0];
      let caps = { engines: [], drivers: [], goos: form.dataset.nodeGoos || '' };
      if (opt) {
        try { caps = JSON.parse(opt.dataset.nodeCaps || '{}'); } catch {}
      }
      const engines = Array.isArray(caps.engines) ? caps.engines : [];
      const drivers = Array.isArray(caps.drivers) ? caps.drivers : [];
      const nodeGOOS = caps.goos || form.dataset.nodeGoos || '';
      const activePersona = personaSel?.value || form.dataset.browserOsPersona || '';
      if (personaWarn) {
        const msg = osPersonaWarningText(nodeGOOS, activePersona);
        personaWarn.hidden = !msg;
        personaWarn.textContent = msg;
      }

      if (engineSel && nodeSel) {
        const versionByEngine = new Map();
        engines.forEach(item => {
          if (item && item.Engine && !versionByEngine.has(item.Engine)) {
            versionByEngine.set(item.Engine, item.Version || '');
          }
        });
        const known = versionByEngine.size > 0;
        let firstEnabled = '';
        [...engineSel.options].forEach(o => {
          const base = o.dataset.baseLabel || o.textContent;
          const installed = !known || versionByEngine.has(o.value);
          o.disabled = !installed;
          if (!known) {
            o.textContent = base;
          } else if (installed) {
            const ver = versionByEngine.get(o.value);
            o.textContent = ver ? `${base} · ${ver}` : `${base} · 已安装`;
          } else {
            o.textContent = `${base}（当前节点未安装）`;
          }
          if (!o.disabled && !firstEnabled) firstEnabled = o.value;
        });
        if (engineSel.selectedOptions[0]?.disabled && firstEnabled) engineSel.value = firstEnabled;
        if (engineHint) {
          engineHint.textContent = known
            ? `已按所选节点过滤（已装：${[...versionByEngine.entries()].map(([k, v]) => v ? `${k} ${v}` : k).join(' / ')}）`
            : '该节点尚未上报已装引擎列表，启动前请确认本机已安装对应内核。';
        }
      }

      if (driverSel && nodeSel) {
        const known = drivers.length > 0;
        const allowed = new Set(drivers);
        let firstEnabled = '';
        [...driverSel.options].forEach(o => {
          const base = o.dataset.baseLabel || o.textContent;
          const ok = !known || allowed.has(o.value);
          o.disabled = !ok;
          o.textContent = ok ? base : `${base}（当前节点未启用）`;
          if (!o.disabled && !firstEnabled) firstEnabled = o.value;
        });
        if (driverSel.selectedOptions[0]?.disabled && firstEnabled) driverSel.value = firstEnabled;
        if (driverHint) {
          driverHint.textContent = known
            ? `当前节点可用驱动：${drivers.join(' / ')}`
            : '该节点尚未上报可用显示驱动。';
        }
      }

      if (pureWrap) {
        const isDirect = driverSel ? driverSel.value === 'direct' : false;
        pureWrap.hidden = !isDirect;
        if (!isDirect && pureInput) pureInput.checked = false;
      }
    };

    nodeSel?.addEventListener('change', syncCaps);
    driverSel?.addEventListener('change', syncCaps);
    personaSel?.addEventListener('change', syncCaps);
    syncCaps();
  });

  // 13. Center Node Online Engine Installer & Live Progress ([data-engine-installer])
  document.querySelectorAll('[data-engine-installer]').forEach(root => {
    const statusURL = root.dataset.statusUrl || '';
    const installURL = root.dataset.installUrl || '';
    const cancelURL = root.dataset.cancelUrl || '';
    const deleteURL = root.dataset.deleteUrl || '';
    const checkUpdatesURL = root.dataset.checkUpdatesUrl || '';
    const csrf = root.dataset.csrf || '';
    const online = root.dataset.online === '1';
    const cards = [...root.querySelectorAll('[data-engine-card]')];
    const checkBtn = root.querySelector('[data-check-updates-btn]');
    const checkStatusEl = root.querySelector('[data-check-updates-status]');
    const tablePanel = document.querySelector('[data-engine-table-panel]');
    const tableWrap = tablePanel?.querySelector('[data-engine-table-wrap]');
    const countEl = tablePanel?.querySelector('[data-engine-count]');
    let pollTimer = null;
    let lastEnginesSig = '';
    const latestUpstream = new Map();
    const latestRelations = new Map();
    const checkedInstalled = new Map();
    const installedVersions = new Map();
    cards.forEach(card => {
      if (card.dataset.installedVersion) installedVersions.set(card.dataset.engineCard, card.dataset.installedVersion);
    });

    const fmtBytes = bytes => {
      const n = Number(bytes) || 0;
      if (n >= 1073741824) return `${(n / 1073741824).toFixed(2)} GB`;
      if (n >= 1048576) return `${(n / 1048576).toFixed(1)} MB`;
      if (n >= 1024) return `${(n / 1024).toFixed(0)} KB`;
      return `${n} B`;
    };
    const fmtETA = sec => {
      if (!Number.isFinite(sec) || sec <= 0) return '';
      if (sec < 60) return `剩余 ${Math.ceil(sec)}s`;
      const m = Math.floor(sec / 60);
      const s = Math.ceil(sec % 60);
      return `剩余 ${m}m${s < 10 ? '0' : ''}${s}s`;
    };
    const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
    const fmtTime = ts => {
      if (!ts) return '—';
      const d = new Date(ts * 1000);
      const pad = n => String(n).padStart(2, '0');
      return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}`;
    };

    cards.forEach(card => {
      const approxEl = card.querySelector('[data-approx-text]');
      const approxBytes = Number(card.dataset.approxBytes || 0);
      if (approxEl && approxBytes > 0) approxEl.textContent = `约 ${fmtBytes(approxBytes)}`;
    });

    const stageOrder = ['downloading', 'verifying', 'extracting', 'registering'];
    const stageLabels = {
      downloading: '下载中',
      verifying: '校验 SHA-256',
      extracting: '解压部署中',
      registering: '自动登记中',
      done: '安装完成',
      failed: '安装失败',
      cancelled: '已取消'
    };

    const renderEngineTable = engines => {
      if (!Array.isArray(engines)) return;
      const sig = JSON.stringify(engines.map(e => [e.engine, e.version, e.goos, e.goarch, e.install_dir, e.installed_at]));
      if (sig === lastEnginesSig) return;
      lastEnginesSig = sig;
      if (countEl) countEl.textContent = String(engines.length);
      if (tableWrap) {
        if (!engines.length) {
          tableWrap.innerHTML = '<div class="empty-state"><strong>该节点尚未登记任何引擎</strong><p>可在下方「在线一键安装」拉取上游预编译内核，或在「手动登记本地目录」挂载宿主机已有目录。</p></div>';
        } else {
          const rows = engines.map(rec => `<tr>
            <td><span class="badge">${esc(rec.engine)}</span></td>
            <td class="mono">${esc(rec.version)}</td>
            <td class="mono">${esc(rec.goos)}/${esc(rec.goarch)}</td>
            <td class="mono">${esc(rec.install_dir)}</td>
            <td class="mono">${esc(fmtTime(rec.installed_at))}</td>
            <td><form method="post" action="${esc(deleteURL)}" style="margin:0">
              <input type="hidden" name="csrf" value="${esc(csrf)}">
              <input type="hidden" name="engine" value="${esc(rec.engine)}">
              <input type="hidden" name="version" value="${esc(rec.version)}">
              <input type="hidden" name="goos" value="${esc(rec.goos)}">
              <input type="hidden" name="goarch" value="${esc(rec.goarch)}">
              <button type="submit" class="btn-danger btn-sm"${online ? '' : ' disabled'}>移除登记</button>
            </form></td>
          </tr>`).join('');
          tableWrap.innerHTML = `<div class="table-wrap"><table class="data-table"><thead><tr><th>引擎</th><th>版本</th><th>架构</th><th>安装目录</th><th>登记时间</th><th>操作</th></tr></thead><tbody>${rows}</tbody></table></div>`;
        }
      }
      const verByEngine = new Map();
      engines.forEach(rec => verByEngine.set(rec.engine, rec.version || '已安装'));
      cards.forEach(card => {
        const eng = card.dataset.engineCard;
        const ver = verByEngine.get(eng);
        const badge = card.querySelector('[data-engine-installed-badge]');
        if (badge) {
          badge.className = ver ? 'badge success' : 'badge';
          badge.textContent = ver ? `已安装 ${ver}` : '未安装';
        }
      });
    };

    const renderJob = (card, job, installedVer) => {
      const box = card.querySelector('[data-engine-progress]');
      const badge = card.querySelector('[data-prog-badge]');
      const metrics = card.querySelector('[data-prog-metrics]');
      const track = card.querySelector('[data-prog-track]');
      const bar = card.querySelector('[data-prog-bar]');
      const errEl = card.querySelector('[data-prog-error]');
      const installBtn = card.querySelector('[data-engine-install-btn]');
      const installLabel = card.querySelector('[data-install-btn-label]');
      const cancelBtn = card.querySelector('[data-engine-cancel-btn]');
      const stepEls = [...card.querySelectorAll('[data-step]')];

      if (!job || !job.stage) {
        if (box) box.hidden = true;
        if (cancelBtn) cancelBtn.hidden = true;
        if (installBtn) installBtn.disabled = !online;
        if (installLabel) installLabel.textContent = installedVer ? '重新安装 / 更新' : '一键安装';
        return;
      }

      if (box) box.hidden = false;
      const stage = job.stage;
      const pct = Math.max(0, Math.min(100, Number(job.percent) || 0));
      if (track) track.setAttribute('aria-valuenow', String(pct));
      if (bar) {
        bar.style.width = `${stage === 'done' ? 100 : pct}%`;
        bar.className = 'eng-prog-bar'
          + (stage === 'done' ? ' is-done' : '')
          + (stage === 'failed' ? ' is-failed' : '')
          + (stage === 'cancelled' ? ' is-cancelled' : '');
      }
      if (badge) {
        const tone = stage === 'done' ? 'success' : (stage === 'failed' ? 'danger' : (stage === 'cancelled' ? '' : 'info'));
        badge.className = tone ? `badge ${tone}` : 'badge';
        const suffix = (stage === 'downloading' || stage === 'extracting') ? ` · ${pct}%` : '';
        badge.textContent = (stageLabels[stage] || stage) + suffix;
      }
      if (metrics) {
        if (stage === 'downloading') {
          const parts = [job.total_bytes > 0 ? `${fmtBytes(job.downloaded_bytes)} / ${fmtBytes(job.total_bytes)}` : fmtBytes(job.downloaded_bytes)];
          if (job.speed_bps > 0) parts.push(`${fmtBytes(job.speed_bps)}/s`);
          if (job.speed_bps > 0 && job.total_bytes > job.downloaded_bytes) {
            const eta = fmtETA((job.total_bytes - job.downloaded_bytes) / job.speed_bps);
            if (eta) parts.push(eta);
          }
          metrics.textContent = parts.join(' · ');
        } else if (stage === 'verifying') {
          metrics.textContent = '正在核验压缩包 SHA-256…';
        } else if (stage === 'extracting') {
          const files = job.total_files > 0 ? `${job.extracted_files}/${job.total_files} 文件` : `${job.extracted_files} 文件`;
          metrics.textContent = `${files} · ${fmtBytes(job.extracted_bytes)}`;
        } else if (stage === 'registering') {
          metrics.textContent = '写入 node.db 并同步中心…';
        } else if (stage === 'done') {
          metrics.textContent = job.sha256_verified ? `v${job.version} · SHA-256 已校验` : `v${job.version} · 已完成登记`;
        } else {
          metrics.textContent = '';
        }
      }

      const activeIdx = stageOrder.indexOf(stage);
      stepEls.forEach((el, idx) => {
        el.classList.remove('is-active', 'is-done', 'is-failed');
        if (stage === 'done') {
          el.classList.add('is-done');
        } else if (stage === 'failed') {
          if (idx === Math.max(0, activeIdx)) el.classList.add('is-failed');
        } else if (activeIdx >= 0) {
          if (idx < activeIdx) el.classList.add('is-done');
          if (idx === activeIdx) el.classList.add('is-active');
        }
      });

      if (errEl) {
        const msg = job.error || '';
        errEl.hidden = !msg;
        errEl.textContent = msg;
      }
      if (installBtn) installBtn.disabled = !online || !!job.active;
      if (installLabel) {
        if (job.active) installLabel.textContent = '安装中…';
        else if (stage === 'failed') installLabel.textContent = '重试安装';
        else installLabel.textContent = installedVer ? '重新安装 / 更新' : '一键安装';
      }
      if (cancelBtn) {
        cancelBtn.hidden = !job.active;
        cancelBtn.disabled = !job.active;
      }
    };

    const stopPolling = () => {
      if (pollTimer) {
        clearInterval(pollTimer);
        pollTimer = null;
      }
    };
    const startPolling = () => {
      if (pollTimer || !statusURL || !online) return;
      pollTimer = setInterval(fetchStatus, 1000);
    };

    const normVer = v => String(v || '').trim().replace(/^[vV]/, '');

    const resolveRelation = (eng, installedVer, rel) => {
      if (!installedVer || !rel || !rel.version) return '';
      if (normVer(installedVer) === normVer(rel.version)) return 'up_to_date';
      if (latestRelations.has(eng) && checkedInstalled.get(eng) === installedVer) {
        return latestRelations.get(eng);
      }
      return 'update_patch';
    };

    const renderUpstreamUpdate = (card, activeJob) => {
      const eng = card.dataset.engineCard;
      const bar = card.querySelector('[data-engine-update-bar]');
      const textEl = card.querySelector('[data-update-text]');
      const linkEl = card.querySelector('[data-update-link]');
      const upgradeBtn = card.querySelector('[data-upgrade-btn]');
      const upgradeLabel = card.querySelector('[data-upgrade-btn-label]');
      const rel = latestUpstream.get(eng);
      if (!bar || !rel) return;

      bar.hidden = false;
      bar.classList.remove('is-available', 'is-major', 'is-custom', 'is-latest', 'is-error');
      if (linkEl) {
        linkEl.hidden = !rel.release_url;
        if (rel.release_url) linkEl.href = rel.release_url;
      }
      if (rel.error) {
        bar.classList.add('is-error');
        if (textEl) textEl.textContent = `检查上游失败：${rel.error}`;
        if (upgradeBtn) upgradeBtn.hidden = true;
        return;
      }

      const installedVer = installedVersions.get(eng) || '';
      const defaultVer = card.dataset.defaultVersion || '';
      const sizeHint = rel.size_bytes > 0 ? `（约 ${fmtBytes(rel.size_bytes)}）` : '';

      if (!installedVer) {
        if (normVer(rel.version) === normVer(defaultVer)) {
          bar.classList.add('is-latest');
          if (textEl) textEl.textContent = `上游最新 v${rel.version}${sizeHint}（与下方一键安装一致）`;
          if (upgradeBtn) upgradeBtn.hidden = true;
          return;
        }
        bar.classList.add('is-available');
        if (textEl) textEl.textContent = `发现上游新版 v${rel.version}${sizeHint}`;
        if (upgradeBtn) {
          upgradeBtn.className = 'btn-primary btn-sm';
          upgradeBtn.hidden = false;
          upgradeBtn.disabled = !online || !!activeJob?.active;
        }
        if (upgradeLabel) upgradeLabel.textContent = `安装新版 v${rel.version}`;
        return;
      }

      const relation = resolveRelation(eng, installedVer, rel);
      if (relation === 'up_to_date') {
        bar.classList.add('is-latest');
        if (textEl) textEl.textContent = `上游最新 v${rel.version} · 当前已是最新`;
        if (upgradeBtn) upgradeBtn.hidden = true;
        return;
      }
      if (relation === 'ahead') {
        bar.classList.add('is-latest');
        if (textEl) textEl.textContent = `上游最新 v${rel.version} · 当前版本（${installedVer}）高于上游，无需降级`;
        if (upgradeBtn) upgradeBtn.hidden = true;
        return;
      }
      if (relation === 'custom') {
        bar.classList.add('is-custom');
        if (textEl) textEl.textContent = `上游最新 v${rel.version}${sizeHint}（当前为自定义版本 ${installedVer}，可按需切换）`;
        if (upgradeBtn) {
          upgradeBtn.className = 'btn-quiet btn-sm';
          upgradeBtn.hidden = false;
          upgradeBtn.disabled = !online || !!activeJob?.active;
        }
        if (upgradeLabel) upgradeLabel.textContent = `切换为上游 v${rel.version}`;
        return;
      }
      if (relation === 'update_major') {
        bar.classList.add('is-major');
        if (textEl) textEl.textContent = `发现跨主版本新版 v${rel.version}${sizeHint}（当前 ${installedVer} · 同协议兼容，建议升级后跑一次 FP5 体检）`;
        if (upgradeBtn) {
          upgradeBtn.className = 'btn-primary btn-sm';
          upgradeBtn.hidden = false;
          upgradeBtn.disabled = !online || !!activeJob?.active;
        }
        if (upgradeLabel) upgradeLabel.textContent = `一键升级至 v${rel.version}`;
        return;
      }

      bar.classList.add('is-available');
      if (textEl) textEl.textContent = `发现同主版本新版 v${rel.version}${sizeHint}（当前 ${installedVer}）`;
      if (upgradeBtn) {
        upgradeBtn.className = 'btn-primary btn-sm';
        upgradeBtn.hidden = false;
        upgradeBtn.disabled = !online || !!activeJob?.active;
      }
      if (upgradeLabel) upgradeLabel.textContent = `一键升级至 v${rel.version}`;
    };

    const applyStatus = payload => {
      if (!payload) return;
      if (Array.isArray(payload.engines)) {
        renderEngineTable(payload.engines);
        installedVersions.clear();
        payload.engines.forEach(e => installedVersions.set(e.engine, e.version || '已安装'));
      }
      const jobs = payload.jobs || {};
      let anyActive = false;
      cards.forEach(card => {
        const eng = card.dataset.engineCard;
        const job = jobs[eng];
        if (job?.active) anyActive = true;
        renderJob(card, job, installedVersions.get(eng));
        renderUpstreamUpdate(card, job);
      });
      if (anyActive) startPolling();
      else stopPolling();
    };

    const fetchStatus = async () => {
      if (!statusURL || !online) return;
      try {
        const resp = await fetch(statusURL, { headers: { Accept: 'application/json' }, cache: 'no-store' });
        if (!resp.ok) return;
        applyStatus(await resp.json());
      } catch {}
    };

    const submitInstall = async (card, params) => {
      if (!installURL || !online) return;
      const errEl = card.querySelector('[data-prog-error]');
      const box = card.querySelector('[data-engine-progress]');
      try {
        const resp = await fetch(installURL, {
          method: 'POST',
          headers: { Accept: 'application/json', 'X-Requested-With': 'fetch', 'Content-Type': 'application/x-www-form-urlencoded' },
          body: params.toString()
        });
        const data = await resp.json().catch(() => ({}));
        if (!resp.ok) {
          if (box) box.hidden = false;
          if (errEl) {
            errEl.hidden = false;
            errEl.textContent = data.error || `启动安装失败（HTTP ${resp.status}）`;
          }
          return;
        }
        renderJob(card, data, installedVersions.get(card.dataset.engineCard) || '');
        renderUpstreamUpdate(card, data);
        startPolling();
        fetchStatus();
      } catch (err) {
        if (box) box.hidden = false;
        if (errEl) {
          errEl.hidden = false;
          errEl.textContent = `网络请求失败：${err?.message || err}`;
        }
      }
    };

    const checkUpdates = async (force = true) => {
      if (!checkUpdatesURL || !checkBtn) return;
      checkBtn.disabled = true;
      if (checkStatusEl && force) {
        checkStatusEl.hidden = false;
        checkStatusEl.textContent = '正在查询上游 GitHub Releases…';
      }
      try {
        const query = force ? '?force=1' : '';
        const resp = await fetch(`${checkUpdatesURL}${query}`, { headers: { Accept: 'application/json' }, cache: 'no-store' });
        const payload = await resp.json().catch(() => ({}));
        if (!resp.ok) {
          if (checkStatusEl && force) checkStatusEl.textContent = payload.error || `检查失败（HTTP ${resp.status}）`;
          return;
        }
        const releases = payload.releases || {};
        const relations = payload.relations || {};
        let updates = 0;
        let failures = 0;
        cards.forEach(card => {
          const eng = card.dataset.engineCard;
          const rel = releases[eng];
          if (!rel) return;
          latestUpstream.set(eng, rel);
          const installedVer = installedVersions.get(eng) || '';
          if (relations[eng]) {
            latestRelations.set(eng, relations[eng]);
            checkedInstalled.set(eng, installedVer);
          } else {
            latestRelations.delete(eng);
            checkedInstalled.delete(eng);
          }
          if (rel.error) {
            failures++;
          } else {
            const defaultVer = card.dataset.defaultVersion || '';
            const relState = installedVer ? resolveRelation(eng, installedVer, rel) : '';
            if ((installedVer && (relState === 'update_patch' || relState === 'update_major')) || (!installedVer && normVer(rel.version) !== normVer(defaultVer))) {
              updates++;
            }
          }
          renderUpstreamUpdate(card, null);
        });
        if (checkStatusEl) {
          checkStatusEl.hidden = false;
          if (failures > 0 && updates === 0) checkStatusEl.textContent = `部分上游查询失败（${failures} 项）`;
          else if (updates > 0) checkStatusEl.textContent = `发现 ${updates} 个上游新版本`;
          else checkStatusEl.textContent = '已核验上游：当前无需升级';
        }
      } catch (err) {
        if (checkStatusEl && force) checkStatusEl.textContent = `检查上游失败：${err?.message || err}`;
      } finally {
        checkBtn.disabled = false;
      }
    };

    checkBtn?.addEventListener('click', () => checkUpdates(true));
    if (root.dataset.hasCachedUpdates === '1') {
      checkUpdates(false);
    }

    cards.forEach(card => {
      const eng = card.dataset.engineCard;
      const form = card.querySelector('[data-engine-form]');
      const cancelBtn = card.querySelector('[data-engine-cancel-btn]');
      const upgradeBtn = card.querySelector('[data-upgrade-btn]');

      form?.addEventListener('submit', async e => {
        if (!installURL || !online) return;
        e.preventDefault();
        await submitInstall(card, new URLSearchParams(new FormData(form)));
      });

      upgradeBtn?.addEventListener('click', async () => {
        const rel = latestUpstream.get(eng);
        if (!rel || rel.error || !rel.url) return;
        const proxyInput = form?.querySelector('input[name="proxy_url"]');
        const params = new URLSearchParams({
          csrf,
          engine: eng,
          version: rel.version || '',
          url: rel.url,
          sha256: rel.sha256 || ''
        });
        if (proxyInput?.value.trim()) params.set('proxy_url', proxyInput.value.trim());
        await submitInstall(card, params);
      });

      cancelBtn?.addEventListener('click', async () => {
        if (!cancelURL || !online) return;
        cancelBtn.disabled = true;
        const body = new URLSearchParams({ csrf, engine: eng });
        try {
          await fetch(cancelURL, {
            method: 'POST',
            headers: { Accept: 'application/json', 'X-Requested-With': 'fetch', 'Content-Type': 'application/x-www-form-urlencoded' },
            body: body.toString()
          });
        } finally {
          fetchStatus();
        }
      });
    });

    if (online) {
      fetchStatus();
      if (root.dataset.hasActive === '1') startPolling();
    }
  });

  // 14. System & Node Online Self-Update ([data-upgrade-box]) + DooD Base Image Pull
  document.querySelectorAll('[data-upgrade-box]').forEach(box => {
    const kind = box.dataset.upgradeKind || 'center';
    const statusURL = box.dataset.statusUrl || '';
    const initialVersion = box.dataset.currentVersion || '';
    const form = box.querySelector('[data-upgrade-form]');
    const submitBtn = box.querySelector('[data-up-submit]');
    const progBox = box.querySelector('[data-upgrade-progress]');
    const badgeEl = box.querySelector('[data-up-badge]');
    const metricsEl = box.querySelector('[data-up-metrics]');
    const trackEl = box.querySelector('[data-up-track]');
    const barEl = box.querySelector('[data-up-bar]');
    const errEl = box.querySelector('[data-up-error]');
    const steps = box.querySelectorAll('[data-step]');
    const stageOrder = ['downloading', 'verifying', 'installing', 'restarting'];
    const stageLabel = {
      downloading: '正在下载压缩包',
      verifying: '校验 SHA-256',
      installing: '校验二进制并原子替换',
      restarting: kind === 'center' ? '平滑重启中，等待恢复连接…' : '节点平滑重启中，等待重连…',
      failed: '升级失败'
    };

    const fmtBytes = n => {
      if (!n || n <= 0) return '0 B';
      const units = ['B', 'KiB', 'MiB', 'GiB'];
      let i = 0;
      let val = n;
      while (val >= 1024 && i < units.length - 1) { val /= 1024; i++; }
      return `${val >= 100 ? val.toFixed(0) : val.toFixed(1)} ${units[i]}`;
    };

    let pollTimer = null;
    let sawRestarting = false;
    let reconnectTicks = 0;
    const stopPoll = () => {
      if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
    };

    const renderStatus = st => {
      if (!st || !progBox) return;
      const stage = st.stage || '';
      if (!st.active && (!stage || stage === 'idle')) return;
      progBox.hidden = false;
      const pct = Math.max(0, Math.min(100, Number(st.percent) || 0));
      if (barEl) barEl.style.width = `${pct}%`;
      if (trackEl) trackEl.setAttribute('aria-valuenow', String(pct));
      if (badgeEl) {
        badgeEl.className = `badge ${stage === 'failed' ? 'danger' : (stage === 'restarting' ? 'success' : 'info')}`;
        badgeEl.textContent = stageLabel[stage] || stage;
      }
      if (metricsEl) {
        const parts = [];
        if (st.downloaded_bytes > 0) {
          parts.push(st.total_bytes > 0 ? `${fmtBytes(st.downloaded_bytes)} / ${fmtBytes(st.total_bytes)}` : fmtBytes(st.downloaded_bytes));
        }
        if (pct > 0) parts.push(`${pct}%`);
        if (st.sha256_verified) parts.push('SHA-256 ✓');
        metricsEl.textContent = parts.join(' · ');
      }
      const curIdx = stageOrder.indexOf(stage);
      steps.forEach(stepEl => {
        const idx = stageOrder.indexOf(stepEl.dataset.step || '');
        stepEl.classList.toggle('is-done', curIdx > idx || (stage === 'restarting' && idx <= curIdx));
        stepEl.classList.toggle('is-active', idx === curIdx && stage !== 'failed');
      });
      if (errEl) {
        errEl.hidden = !st.error;
        errEl.textContent = st.error || '';
      }
      if (submitBtn) submitBtn.disabled = !!st.active || stage === 'restarting';
      if (stage === 'restarting') sawRestarting = true;
    };

    const pollOnce = async () => {
      if (!statusURL) return;
      try {
        const resp = await fetch(statusURL, { headers: { Accept: 'application/json' }, cache: 'no-store' });
        if (!resp.ok) return;
        const payload = await resp.json();
        const st = payload.status || {};
        const caps = payload.capabilities || {};
        if (sawRestarting) {
          reconnectTicks++;
          const stage = st.stage || '';
          const centerReady = kind === 'center' && !st.active && stage !== 'restarting';
          const nodeReady = kind === 'node' && payload.online && !st.active && stage !== 'restarting' && (caps.version !== initialVersion || reconnectTicks >= 3);
          if (centerReady || nodeReady) {
            stopPoll();
            window.location.reload();
            return;
          }
          return;
        }
        renderStatus(st);
        if (!st.active && st.stage === 'failed') stopPoll();
      } catch {
        // Expected briefly while bp-center execve-restarts
      }
    };

    const startPoll = () => {
      if (pollTimer || !statusURL) return;
      pollTimer = setInterval(pollOnce, 1000);
    };

    form?.addEventListener('submit', async e => {
      e.preventDefault();
      if (submitBtn) submitBtn.disabled = true;
      sawRestarting = false;
      reconnectTicks = 0;
      try {
        const resp = await fetch(form.action, {
          method: 'POST',
          headers: { Accept: 'application/json', 'X-Requested-With': 'fetch', 'Content-Type': 'application/x-www-form-urlencoded' },
          body: new URLSearchParams(new FormData(form)).toString()
        });
        const payload = await resp.json().catch(() => ({}));
        if (!resp.ok) {
          if (progBox) progBox.hidden = false;
          if (badgeEl) { badgeEl.className = 'badge danger'; badgeEl.textContent = '启动升级失败'; }
          if (errEl) { errEl.hidden = false; errEl.textContent = payload.error || `请求失败（HTTP ${resp.status}）`; }
          if (submitBtn) submitBtn.disabled = false;
          return;
        }
        renderStatus(payload.status || { active: true, stage: 'downloading', percent: 0 });
        startPoll();
      } catch (err) {
        if (progBox) progBox.hidden = false;
        if (errEl) { errEl.hidden = false; errEl.textContent = `网络错误：${err?.message || err}`; }
        if (submitBtn) submitBtn.disabled = false;
      }
    });

    if (box.dataset.hasActive === '1') {
      pollOnce();
      startPoll();
    }
  });

  document.querySelectorAll('[data-pull-images-form]').forEach(form => {
    form.addEventListener('submit', async e => {
      e.preventDefault();
      const btn = form.querySelector('button[type="submit"]');
      const statusEl = form.querySelector('[data-pull-images-status]');
      if (btn) btn.disabled = true;
      if (statusEl) statusEl.textContent = '正在经 docker.sock 拉取最新底座镜像，请稍候…';
      try {
        const resp = await fetch(form.action, {
          method: 'POST',
          headers: { Accept: 'application/json', 'X-Requested-With': 'fetch', 'Content-Type': 'application/x-www-form-urlencoded' },
          body: new URLSearchParams(new FormData(form)).toString()
        });
        const payload = await resp.json().catch(() => ({}));
        if (!resp.ok) {
          if (statusEl) statusEl.textContent = `拉取失败：${payload.error || `HTTP ${resp.status}`}`;
          return;
        }
        const pulled = Array.isArray(payload.pulled) ? payload.pulled.join(', ') : '';
        if (statusEl) statusEl.textContent = pulled ? `已刷新镜像：${pulled}（正在更新版本显示…）` : '底座镜像已刷新（正在更新版本显示…）';
        window.setTimeout(() => window.location.reload(), 900);
      } catch (err) {
        if (statusEl) statusEl.textContent = `网络错误：${err?.message || err}`;
      } finally {
        if (btn) btn.disabled = false;
      }
    });
  });
})();
