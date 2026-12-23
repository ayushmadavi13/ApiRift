/* ApiRift Shell Interactions & Client-Side Telemetry Helpers */
(function () {
  'use strict';

  const TARGET_KEY = 'apirift.selectedTarget';
  const SCAN_KEY = 'apirift.scanState';
  const isSignedIn = document.body?.dataset.authenticated === 'true';

  function escapeHtml(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function showToast(message, tone = 'info') {
    const region = document.getElementById('toast-region');
    if (!region) return;

    const toneClasses = {
      info: 'bg-surface-elevated border-border-strong text-on-surface',
      success: 'bg-success-container border-success/40 text-on-success-container',
      warning: 'bg-warning-container border-warning/40 text-on-warning-container',
      critical: 'bg-critical-container border-critical/40 text-on-critical-container',
    };

    const toast = document.createElement('div');
    toast.className = `px-4 py-2.5 rounded border text-body-sm font-body flex items-center justify-between gap-3 ${toneClasses[tone] || toneClasses.info}`;
    toast.setAttribute('role', 'status');
    toast.innerHTML = `<span>${escapeHtml(message)}</span>`;
    region.appendChild(toast);

    setTimeout(() => {
      toast.remove();
    }, 3200);
  }

  // Mobile sidebar drawer (<1024px)
  function initSidebarDrawer() {
    const sidebar = document.getElementById('app-sidebar');
    const backdrop = document.getElementById('sidebar-backdrop');
    const openBtn = document.getElementById('open-sidebar-btn');
    const closeBtn = document.getElementById('close-sidebar-btn');

    if (!sidebar || !backdrop || !openBtn) return;

    function openDrawer() {
      sidebar.classList.remove('-translate-x-full');
      backdrop.classList.remove('hidden');
      openBtn.setAttribute('aria-expanded', 'true');
    }

    function closeDrawer() {
      sidebar.classList.add('-translate-x-full');
      backdrop.classList.add('hidden');
      openBtn.setAttribute('aria-expanded', 'false');
    }

    openBtn.addEventListener('click', openDrawer);
    if (closeBtn) closeBtn.addEventListener('click', closeDrawer);
    backdrop.addEventListener('click', closeDrawer);
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape' && !backdrop.classList.contains('hidden')) {
        closeDrawer();
      }
    });
  }

  // Target selector persisted in localStorage
  function initTargetSelector() {
    const select = document.getElementById('global-target-select');
    if (!select) return;

    const saved = localStorage.getItem(TARGET_KEY);
    if (saved && Array.from(select.options).some((o) => o.value === saved)) {
      select.value = saved;
    }

    select.addEventListener('change', () => {
      localStorage.setItem(TARGET_KEY, select.value);
      const label = select.options[select.selectedIndex]?.text || select.value;
      showToast(`Active target switched to ${label}`, 'info');
      window.dispatchEvent(new CustomEvent('apirift:target-changed', { detail: { value: select.value, label } }));
    });
  }

  // Global Search Popover (mock search index)
  function initGlobalSearch() {
    const input = document.getElementById('global-search-input');
    const box = document.getElementById('global-search-results');
    if (!input || !box) return;

    const index = [
      { id: 'VULN-1042', label: 'BOLA on Account Transfer History', sub: 'GET /api/v2/accounts/{accountId}/transfers', href: '/findings?id=VULN-1042', tag: 'CRITICAL' },
      { id: 'VULN-1039', label: 'Mass Assignment on User Role Profile', sub: 'PATCH /api/v2/users/{userId}/profile', href: '/findings?id=VULN-1039', tag: 'HIGH' },
      { id: 'VULN-1035', label: 'IDOR on Invoice PDF Download', sub: 'GET /api/v1/invoices/{invoiceId}/pdf', href: '/findings?id=VULN-1035', tag: 'HIGH' },
      { id: 'CWE-639', label: 'BOLA / IDOR Authorization Matrix', sub: 'BOLA / IDOR Scanner · User A vs User B', href: '/scan/bola', tag: 'CWE' },
      { id: 'SCN-408', label: 'NovaPay Auth Gateway Scan', sub: 'BOLA / IDOR Verification · Completed', href: '/scans', tag: 'SCAN' },
      { id: 'DISC', label: 'POST /api/v2/transfers/initiate', sub: 'API Discovery · OpenAPI', href: '/discovery', tag: 'ENDPOINT' },
    ];

    function render(query) {
      const q = query.trim().toLowerCase();
      if (!q) {
        box.classList.add('hidden');
        box.innerHTML = '';
        return;
      }

      const matches = index.filter(
        (item) =>
          item.id.toLowerCase().includes(q) ||
          item.label.toLowerCase().includes(q) ||
          item.sub.toLowerCase().includes(q)
      );

      if (!matches.length) {
        box.innerHTML = `<div class="px-4 py-3 text-body-sm text-on-surface-muted">No matching endpoints, CVEs, or finding IDs.</div>`;
        box.classList.remove('hidden');
        return;
      }

      box.innerHTML = matches
        .slice(0, 6)
        .map(
          (m) => `
          <a href="${escapeHtml(m.href)}" class="flex items-center justify-between gap-3 px-4 py-2.5 hover:bg-surface-card border-b border-border-subtle last:border-b-0">
            <div class="min-w-0">
              <p class="font-body text-body-sm text-on-surface truncate">${escapeHtml(m.label)}</p>
              <p class="font-mono text-mono-sm text-on-surface-muted truncate">${escapeHtml(m.sub)}</p>
            </div>
            <span class="px-2 py-0.5 rounded-sm bg-surface-card border border-border-subtle font-mono text-label-sm text-primary-text shrink-0">${escapeHtml(m.id)}</span>
          </a>`
        )
        .join('');
      box.classList.remove('hidden');
    }

    input.addEventListener('input', () => render(input.value));
    document.addEventListener('click', (e) => {
      if (!input.contains(e.target) && !box.contains(e.target)) {
        box.classList.add('hidden');
      }
    });
  }

  // Notifications popover
  function initNotifications() {
    const btn = document.getElementById('notifications-btn');
    const pop = document.getElementById('notifications-popover');
    const clearBtn = document.getElementById('clear-notifications-btn');
    const count = document.getElementById('notifications-count');
    if (!btn || !pop) return;

    btn.addEventListener('click', () => {
      const profileMenu = document.getElementById('profile-dropdown-menu');
      const profileBtn = document.getElementById('topbar-avatar-btn');
      if (profileMenu && !profileMenu.classList.contains('hidden')) {
        profileMenu.classList.add('hidden');
        if (profileBtn) profileBtn.setAttribute('aria-expanded', 'false');
      }
      const open = !pop.classList.contains('hidden');
      pop.classList.toggle('hidden', open);
      btn.setAttribute('aria-expanded', String(!open));
    });

    if (clearBtn && count) {
      clearBtn.addEventListener('click', () => {
        count.textContent = '0';
        count.classList.add('hidden');
        pop.classList.add('hidden');
        btn.setAttribute('aria-expanded', 'false');
        showToast('All telemetry notifications marked read', 'success');
      });
    }

    document.addEventListener('click', (e) => {
      if (!btn.contains(e.target) && !pop.contains(e.target)) {
        pop.classList.add('hidden');
        btn.setAttribute('aria-expanded', 'false');
      }
    });
  }

  // Documentation modal & logout demo
  function initModalsAndFooter() {
    const openDocs = document.getElementById('open-docs-btn');
    const docsModal = document.getElementById('docs-modal');
    if (openDocs && docsModal) {
      openDocs.addEventListener('click', () => {
        docsModal.classList.remove('hidden');
        docsModal.classList.add('flex');
      });
    }

    document.querySelectorAll('[data-close-modal]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const target = document.getElementById(btn.getAttribute('data-close-modal'));
        if (target) {
          target.classList.add('hidden');
          target.classList.remove('flex');
        }
      });
    });

    // Server-provided auth state drives top-bar controls and status dot
    const signInBtn = document.getElementById('topbar-signin-btn');
    const profileWrapper = document.getElementById('topbar-profile-wrapper');
    const statusDot = document.getElementById('system-status-dot');
    const statusLabel = document.getElementById('system-status-label');
    const loginModal = document.getElementById('login-modal');
    const loginStatusEl = document.getElementById('modal-login-status');
    const profileBtn = document.getElementById('topbar-avatar-btn');
    const profileMenu = document.getElementById('profile-dropdown-menu');
    const profileModal = document.getElementById('profile-modal');
    const logoutConfirmModal = document.getElementById('logout-confirm-modal');

    function openModal(modal) {
      if (!modal) return;
      modal.classList.remove('hidden');
      modal.classList.add('flex');
    }

    function closeModal(modal) {
      if (!modal) return;
      modal.classList.add('hidden');
      modal.classList.remove('flex');
    }

    function renderAuthAndStatus() {
      if (signInBtn) {
        signInBtn.classList.toggle('hidden', isSignedIn);
        signInBtn.classList.toggle('inline-flex', !isSignedIn);
      }
      if (profileWrapper) {
        profileWrapper.classList.toggle('hidden', !isSignedIn);
      }
      if (statusDot) {
        statusDot.className = `inline-block w-2 h-2 rounded-full shrink-0 ${isSignedIn ? 'bg-success' : 'bg-on-surface-muted'}`;
        statusDot.setAttribute('aria-label', isSignedIn ? 'System online' : 'System offline');
      }
      if (statusLabel) {
        statusLabel.textContent = isSignedIn ? 'Online' : 'Offline';
        statusLabel.className = `font-mono text-mono-sm ${isSignedIn ? 'text-on-success-container' : 'text-on-surface-muted'}`;
      }
    }

    renderAuthAndStatus();

    if (signInBtn) {
      signInBtn.addEventListener('click', () => {
        if (loginStatusEl) {
          loginStatusEl.textContent = '';
          loginStatusEl.classList.add('hidden');
        }
        openModal(loginModal);
      });
    }

    function closeProfileMenu(restoreFocus = false) {
      if (!profileMenu || !profileBtn) return;
      if (!profileMenu.classList.contains('hidden')) {
        profileMenu.classList.add('hidden');
        profileBtn.setAttribute('aria-expanded', 'false');
        if (restoreFocus) profileBtn.focus();
      }
    }

    function openProfileMenu() {
      if (!profileMenu || !profileBtn) return;
      const notifPop = document.getElementById('notifications-popover');
      const notifBtn = document.getElementById('notifications-btn');
      if (notifPop && !notifPop.classList.contains('hidden')) {
        notifPop.classList.add('hidden');
        if (notifBtn) notifBtn.setAttribute('aria-expanded', 'false');
      }
      profileMenu.classList.remove('hidden');
      profileBtn.setAttribute('aria-expanded', 'true');
    }

    if (profileBtn && profileMenu) {
      const menuItems = Array.from(profileMenu.querySelectorAll('[role="menuitem"]'));

      profileBtn.addEventListener('click', (e) => {
        e.stopPropagation();
        if (!isSignedIn) return;
        const isOpen = !profileMenu.classList.contains('hidden');
        if (isOpen) {
          closeProfileMenu(false);
        } else {
          openProfileMenu();
        }
      });

      profileBtn.addEventListener('keydown', (e) => {
        if (!isSignedIn) return;
        if (e.key === 'ArrowDown' || e.key === 'Enter' || e.key === ' ') {
          if (profileMenu.classList.contains('hidden')) {
            e.preventDefault();
            openProfileMenu();
            if (menuItems[0]) menuItems[0].focus();
          }
        }
      });

      profileMenu.addEventListener('keydown', (e) => {
        const idx = menuItems.indexOf(document.activeElement);
        if (e.key === 'ArrowDown') {
          e.preventDefault();
          menuItems[(idx + 1) % menuItems.length]?.focus();
        } else if (e.key === 'ArrowUp') {
          e.preventDefault();
          menuItems[(idx - 1 + menuItems.length) % menuItems.length]?.focus();
        } else if (e.key === 'Home') {
          e.preventDefault();
          menuItems[0]?.focus();
        } else if (e.key === 'End') {
          e.preventDefault();
          menuItems[menuItems.length - 1]?.focus();
        } else if (e.key === 'Escape') {
          e.preventDefault();
          closeProfileMenu(true);
        }
      });

      document.addEventListener('click', (e) => {
        if (!profileBtn.contains(e.target) && !profileMenu.contains(e.target)) {
          closeProfileMenu(false);
        }
      });
    }

    document.getElementById('profile-menu-view-btn')?.addEventListener('click', () => {
      closeProfileMenu(false);
      openModal(profileModal);
    });

    document.getElementById('profile-menu-help-btn')?.addEventListener('click', () => {
      closeProfileMenu(false);
      openModal(docsModal);
    });

    document.getElementById('profile-menu-logout-btn')?.addEventListener('click', () => {
      closeProfileMenu(false);
      openModal(logoutConfirmModal);
    });

    document.addEventListener('keydown', (e) => {
      if (e.key !== 'Escape') return;
      if (profileMenu && !profileMenu.classList.contains('hidden')) {
        closeProfileMenu(true);
        return;
      }
      [profileModal, logoutConfirmModal, docsModal, loginModal].forEach((m) => {
        if (m && !m.classList.contains('hidden')) closeModal(m);
      });
    });
  }

  // Simulated Live Scan Progress Timer driving top-bar pill and optional page progress bars
  let scanTimerId = null;
  function getScanState() {
    try {
      const raw = sessionStorage.getItem(SCAN_KEY);
      if (raw) return JSON.parse(raw);
    } catch (_) {}
    return { active: true, pct: 68, label: 'BOLA / IDOR Sweep' };
  }

  function saveScanState(state) {
    try {
      sessionStorage.setItem(SCAN_KEY, JSON.stringify(state));
    } catch (_) {}
  }

  function renderScanPill(state) {
    const pill = document.getElementById('live-scan-pill');
    const label = document.getElementById('live-scan-label');
    const dot = document.getElementById('live-scan-dot');
    if (!label) return;

    if (!isSignedIn) {
      if (pill) {
        pill.className = 'hidden sm:flex items-center gap-gutter-sm px-3 py-1.5 rounded bg-surface-card border border-border-subtle hover:border-border-strong transition-colors duration-state-change';
      }
      label.textContent = 'No active scan';
      label.className = 'font-mono text-mono-sm text-on-surface-muted tabular-nums';
      if (dot) dot.className = 'w-2 h-2 rounded-full bg-on-surface-muted';
      return;
    }

    if (pill) {
      pill.className = 'hidden sm:flex items-center gap-gutter-sm px-3 py-1.5 rounded bg-secondary-container border border-secondary/30 hover:border-secondary transition-colors duration-state-change';
    }
    label.className = 'font-mono text-mono-sm text-on-secondary-container tabular-nums';
    if (state.pct >= 100) {
      label.textContent = 'Scan Complete: 100%';
      if (dot) dot.className = 'w-2 h-2 rounded-full bg-success';
    } else if (state.active) {
      label.textContent = `Scan Active: ${state.pct}%`;
      if (dot) dot.className = 'w-2 h-2 rounded-full bg-secondary';
    } else {
      label.textContent = 'No active scan';
      if (dot) dot.className = 'w-2 h-2 rounded-full bg-on-surface-muted';
    }
  }

  function startScanSimulation(scanName = 'Authorization Scan', onTick = null) {
    if (scanTimerId) {
      clearInterval(scanTimerId);
      scanTimerId = null;
    }
    if (!isSignedIn) {
      renderScanPill({ active: false, pct: 0 });
      showToast('System is Offline — sign in to run scans.', 'info');
      return;
    }
    const state = { active: true, pct: 8, label: scanName };
    saveScanState(state);
    renderScanPill(state);
    showToast(`${scanName} started.`, 'info');

    scanTimerId = setInterval(() => {
      if (!isSignedIn) {
        clearInterval(scanTimerId);
        scanTimerId = null;
        renderScanPill({ active: false, pct: 0 });
        return;
      }
      state.pct = Math.min(100, state.pct + Math.floor(Math.random() * 14 + 8));
      saveScanState(state);
      renderScanPill(state);
      window.dispatchEvent(new CustomEvent('apirift:scan-progress', { detail: { ...state } }));
      if (typeof onTick === 'function') onTick({ ...state });
      if (state.pct >= 100) {
        state.active = false;
        saveScanState(state);
        renderScanPill(state);
        clearInterval(scanTimerId);
        scanTimerId = null;
        showToast(`${scanName} completed.`, 'success');
      }
    }, 650);
  }

  function initScanPill() {
    if (!isSignedIn && scanTimerId) {
      clearInterval(scanTimerId);
      scanTimerId = null;
    }
    const state = getScanState();
    renderScanPill(state);
    const pill = document.getElementById('live-scan-pill');
    if (pill) {
      pill.addEventListener('click', () => {
        window.location.href = '/scan/bola';
      });
    }
  }

  // Reusable fetch + loading/empty/error helper for mock JSON datasets
  async function loadJson(url) {
    const res = await fetch(url, { headers: { Accept: 'application/json' } });
    if (!res.ok) throw new Error(`HTTP ${res.status} loading ${url}`);
    return res.json();
  }

  function setContainerState(container, stateName, opts = {}) {
    if (!container) return;
    if (stateName === 'loading') {
      container.innerHTML = `
        <div class="p-5 flex flex-col gap-3" aria-busy="true" aria-label="Loading telemetry">
          <div class="skeleton-line h-4 w-1/3"></div>
          <div class="skeleton-line h-4 w-full"></div>
          <div class="skeleton-line h-4 w-5/6"></div>
          <div class="skeleton-line h-4 w-2/3"></div>
        </div>`;
    } else if (stateName === 'empty') {
      container.innerHTML = `
        <div class="p-8 text-center flex flex-col items-center justify-center gap-2" role="status">
          <span class="material-symbols-outlined text-[24px] text-on-surface-muted" aria-hidden="true">${escapeHtml(opts.icon || 'inbox')}</span>
          <p class="font-title text-title-md text-on-surface">${escapeHtml(opts.title || 'No records match your filters')}</p>
          <p class="font-body text-body-sm text-on-surface-muted max-w-md">${escapeHtml(opts.description || 'Adjust filter criteria or trigger a new scan to populate telemetry.')}</p>
        </div>`;
    } else if (stateName === 'error') {
      container.innerHTML = `
        <div class="p-5 bg-critical-container/20 border border-critical/30 rounded-md flex items-center justify-between gap-4" role="alert">
          <div class="flex items-start gap-3">
            <span class="material-symbols-outlined text-[20px] text-critical-text mt-0.5" aria-hidden="true">error</span>
            <div>
              <p class="font-title text-title-md text-on-surface">${escapeHtml(opts.title || 'Failed to load telemetry')}</p>
              <p class="font-body text-body-sm text-on-surface-muted mt-0.5">${escapeHtml(opts.description || 'Unable to parse mock JSON dataset.')}</p>
            </div>
          </div>
        </div>`;
    }
  }

  window.ApiRift = {
    escapeHtml,
    showToast,
    startScanSimulation,
    loadJson,
    setContainerState,
  };

  function initLoginAndCreatePage() {
    const authCard = document.getElementById('auth-card');
    const createForm = document.getElementById('page-create-form');
    const loginForm = document.getElementById('page-login-form');
    const subtitle = document.getElementById('auth-page-subtitle');
    if (!createForm || !loginForm) return;

    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    const passphraseComplexityRegex = /^(?=.*\d)(?=.*[a-z])(?=.*[A-Z])(?=.*[^A-Za-z0-9\s]).{12,128}$/;
    const touchedFields = new WeakSet();
    const announcedFields = new WeakSet();

    // Shared polite live region for announcing blur-time validation feedback
    const announcer = document.createElement('div');
    announcer.setAttribute('aria-live', 'polite');
    announcer.className = 'visually-hidden';
    document.body.appendChild(announcer);
    let announceTimer = null;
    let lastAnnouncedEl = null;

    function announceError(input, message) {
      if (!message) return;
      const labelText = input.labels?.[0]?.textContent?.replace('*', '').trim() || '';
      clearTimeout(announceTimer);
      announcer.textContent = '';
      lastAnnouncedEl = input;
      announceTimer = setTimeout(() => {
        announcer.textContent = labelText ? `${labelText}: Error: ${message}` : `Error: ${message}`;
      }, 450);
    }

    function linkError(input, shown) {
      const errorId = input.dataset.error;
      if (!errorId) return;
      const ids = (input.getAttribute('aria-describedby') || '')
        .split(/\s+/)
        .filter((id) => id && id !== errorId);
      if (shown) ids.push(errorId);
      if (ids.length) {
        input.setAttribute('aria-describedby', ids.join(' '));
      } else {
        input.removeAttribute('aria-describedby');
      }
    }

    function setFieldError(input, message, announce = false) {
      if (!input) return true;
      const errorEl = input.dataset.error ? document.getElementById(input.dataset.error) : null;
      const textEl = errorEl?.querySelector('[data-error-text]') || errorEl;

      if (message) {
        if (textEl) textEl.textContent = message;
        if (errorEl) errorEl.classList.remove('hidden');
        input.classList.remove('border-border-strong');
        input.classList.add('border-critical');
        input.setAttribute('aria-invalid', 'true');
        linkError(input, true);
        if (announce && !announcedFields.has(input)) {
          announceError(input, message);
          announcedFields.add(input);
        }
        return false;
      }

      if (textEl) textEl.textContent = '';
      if (errorEl) errorEl.classList.add('hidden');
      input.classList.remove('border-critical');
      input.classList.add('border-border-strong');
      input.setAttribute('aria-invalid', 'false');
      linkError(input, false);
      announcedFields.delete(input);
      if (lastAnnouncedEl === input) {
        clearTimeout(announceTimer);
        announcer.textContent = '';
      }
      return true;
    }

    function showAuthView(view) {
      const isCreate = view === 'create';
      createForm.classList.toggle('hidden', !isCreate);
      createForm.classList.toggle('flex', isCreate);
      loginForm.classList.toggle('hidden', isCreate);
      loginForm.classList.toggle('flex', !isCreate);
      if (subtitle) {
        subtitle.textContent = isCreate ? 'Create your operator account' : 'Operator Console Sign In';
      }
    }

    const params = new URLSearchParams(window.location.search);
    const requestedView = params.get('view');
    const serverView = authCard?.dataset.initialView || 'create';
    if (requestedView === 'signin' || requestedView === 'create') {
      showAuthView(requestedView);
    } else {
      showAuthView(serverView === 'signin' ? 'signin' : 'create');
    }

    document.getElementById('switch-to-signin-btn')?.addEventListener('click', () => showAuthView('signin'));
    document.getElementById('switch-to-create-btn')?.addEventListener('click', () => showAuthView('create'));

    document.querySelectorAll('[data-toggle-passphrase]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const input = document.getElementById(btn.getAttribute('data-toggle-passphrase'));
        if (!input) return;
        const showing = input.type === 'text';
        input.type = showing ? 'password' : 'text';
        btn.setAttribute('aria-pressed', showing ? 'false' : 'true');
        const icon = btn.querySelector('.material-symbols-outlined');
        if (icon) icon.textContent = showing ? 'visibility' : 'visibility_off';
        btn.setAttribute('aria-label', showing ? 'Show passphrase' : 'Hide passphrase');
      });
    });

    function validateCreateField(input) {
      const id = input.id;
      if (id === 'create-name') {
        const val = input.value.trim();
        if (!val) return 'Full name is required.';
        if (val.length < 2 || val.length > 120) return 'Full name must be between 2 and 120 characters.';
        return '';
      }
      if (id === 'create-email') {
        const val = input.value.trim();
        if (!val) return 'Email is required.';
        if (!emailRegex.test(val)) return 'Enter an email address in the format you@example.com.';
        return '';
      }
      if (id === 'create-password') {
        const val = input.value;
        if (!val) return 'Passphrase is required.';
        if (val.length < 12) return 'Passphrase must be at least 12 characters.';
        if (val.length > 128) return 'Passphrase must be 128 characters or fewer.';
        if (!passphraseComplexityRegex.test(val)) {
          return 'Include uppercase, lowercase, a number, and a special character.';
        }
        return '';
      }
      if (id === 'create-confirm-password') {
        const pass = document.getElementById('create-password')?.value || '';
        const val = input.value;
        if (!val) return 'Please confirm your passphrase.';
        if (val !== pass) return 'Passphrases do not match.';
        return '';
      }
      return '';
    }

    function validateLoginField(input) {
      const id = input.id;
      if (id === 'page-login-email') {
        const val = input.value.trim();
        if (!val) return 'Email is required.';
        if (!emailRegex.test(val)) return 'Enter an email address in the format you@example.com.';
        return '';
      }
      if (id === 'page-login-password') {
        if (!input.value) return 'Passphrase is required.';
        return '';
      }
      return '';
    }

    function bindPostInteractionValidation(form, validator) {
      const inputs = Array.from(form.querySelectorAll('input[data-error]'));
      inputs.forEach((input) => {
        input.addEventListener('blur', () => {
          if (!touchedFields.has(input) && !input.value) return;
          touchedFields.add(input);
          setFieldError(input, validator(input), true);
        });
        input.addEventListener('input', () => {
          touchedFields.add(input);
          const msg = validator(input);
          if (!msg || input.getAttribute('aria-invalid') === 'true') {
            setFieldError(input, msg, false);
          }
          if (input.id === 'create-password') {
            const confirmInput = document.getElementById('create-confirm-password');
            if (confirmInput && confirmInput.value) {
              setFieldError(confirmInput, validator(confirmInput), false);
            }
          }
        });
      });

      let submitting = false;
      form.addEventListener('submit', (e) => {
        if (submitting) {
          e.preventDefault();
          return;
        }
        let firstInvalid = null;
        inputs.forEach((input) => {
          touchedFields.add(input);
          const msg = validator(input);
          const ok = setFieldError(input, msg, false);
          if (!ok && !firstInvalid) firstInvalid = input;
        });

        if (firstInvalid) {
          e.preventDefault();
          firstInvalid.focus();
          return;
        }

        submitting = true;
        const submitBtn = form.querySelector('button[type="submit"]');
        if (submitBtn) {
          requestAnimationFrame(() => {
            submitBtn.disabled = true;
          });
        }
      });
    }

    bindPostInteractionValidation(createForm, validateCreateField);
    bindPostInteractionValidation(loginForm, validateLoginField);
  }

  document.addEventListener('DOMContentLoaded', () => {
    initSidebarDrawer();
    initTargetSelector();
    initGlobalSearch();
    initNotifications();
    initModalsAndFooter();
    initScanPill();
    initLoginAndCreatePage();
  });
})();
