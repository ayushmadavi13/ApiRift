/* Page-specific client-side interactions operating strictly on mock telemetry */
(function () {
  'use strict';

  function getJsonScript(id) {
    const el = document.getElementById(id);
    if (!el) return null;
    try {
      return JSON.parse(el.textContent);
    } catch (_) {
      return null;
    }
  }

  // Global telemetry state switcher (Populated / Loading / Empty / Error) for all tables & charts
  function initStateSwitchers() {
    const switchers = document.querySelectorAll('[data-state-switcher]');
    if (!switchers.length) return;

    function applyState(state) {
      document.querySelectorAll('[data-state-region]').forEach((region) => {
        region.querySelectorAll('[data-state-panel]').forEach((panel) => {
          panel.classList.toggle('hidden', panel.getAttribute('data-state-panel') !== state);
        });
      });
    }

    switchers.forEach((sel) => {
      sel.addEventListener('change', () => applyState(sel.value));
    });
  }

  // Overview Page
  function initOverviewPage() {
    const newScanBtn = document.getElementById('overview-new-scan-btn');
    const modal = document.getElementById('new-scan-modal');
    const form = document.getElementById('new-scan-form');
    if (!newScanBtn || !modal) return;

    newScanBtn.addEventListener('click', () => {
      modal.classList.remove('hidden');
      modal.classList.add('flex');
    });

    if (form) {
      form.addEventListener('submit', (e) => {
        e.preventDefault();
        const profile = document.getElementById('modal-scan-profile')?.value || 'Security Scan';
        modal.classList.add('hidden');
        modal.classList.remove('flex');
        window.ApiRift.startScanSimulation(profile);
      });
    }
  }

  // Target Management Page
  function initTargetsPage() {
    const payload = getJsonScript('targets-data-json');
    if (!payload) return;

    const cards = document.querySelectorAll('[data-target-card]');
    const nameInput = document.getElementById('target-name-input');
    const envSelect = document.getElementById('target-env-select');
    const urlInput = document.getElementById('target-url-input');
    const descInput = document.getElementById('target-desc-input');
    const scopeBadge = document.getElementById('target-scope-badge');
    const statusDot = document.getElementById('target-status-dot');
    const statusText = document.getElementById('target-status-text');
    const domainsList = document.getElementById('allowed-domains-list');
    const excludedList = document.getElementById('excluded-paths-list');
    const rateInput = document.getElementById('target-rate-input');
    const threadsInput = document.getElementById('target-threads-input');

    function renderTarget(target) {
      if (!target) return;
      if (nameInput) nameInput.value = target.name;
      if (envSelect) envSelect.value = target.environment;
      if (urlInput) urlInput.value = target.base_url;
      if (descInput) descInput.value = target.description;
      if (scopeBadge) scopeBadge.textContent = target.scope_badge;
      if (rateInput) rateInput.value = target.rate_limit;
      if (threadsInput) threadsInput.value = target.max_threads;
      if (statusDot) {
        statusDot.className = `w-2.5 h-2.5 rounded-full ${target.authorized_testing ? 'bg-success' : 'bg-warning'}`;
      }
      if (statusText) {
        statusText.textContent = target.authorized_testing ? 'Authorized for Active Testing' : 'Testing Paused by Policy';
      }
      if (domainsList) {
        const pills = target.allowed_domains
          .map((d) => `<span class="px-2.5 py-1 rounded-sm bg-secondary-container text-on-secondary-container font-mono text-mono-sm">${window.ApiRift.escapeHtml(d)}</span>`)
          .join('');
        domainsList.innerHTML = `${pills}<button id="add-domain-btn" type="button" class="px-2.5 py-1 rounded-sm bg-surface-elevated border border-border-strong text-on-surface-muted hover:text-on-surface font-label text-label-sm">+ Add Domain</button>`;
        bindAddDomain();
      }
      if (excludedList) {
        excludedList.innerHTML = target.excluded_paths
          .map((p) => `<span>${window.ApiRift.escapeHtml(p)}</span>`)
          .join('');
      }
    }

    function bindAddDomain() {
      const btn = document.getElementById('add-domain-btn');
      if (!btn || !domainsList) return;
      btn.addEventListener('click', () => {
        const domain = window.prompt('Enter authorized domain to allowlist (e.g. sandbox.acme-fintech.internal):');
        if (!domain || !domain.trim()) return;
        const span = document.createElement('span');
        span.className = 'px-2.5 py-1 rounded-sm bg-secondary-container text-on-secondary-container font-mono text-mono-sm';
        span.textContent = domain.trim();
        domainsList.insertBefore(span, btn);
        window.ApiRift.showToast(`Added ${domain.trim()} to target allowlist.`, 'success');
      });
    }
    bindAddDomain();

    cards.forEach((card) => {
      card.addEventListener('click', () => {
        const id = card.getAttribute('data-target-card');
        const target = payload.targets.find((t) => t.id === id);
        cards.forEach((c) => {
          c.classList.remove('border-primary');
          c.classList.add('border-border-subtle');
        });
        card.classList.remove('border-border-subtle');
        card.classList.add('border-primary');
        renderTarget(target);
      });
    });

    document.getElementById('validate-scope-btn')?.addEventListener('click', () => {
      window.ApiRift.showToast('Scope validated: 0 overlapping exclusions, domain allowlist intact.', 'success');
    });

    document.getElementById('save-target-btn')?.addEventListener('click', () => {
      window.ApiRift.showToast('Target policy saved to illustrative local session.', 'success');
    });

    const addBtn = document.getElementById('add-target-btn');
    const modal = document.getElementById('add-target-modal');
    const form = document.getElementById('add-target-form');
    if (addBtn && modal) {
      addBtn.addEventListener('click', () => {
        modal.classList.remove('hidden');
        modal.classList.add('flex');
      });
    }
    if (form && modal) {
      form.addEventListener('submit', (e) => {
        e.preventDefault();
        const name = document.getElementById('new-target-name')?.value?.trim();
        const url = document.getElementById('new-target-url')?.value?.trim();
        const env = document.getElementById('new-target-env')?.value || 'Staging';
        if (!name || !url) return;
        modal.classList.add('hidden');
        modal.classList.remove('flex');
        renderTarget({
          name,
          base_url: url,
          environment: env,
          scope_badge: 'Active · In Scope',
          rate_limit: 25,
          max_threads: 4,
          description: 'Newly registered authorized API target.',
          allowed_domains: [url.replace(/^https?:\/\//, '').split('/')[0]],
          excluded_paths: ['/internal/healthcheck/shutdown'],
          authorized_testing: true,
        });
        window.ApiRift.showToast(`Registered ${name} in illustrative target list.`, 'success');
      });
    }
  }

  // API Discovery Page
  function initDiscoveryPage() {
    const payload = getJsonScript('discovery-data-json');
    if (!payload) return;

    const methodSel = document.getElementById('disc-filter-method');
    const authSel = document.getElementById('disc-filter-auth');
    const typeSel = document.getElementById('disc-filter-type');
    const sourceSel = document.getElementById('disc-filter-source');
    const tbody = document.getElementById('discovery-tbody');
    const emptyBox = document.getElementById('discovery-empty-filter');
    if (!tbody) return;

    function selectEndpoint(epId) {
      const ep = payload.endpoints.find((item) => item.id === epId);
      if (!ep) return;
      document.querySelectorAll('#discovery-tbody tr').forEach((tr) => {
        const match = tr.getAttribute('data-endpoint-id') === epId;
        tr.classList.toggle('bg-primary-container/20', match);
      });
      const mEl = document.getElementById('ep-detail-method');
      const uEl = document.getElementById('ep-detail-url');
      const hEl = document.getElementById('ep-detail-headers');
      const pEl = document.getElementById('ep-detail-params');
      const rEl = document.getElementById('ep-detail-response');
      if (mEl) mEl.textContent = ep.method;
      if (uEl) uEl.textContent = ep.url;
      if (hEl) hEl.textContent = ep.headers;
      if (rEl) rEl.textContent = ep.sample_response;
      if (pEl) {
        pEl.innerHTML = ep.params
          .map(
            (p) =>
              `<div class="flex justify-between gap-2"><span class="text-secondary">${window.ApiRift.escapeHtml(p.name)} (${window.ApiRift.escapeHtml(p.in)})</span><span class="text-on-surface-muted">${window.ApiRift.escapeHtml(p.schema)}</span></div>`
          )
          .join('');
      }
    }

    function applyFilters() {
      const m = methodSel?.value || '';
      const a = authSel?.value || '';
      const t = typeSel?.value || '';
      const s = sourceSel?.value || '';
      const filtered = payload.endpoints.filter((ep) => {
        if (m && ep.method !== m) return false;
        if (a && ep.auth !== a) return false;
        if (t && ep.type !== t) return false;
        if (s && ep.source !== s) return false;
        return true;
      });

      tbody.querySelectorAll('tr').forEach((tr) => {
        const id = tr.getAttribute('data-endpoint-id');
        const visible = filtered.some((ep) => ep.id === id);
        tr.classList.toggle('hidden', !visible);
      });

      if (emptyBox) {
        emptyBox.classList.toggle('hidden', filtered.length > 0);
      }
      if (filtered.length > 0) {
        selectEndpoint(filtered[0].id);
      }
    }

    [methodSel, authSel, typeSel, sourceSel].forEach((sel) => {
      sel?.addEventListener('change', applyFilters);
    });

    tbody.addEventListener('click', (e) => {
      const btn = e.target.closest('[data-inspect-ep]');
      if (btn) selectEndpoint(btn.getAttribute('data-inspect-ep'));
    });

    document.querySelectorAll('[data-discovery-source]').forEach((card) => {
      card.addEventListener('click', () => {
        const src = card.getAttribute('data-discovery-source');
        window.ApiRift.showToast(`Selected discovery source: ${src}`, 'info');
      });
    });

    document.getElementById('run-discovery-btn')?.addEventListener('click', () => {
      window.ApiRift.startScanSimulation('API Discovery Sweep');
    });

    window.ApiRiftPages = window.ApiRiftPages || {};
    window.ApiRiftPages.resetDiscoveryFilters = function () {
      if (methodSel) methodSel.value = '';
      if (authSel) authSel.value = '';
      if (typeSel) typeSel.value = '';
      if (sourceSel) sourceSel.value = '';
      applyFilters();
    };
  }

  // Request History Page
  function initHistoryPage() {
    const payload = getJsonScript('history-data-json');
    if (!payload) return;

    let activeReq = payload.requests[0];
    let reqTab = 'json';
    let resTab = 'json';

    function renderInspector() {
      if (!activeReq) return;
      const reqLine = document.getElementById('req-pane-line');
      const reqBody = document.getElementById('req-pane-body');
      const reqMethod = document.getElementById('req-pane-method');
      const resLine = document.getElementById('res-pane-line');
      const resBody = document.getElementById('res-pane-body');
      const resStatus = document.getElementById('res-pane-status');

      if (reqMethod) reqMethod.textContent = activeReq.method;
      if (reqLine) reqLine.textContent = activeReq.request_line;
      if (reqBody) {
        if (reqTab === 'headers') reqBody.textContent = activeReq.request_headers;
        else if (reqTab === 'raw') reqBody.textContent = `${activeReq.request_line}\n${activeReq.request_headers}\n\n${activeReq.request_body}`;
        else reqBody.textContent = activeReq.request_body;
      }

      if (resStatus) resStatus.textContent = `${activeReq.status} · ${activeReq.duration}`;
      if (resLine) resLine.textContent = activeReq.response_line;
      if (resBody) {
        if (resTab === 'headers') resBody.textContent = activeReq.response_headers;
        else if (resTab === 'raw') resBody.textContent = `${activeReq.response_headers}\n\n${activeReq.response_body}`;
        else resBody.textContent = activeReq.response_body;
      }
    }

    document.querySelectorAll('#history-tbody tr').forEach((tr) => {
      const activate = () => {
        const id = tr.getAttribute('data-req-id');
        const found = payload.requests.find((r) => r.id === id);
        if (!found) return;
        activeReq = found;
        document.querySelectorAll('#history-tbody tr').forEach((row) => row.classList.remove('bg-primary-container/20'));
        tr.classList.add('bg-primary-container/20');
        renderInspector();
      };
      tr.addEventListener('click', activate);
      tr.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          activate();
        }
      });
    });

    document.querySelectorAll('[data-pane-tab]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const [pane, mode] = btn.getAttribute('data-pane-tab').split(':');
        if (pane === 'request') reqTab = mode;
        if (pane === 'response') resTab = mode;
        btn.parentElement.querySelectorAll('button').forEach((b) => {
          b.className = 'px-2.5 py-1 rounded-sm text-on-surface-muted hover:text-on-surface font-label text-label-sm';
        });
        btn.className = 'px-2.5 py-1 rounded-sm bg-surface-card text-on-surface font-label text-label-sm';
        renderInspector();
      });
    });

    document.getElementById('replay-request-btn')?.addEventListener('click', () => {
      if (!activeReq) return;
      window.ApiRift.showToast(`Replayed ${activeReq.method} ${activeReq.url} (${activeReq.status})`, 'info');
    });
  }

  // Authentication Manager Page
  function initAuthPage() {
    document.querySelectorAll('[data-replace-token]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const slot = btn.getAttribute('data-replace-token');
        const raw = window.prompt('Paste replacement token (stored masked in UI preview):');
        if (!raw || !raw.trim()) return;
        const input = document.getElementById(`token-input-${slot}`);
        const prefix = raw.trim().slice(0, 4);
        if (input) input.value = `${prefix}••••`;
        window.ApiRift.showToast(`Masked token updated for ${slot.toUpperCase()}.`, 'success');
      });
    });

    document.querySelectorAll('[data-test-auth]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const slot = btn.getAttribute('data-test-auth');
        const label = document.querySelector(`[data-auth-validation-text="${slot}"]`);
        if (label) label.textContent = 'Token Validation: Verified 200 OK (Mock)';
        window.ApiRift.showToast(`Authentication context ${slot.toUpperCase()} verified.`, 'success');
      });
    });
  }

  // BOLA / IDOR Scanner Page
  function initBolaScanPage() {
    const startBtn = document.getElementById('start-bola-scan-btn');
    const inlineProgress = document.getElementById('bola-progress-inline');
    const drawer = document.getElementById('bola-evidence-drawer');
    const backdrop = document.getElementById('bola-evidence-backdrop');
    const closeBtn = document.getElementById('close-bola-evidence-btn');

    function openDrawer() {
      if (!drawer || !backdrop) return;
      drawer.classList.remove('translate-x-full');
      drawer.setAttribute('aria-hidden', 'false');
      backdrop.classList.remove('hidden');
    }

    function closeDrawer() {
      if (!drawer || !backdrop) return;
      drawer.classList.add('translate-x-full');
      drawer.setAttribute('aria-hidden', 'true');
      backdrop.classList.add('hidden');
    }

    document.getElementById('open-bola-evidence-btn')?.addEventListener('click', openDrawer);
    document.getElementById('open-bola-evidence-btn-2')?.addEventListener('click', openDrawer);
    closeBtn?.addEventListener('click', closeDrawer);
    backdrop?.addEventListener('click', closeDrawer);
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape' && drawer && !drawer.classList.contains('translate-x-full')) {
        closeDrawer();
      }
    });

    startBtn?.addEventListener('click', () => {
      const ep = document.getElementById('bola-endpoint-select')?.value || 'BOLA / IDOR Matrix';
      window.ApiRift.startScanSimulation(`BOLA Test (${ep})`, (state) => {
        if (inlineProgress) inlineProgress.textContent = state.pct >= 100 ? 'Complete: 100%' : `Running: ${state.pct}%`;
      });
    });

    // Actor filter toggle (User A / User B / Unauth)
    document.querySelectorAll('[data-actor-filter]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const actor = btn.getAttribute('data-actor-filter');
        document.querySelectorAll('[data-actor-filter]').forEach((b) => {
          b.className = 'px-2.5 py-1 rounded-sm text-on-surface-muted hover:text-on-surface font-label text-label-sm';
        });
        btn.className = 'px-2.5 py-1 rounded-sm bg-primary text-on-primary font-label text-label-sm';

        document.querySelectorAll('#bola-matrix-tbody tr').forEach((tr) => {
          const rowActor = tr.getAttribute('data-actor');
          tr.classList.toggle('hidden', actor !== 'all' && rowActor !== actor);
        });
      });
    });
  }

  // API Fuzzer Page
  function initFuzzerPage() {
    const launchBtn = document.getElementById('launch-fuzz-btn');
    const pctEl = document.getElementById('fuzz-progress-pct');
    const barEl = document.getElementById('fuzz-progress-bar');
    const completedEl = document.getElementById('fuzz-completed-count');
    if (!launchBtn) return;

    document.querySelectorAll('[data-fuzz-cat]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const cat = btn.getAttribute('data-fuzz-cat');
        document.querySelectorAll('[data-fuzz-cat]').forEach((b) => {
          b.className = 'p-3 rounded-md bg-surface-card border border-border-subtle hover:border-border-strong text-left transition-colors duration-state-change';
          b.querySelector('p:first-child').className = 'font-label text-label-lg text-on-surface';
        });
        btn.className = 'p-3 rounded-md bg-primary-container border border-primary text-left transition-colors duration-state-change';
        btn.querySelector('p:first-child').className = 'font-label text-label-lg text-on-primary-container';
        window.ApiRift.showToast(`Fuzzer focus set to ${cat}`, 'info');
      });
    });

    launchBtn.addEventListener('click', () => {
      window.ApiRift.startScanSimulation('Controlled API Fuzzer', (state) => {
        if (pctEl) pctEl.textContent = `${state.pct}% Complete`;
        if (barEl) barEl.style.width = `${state.pct}%`;
        if (completedEl) completedEl.textContent = Math.round((1240 * state.pct) / 100).toLocaleString();
      });
    });
  }

  // Vulnerability Findings Page
  function initFindingsPage() {
    const payload = getJsonScript('findings-data-json');
    if (!payload) return;

    const typeSel = document.getElementById('findings-filter-type');
    const sevSel = document.getElementById('findings-filter-severity');
    const statusSel = document.getElementById('findings-filter-status');
    const targetSel = document.getElementById('findings-filter-target');
    const tbody = document.getElementById('findings-tbody');
    const emptyBox = document.getElementById('findings-empty-filter');
    const matchCount = document.getElementById('findings-match-count');
    if (!tbody) return;

    function selectFinding(findingId) {
      const f = payload.findings.find((item) => item.id === findingId);
      if (!f) return;

      tbody.querySelectorAll('tr').forEach((tr) => {
        const active = tr.getAttribute('data-finding-id') === findingId;
        tr.classList.toggle('bg-primary-container/20', active);
        const btn = tr.querySelector('[data-select-finding]');
        if (btn) btn.textContent = active ? 'Selected' : 'Inspect';
      });

      const sevBadge = document.getElementById('fd-sev-cvss');
      const idEl = document.getElementById('fd-id');
      const cweEl = document.getElementById('fd-cwe-owasp');
      const confEl = document.getElementById('fd-confidence');
      const titleEl = document.getElementById('fd-title');
      const epEl = document.getElementById('fd-endpoint');
      const descEl = document.getElementById('fd-description');
      const impactEl = document.getElementById('fd-impact');
      const proofEl = document.getElementById('fd-proof');
      const remEl = document.getElementById('fd-remediation');

      if (sevBadge) sevBadge.textContent = `${f.severity} · CVSS ${f.cvss}`;
      if (idEl) idEl.textContent = f.id;
      if (cweEl) cweEl.textContent = `${f.cwe} · ${f.owasp}`;
      if (confEl) confEl.textContent = `${f.status} (${f.confidence_pct}%)`;
      if (titleEl) titleEl.textContent = f.title;
      if (epEl) epEl.textContent = `Affected Endpoint: ${f.method} ${f.endpoint} · Parameter: ${f.parameter}`;
      if (descEl) descEl.textContent = f.description;
      if (impactEl) impactEl.innerHTML = `<strong class="text-on-surface">Impact:</strong> ${window.ApiRift.escapeHtml(f.impact)}`;
      if (proofEl) proofEl.textContent = f.evidence.summary;
      if (remEl) remEl.innerHTML = `<strong class="text-on-surface">Remediation:</strong> ${window.ApiRift.escapeHtml(f.remediation)}`;

      const origReq = document.getElementById('fd-orig-req');
      const modReq = document.getElementById('fd-mod-req');
      const origRes = document.getElementById('fd-orig-res');
      const testRes = document.getElementById('fd-test-res');
      if (origReq) origReq.textContent = f.evidence.original_request;
      if (modReq) modReq.textContent = f.evidence.modified_request;
      if (origRes) origRes.textContent = f.evidence.original_response;
      if (testRes) testRes.textContent = f.evidence.test_response;
    }

    function applyFilters() {
      const t = typeSel?.value || '';
      const s = sevSel?.value || '';
      const st = statusSel?.value || '';
      const tg = targetSel?.value || '';

      const filtered = payload.findings.filter((f) => {
        if (t && f.type !== t) return false;
        if (s && f.severity !== s) return false;
        if (st && f.status !== st) return false;
        if (tg && f.target !== tg) return false;
        return true;
      });

      tbody.querySelectorAll('tr').forEach((tr) => {
        const id = tr.getAttribute('data-finding-id');
        tr.classList.toggle('hidden', !filtered.some((f) => f.id === id));
      });

      if (matchCount) matchCount.textContent = `${filtered.length} shown`;
      if (emptyBox) emptyBox.classList.toggle('hidden', filtered.length > 0);
      if (filtered.length > 0) selectFinding(filtered[0].id);
    }

    // Apply URL query parameters if navigated from Overview cards (?type=Other or ?id=VULN-1042)
    const params = new URLSearchParams(window.location.search);
    if (params.get('type') && typeSel) {
      typeSel.value = params.get('type');
      applyFilters();
    }
    if (params.get('id')) {
      selectFinding(params.get('id'));
    }

    [typeSel, sevSel, statusSel, targetSel].forEach((sel) => sel?.addEventListener('change', applyFilters));
    tbody.addEventListener('click', (e) => {
      const btn = e.target.closest('[data-select-finding]');
      if (btn) selectFinding(btn.getAttribute('data-select-finding'));
    });

    window.ApiRiftPages = window.ApiRiftPages || {};
    window.ApiRiftPages.resetFindingsFilters = function () {
      if (typeSel) typeSel.value = '';
      if (sevSel) sevSel.value = '';
      if (statusSel) statusSel.value = '';
      if (targetSel) targetSel.value = '';
      applyFilters();
    };
  }

  // Reports Page
  function initReportsPage() {
    const payload = getJsonScript('reports-data-json');
    if (!payload) return;

    const reportCard = document.getElementById('report-preview-card');
    const emptyState = document.getElementById('report-empty-state');
    const targetSelect = document.getElementById('global-target-select');
    const pdfBtn = document.getElementById('export-pdf-btn');
    const htmlBtn = document.getElementById('export-html-btn');
    const jsonBtn = document.getElementById('export-json-btn');
    const exportBtns = [pdfBtn, htmlBtn, jsonBtn].filter(Boolean);
    const expectedTargetId = payload.target_id || 'acme-v2';

    function setExportEnabled(enabled) {
      exportBtns.forEach((btn) => {
        btn.disabled = !enabled;
        btn.setAttribute('aria-disabled', String(!enabled));
        btn.classList.toggle('opacity-50', !enabled);
        btn.classList.toggle('cursor-not-allowed', !enabled);
        btn.classList.toggle('hover:bg-surface-input', enabled);
      });
    }

    function syncReportTarget(targetValue) {
      const matches = targetValue === expectedTargetId;
      if (reportCard) reportCard.classList.toggle('hidden', !matches);
      if (emptyState) emptyState.classList.toggle('hidden', matches);
      setExportEnabled(matches);
    }

    // Read-only hydration of severity badge and type from findings.json
    window.ApiRift.loadJson('/static/data/findings.json')
      .then((findingsData) => {
        const list = Array.isArray(findingsData?.findings) ? findingsData.findings : [];
        const byId = new Map(list.map((f) => [f.id, f]));
        const sevStyles = {
          CRITICAL: 'bg-critical-container text-on-critical-container',
          HIGH: 'bg-warning-container text-on-warning-container',
          MEDIUM: 'bg-primary-container text-on-primary-container',
          LOW: 'bg-secondary-container text-on-secondary-container',
        };

        document.querySelectorAll('[data-report-finding]').forEach((item) => {
          const id = item.getAttribute('data-report-finding');
          const match = byId.get(id);
          if (!match) return;
          const sev = String(match.severity || 'LOW').toUpperCase();
          const sevSlot = item.querySelector('[data-finding-severity]');
          if (sevSlot) {
            const cls = sevStyles[sev] || 'bg-surface-elevated text-on-surface-muted';
            sevSlot.innerHTML = `<span class="inline-flex items-center px-2 py-0.5 rounded-sm font-label text-label-sm uppercase ${cls}">${window.ApiRift.escapeHtml(sev)}</span>`;
          }
          const typeSlot = item.querySelector('[data-finding-type]');
          if (typeSlot) {
            const isBolaIdor = match.type === 'BOLA' || match.type === 'IDOR';
            typeSlot.textContent = isBolaIdor ? 'BOLA/IDOR' : 'Fuzzing';
          }
        });
      })
      .catch(() => {});

    const initialTarget = targetSelect?.value || localStorage.getItem('apirift.selectedTarget') || expectedTargetId;
    syncReportTarget(initialTarget);

    window.addEventListener('apirift:target-changed', (e) => {
      syncReportTarget(e.detail?.value || '');
    });

    function downloadText(filename, content, mime) {
      const blob = new Blob([content], { type: mime });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    }

    jsonBtn?.addEventListener('click', () => {
      if (jsonBtn.disabled) return;
      downloadText(`${payload.report_id}.json`, JSON.stringify(payload, null, 2), 'application/json');
      window.ApiRift.showToast(`Downloaded ${payload.report_id}.json`, 'success');
    });

    htmlBtn?.addEventListener('click', () => {
      if (htmlBtn.disabled) return;
      const html = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>${window.ApiRift.escapeHtml(payload.title)}</title></head><body style="font-family:sans-serif;background:#0B1120;color:#F8FAFC;padding:24px;">${reportCard ? reportCard.innerHTML : ''}</body></html>`;
      downloadText(`${payload.report_id}.html`, html, 'text/html');
      window.ApiRift.showToast(`Downloaded ${payload.report_id}.html`, 'success');
    });

    pdfBtn?.addEventListener('click', () => {
      if (pdfBtn.disabled) return;
      window.ApiRift.showToast('Export is not connected yet', 'info');
    });

    document.getElementById('generate-report-btn')?.addEventListener('click', () => {
      window.ApiRift.showToast('Report generation needs the backend', 'info');
    });
  }

  // Settings Page
  function initSettingsPage() {
    document.getElementById('save-settings-btn')?.addEventListener('click', () => {
      window.ApiRift.showToast('Scanner & proxy settings saved (illustrative UI state).', 'success');
    });
  }

  document.addEventListener('DOMContentLoaded', () => {
    initStateSwitchers();
    initOverviewPage();
    initTargetsPage();
    initDiscoveryPage();
    initHistoryPage();
    initAuthPage();
    initBolaScanPage();
    initFuzzerPage();
    initFindingsPage();
    initReportsPage();
    initSettingsPage();
  });
})();
