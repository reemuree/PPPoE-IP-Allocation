/* Routing Manager UI. Uses the helpers app.js exposes on window.IPMGR. DOM methods only (no innerHTML). */
(() => {
  'use strict';
  const T = () => window.IPMGR;
  const TABS = [['apply', 'Preview & Apply'], ['settings', 'Settings'], ['exclusions', 'Exclusions'],
    ['audit', 'Audit log'], ['rollback', 'Rollback'], ['guide', 'Setup guide']];
  const ACTIONS = [['add', 'Add'], ['refresh', 'Refresh'], ['remove', 'Remove'], ['already', 'Already present'],
    ['excluded', 'Excluded'], ['review', 'Review']];
  const SOURCE_LABEL = { manual: 'Manual CIDRs', pool: 'MikroTik IP Pool', address_list: 'Firewall Address List' };
  const STATE_TEXT = {
    writes_off: ['bad', 'Router writes are OFF (ENABLE_ROUTER_WRITES=0). Preview works; nothing can be written.'],
    preview_mode: ['warn', 'Mode is Preview. Nothing is written automatically; use Manual Apply.'],
    paused: ['bad', 'Auto Sync is paused.'],
    running: ['ok', 'A sync run is in progress.'],
    auto: ['ok', 'Auto Sync is running.'],
  };

  const S = { tab: 'apply', settings: null, draft: null, status: null, plan: null, dirty: false, audit: [], pools: null, busy: false };

  const el = (...a) => T().h(...a);
  const body = () => T().$('routing-body');

  function field(label, input, hint) {
    return el('label', { class: 'field' }, el('span', { text: label }), input, hint ? el('small', { class: 'muted', text: hint }) : null);
  }
  const markDirty = () => { S.dirty = true; renderStatus(); };

  function renderStatus() {
    const box = T().clear(T().$('routing-status'));
    const st = S.status;
    if (!st) return;
    const [kind, text] = STATE_TEXT[st.state] || ['warn', st.state];
    const list = st.destination_list || '(not set)';
    box.append(el('div', { class: 'rt-banner rt-' + kind },
      el('strong', { text: text }),
      st.pause ? el('div', { text: `Reason: ${st.pause.message}` }) : null,
      el('div', { class: 'small', text: `Destination list: ${list} · Mode: ${st.mode} · Router writes: ${st.writes_enabled ? 'enabled' : 'disabled'}` +
        (st.observation_age === null ? '' : ` · Last observation ${st.observation_age}s ago`) }),
      S.dirty ? el('div', { class: 'small', text: 'You have unsaved settings. Save before Preview/Apply.' }) : null));
  }

  function renderTabs() {
    const seg = T().clear(T().$('routing-tabs'));
    for (const [id, label] of TABS) {
      seg.append(el('button', { type: 'button', role: 'tab', 'aria-pressed': String(S.tab === id), text: label,
        onclick: () => { S.tab = id; renderTabs(); renderBody(); if (id === 'audit') loadAudit(); } }));
    }
  }

  function renderBody() {
    const root = T().clear(body());
    if (!S.draft) { root.append(el('p', { class: 'muted', text: 'Loading…' })); return; }
    ({ apply: renderApply, settings: renderSettings, exclusions: renderExclusions,
      audit: renderAudit, rollback: renderRollback, guide: renderGuide })[S.tab](root);
  }

  // ---------------------------------------------------------------- settings
  function renderSettings(root) {
    const d = S.draft;
    const name = el('input', { type: 'text', id: 'rt-list', maxlength: 64, value: d.destination_list, placeholder: 'e.g. ISP2_TRAFFIC' });
    name.addEventListener('input', () => { d.destination_list = name.value.trim(); markDirty(); });
    const type = el('select', { id: 'rt-source-type' }, ...Object.entries(SOURCE_LABEL).map(([v, l]) => el('option', { value: v, text: l, selected: d.source_type === v })));
    type.addEventListener('change', () => { d.source_type = type.value; d.source_values = []; markDirty(); renderBody(); });
    const vals = el('textarea', { id: 'rt-source-values', rows: 3, placeholder: d.source_type === 'manual' ? '10.15.0.0/24, 10.20.0.0/24' : d.source_type === 'pool' ? 'pppoe-pool-a' : 'IP POOL, IP POOL_A' });
    vals.value = d.source_values.join(', ');
    vals.addEventListener('input', () => { d.source_values = vals.value.split(/[\n,]+/).map((x) => x.trim()).filter(Boolean); markDirty(); });
    const num = (key, label, hint, scale = 1, id) => {
      const i = el('input', { type: 'number', id, min: 1, value: Math.round(d[key] / scale) });
      i.addEventListener('input', () => { d[key] = Math.round(Number(i.value) * scale); markDirty(); });
      return field(label, i, hint);
    };
    const mode = (v, label, hint) => {
      const r = el('input', { type: 'radio', name: 'rt-mode', value: v, checked: d.mode === v });
      r.addEventListener('change', () => { d.mode = v; markDirty(); });
      return el('label', { class: 'rt-radio' }, r, el('span', {}, el('strong', { text: label }), el('small', { class: 'muted', text: ' ' + hint })));
    };
    const poolBtn = el('button', { class: 'btn btn-sm', type: 'button', text: 'Load pools from router', onclick: loadPools });
    root.append(
      el('article', { class: 'card pad rt-form' },
        el('h2', { text: 'Destination list' }),
        field('Destination list name', name, 'The RouterOS firewall address-list this app fills. Blank = nothing happens. Only ONE list is managed at a time.'),
        el('p', { class: 'note', text: 'If you change the list name, entries already written to the old list are NOT touched. They expire by their timeout, or you can remove the app-owned ones from the Rollback tab (manual entries and other tools\' entries are never removed).' }),
        el('h2', { text: 'Whose traffic is collected' }),
        field('Subscriber source', type, 'This only decides whose destinations the app collects. Which customers actually use the other ISP is decided by your RouterOS mangle source match.'),
        field('Values (comma or new line separated)', vals,
          d.source_type === 'pool' ? 'Exact /ip pool names. next-pool is NOT followed: list the parent and the next pool yourself.' :
            d.source_type === 'address_list' ? 'Exact address-list names. Only enabled IPv4 address / CIDR / range entries count.' :
              'IPv4 CIDRs, at least /8. Broader or invalid values are rejected.'),
        d.source_type === 'pool' ? el('div', { class: 'rt-pools' }, poolBtn, S.pools ? el('ul', { class: 'small' }, ...S.pools.map((p) =>
          el('li', {}, el('code', { text: p.name }), ` ${p.ranges} · next-pool: ${p.next_pool}`))) : null) : null,
        el('h2', { text: 'Limits' }),
        el('div', { class: 'rt-grid' },
          num('entry_timeout_seconds', 'Entry timeout (minutes)', 'Each added IP expires on the router after this time unless refreshed.', 60, 'rt-timeout'),
          num('writes_per_run', 'Writes per run', 'Maximum router changes in one run.', 1, 'rt-writes'),
          num('max_managed_entries', 'Managed entry limit', 'Maximum app-owned entries in the list.', 1, 'rt-max'),
          num('sync_interval_seconds', 'Auto Sync interval (seconds)', '10 – 600.', 1, 'rt-interval')),
        el('h2', { text: 'Mode' }),
        mode('preview', 'Preview', '— never writes automatically (default). Manual Apply is still available if router writes are enabled.'),
        mode('auto', 'Auto Sync', '— applies by itself, even with the browser closed. Needs ENABLE_ROUTER_WRITES=1 on the server.'),
        el('div', { class: 'toolbar' }, el('button', { class: 'btn btn-primary', id: 'rt-save', type: 'button', text: 'Save settings', onclick: save })),
        el('p', { class: 'muted small', text: 'Saving never writes to the router.' })));
  }

  async function loadPools() {
    try { S.pools = (await T().api('/api/routing/pools')).rows; renderBody(); } catch (e) { T().toast(e.message, 'err'); }
  }

  // ---------------------------------------------------------------- exclusions
  function renderExclusions(root) {
    const d = S.draft;
    const tbody = el('tbody');
    const draw = () => {
      T().clear(tbody);
      if (!d.exclusions.length) tbody.append(el('tr', {}, el('td', { colspan: 5, class: 'empty', text: 'No exclusions yet.' })));
      d.exclusions.forEach((ex, i) => {
        const type = el('select', {}, ...[['cidr', 'IPv4 / CIDR'], ['asn', 'ASN'], ['address_list', 'RouterOS address list']].map(([v, l]) => el('option', { value: v, text: l, selected: ex.type === v })));
        type.addEventListener('change', () => { ex.type = type.value; markDirty(); });
        const val = el('input', { type: 'text', value: ex.value, placeholder: 'AS15169 / 142.250.0.0/16 / BDIX' });
        val.addEventListener('input', () => { ex.value = val.value.trim(); markDirty(); });
        const label = el('input', { type: 'text', value: ex.label || '', placeholder: 'GGC, BDIX…' });
        label.addEventListener('input', () => { ex.label = label.value; markDirty(); });
        const on = el('input', { type: 'checkbox', checked: ex.enabled !== false, 'aria-label': 'Enabled' });
        on.addEventListener('change', () => { ex.enabled = on.checked; markDirty(); });
        tbody.append(el('tr', {}, el('td', {}, type), el('td', {}, val), el('td', {}, label),
          el('td', {}, el('label', { class: 'switch' }, on, el('span', { class: 'switch-track' }))),
          el('td', {}, el('button', { class: 'btn btn-sm btn-danger', type: 'button', text: 'Remove', onclick: () => { d.exclusions.splice(i, 1); markDirty(); draw(); } }))));
      });
    };
    draw();
    root.append(
      el('p', { class: 'note', text: 'Excluded destinations are never added. If the app itself added an excluded IP earlier, only that app-owned entry is removed on the next apply. Private, local and management addresses are always skipped automatically. If an ASN exclusion is on and an IP\'s ASN cannot be resolved, the IP is shown as Review and not written.' }),
      el('article', { class: 'card table-card' }, el('div', { class: 'table-scroll' }, el('table', { class: 'table compact', id: 'rt-excl-table' },
        el('thead', {}, el('tr', {}, ...['Type', 'Value', 'Label', 'Enabled', ''].map((x) => el('th', { text: x })))), tbody))),
      el('div', { class: 'toolbar' },
        el('button', { class: 'btn', id: 'rt-excl-add', type: 'button', text: 'Add exclusion', onclick: () => { d.exclusions.push({ type: 'cidr', value: '', label: '', enabled: true }); markDirty(); draw(); } }),
        el('button', { class: 'btn btn-primary', type: 'button', text: 'Save settings', onclick: save })));
  }

  async function save() {
    try {
      const res = await T().api('/api/routing/settings', { method: 'PUT', body: S.draft });
      S.settings = res.settings; S.draft = JSON.parse(JSON.stringify(res.settings)); S.status = res.status; S.dirty = false; S.plan = null;
      T().toast('Settings saved. Nothing was written to the router.');
      renderStatus(); renderBody();
    } catch (e) { T().toast(e.message, 'err'); }
  }

  // ---------------------------------------------------------------- preview & apply
  async function runPreview() {
    S.busy = true; renderBody();
    try { S.plan = await T().api('/api/routing/preview', { method: 'POST', body: {} }); }
    catch (e) { T().toast(e.message, 'err'); }
    S.busy = false; await refreshStatus(); renderBody();
  }

  async function runApply() {
    if (!window.confirm(`Apply now? This writes to the RouterOS address list "${S.draft.destination_list}" (app-owned entries only).`)) return;
    S.busy = true; renderBody();
    try {
      const res = await T().api('/api/routing/apply', { method: 'POST', body: {} });
      const c = res.counts;
      if (res.paused) T().toast(`Stopped: ${res.paused.message}`, 'err');
      else T().toast(`Applied: ${c.added} added, ${c.refreshed} refreshed, ${c.removed} removed, ${c.failed} failed.`);
      S.lastApply = res;
      S.plan = await T().api('/api/routing/preview', { method: 'POST', body: {} });
    } catch (e) { T().toast(e.message, 'err'); }
    S.busy = false; await refreshStatus(); renderBody();
  }

  function renderApply(root) {
    const st = S.status || {};
    const canApply = !S.dirty && !S.busy && st.writes_enabled && S.plan && !S.plan.blocked && S.draft.destination_list && (S.plan.to_write > 0);
    root.append(el('div', { class: 'toolbar' },
      el('button', { class: 'btn btn-primary', id: 'rt-preview', type: 'button', disabled: S.busy || S.dirty, text: S.busy ? 'Working…' : 'Preview', onclick: runPreview }),
      el('button', { class: 'btn', id: 'rt-apply', type: 'button', disabled: !canApply, text: 'Apply now', onclick: runApply }),
      el('span', { class: 'muted small', text: S.dirty ? 'Save your changes first.' : !st.writes_enabled ? 'Apply is disabled: ENABLE_ROUTER_WRITES is 0 on the server.' : 'Preview never writes. Apply re-checks fresh data first.' })));
    const p = S.plan;
    if (!p) { root.append(el('p', { class: 'empty', text: 'Press Preview to see what would change.' })); return; }
    if (p.blocked) {
      root.append(el('div', { class: 'rt-banner rt-bad', id: 'rt-blocked' }, el('strong', { text: 'Sync paused / blocked' }), el('div', { text: p.blocked.message }), el('div', { class: 'small', text: `code: ${p.blocked.code}` })));
      return;
    }
    root.append(el('div', { class: 'kpis rt-kpis' }, ...ACTIONS.map(([k, label]) =>
      el('article', { class: 'card kpi' }, el('div', { class: 'kpi-label', text: label }), el('div', { class: 'kpi-value', id: 'rt-count-' + k, text: String(p.counts[k] || 0) })))));
    root.append(el('p', { class: 'muted small', text: `${p.to_write} change(s) would be written this run` + (p.deferred ? `, ${p.deferred} more deferred to later runs (writes-per-run limit)` : '') +
      ` · scope: ${p.scope.address_count ?? '?'} subscriber addresses · list has ${p.list.entries} entries (${p.list.owned} app-owned)` }));
    for (const w of p.warnings || []) root.append(el('div', { class: 'rt-banner rt-warn' }, w));
    if (S.lastApply) root.append(el('p', { class: 'small', id: 'rt-last-apply', text: `Last apply: ${S.lastApply.counts.added} added, ${S.lastApply.counts.refreshed} refreshed, ${S.lastApply.counts.removed} removed, ${S.lastApply.counts.failed} failed.` }));
    const filter = el('select', { id: 'rt-filter', 'aria-label': 'Filter rows' }, el('option', { value: '', text: 'All actions' }), ...ACTIONS.map(([k, l]) => el('option', { value: k, text: l })));
    const tbody = el('tbody', { id: 'rt-rows' });
    const draw = () => {
      T().clear(tbody);
      const rows = p.rows.filter((r) => !filter.value || r.action === filter.value);
      if (!rows.length) tbody.append(el('tr', {}, el('td', { colspan: 5, class: 'empty', text: 'No rows.' })));
      for (const r of rows.slice(0, 500)) {
        tbody.append(el('tr', {}, el('td', { class: 'mono', text: r.ip }), el('td', {}, el('span', { class: 'badge rt-a-' + r.action, text: (ACTIONS.find((a) => a[0] === r.action) || [0, r.action])[1] })),
          el('td', { text: String(r.subscribers ?? '') }), el('td', { class: 'cell-ellipsis', text: (r.users || []).join(', ') }),
          el('td', { class: 'small', text: (r.asn ? r.asn + ' · ' : '') + (r.reason || '') })));
      }
    };
    filter.addEventListener('change', draw);
    draw();
    root.append(el('div', { class: 'toolbar' }, filter),
      el('article', { class: 'card table-card' }, el('div', { class: 'table-scroll' }, el('table', { class: 'table compact' },
        el('thead', {}, el('tr', {}, ...['Destination IP', 'Action', 'Subscribers', 'Users', 'Reason'].map((x) => el('th', { text: x })))), tbody))));
    if (p.truncated) root.append(el('p', { class: 'muted small', text: `Showing the first ${p.rows.length} of ${p.row_count} rows.` }));
  }

  // ---------------------------------------------------------------- audit / rollback / guide
  async function loadAudit(q = '') {
    try { S.audit = (await T().api('/api/routing/audit?limit=200&q=' + encodeURIComponent(q))).rows; renderBody(); } catch (e) { T().toast(e.message, 'err'); }
  }
  function renderAudit(root) {
    const q = el('input', { type: 'search', id: 'rt-audit-q', placeholder: 'Search IP, actor, action, reason' });
    q.addEventListener('keydown', (e) => { if (e.key === 'Enter') loadAudit(q.value.trim()); });
    root.append(el('div', { class: 'toolbar' }, el('label', { class: 'search' }, q), el('button', { class: 'btn btn-sm', type: 'button', text: 'Reload', onclick: () => loadAudit(q.value.trim()) })),
      el('article', { class: 'card table-card' }, el('div', { class: 'table-scroll' }, el('table', { class: 'table compact', id: 'rt-audit-table' },
        el('thead', {}, el('tr', {}, ...['Time', 'Actor', 'Mode', 'List', 'IP', 'Action', 'Result', 'Reason'].map((x) => el('th', { text: x })))),
        el('tbody', {}, ...(S.audit.length ? S.audit.map((r) => el('tr', {}, el('td', { text: T().fmtTime(r.ts) }), el('td', { text: r.actor }), el('td', { text: r.mode }), el('td', { text: r.list_name }),
          el('td', { class: 'mono', text: r.ip }), el('td', { text: r.action }), el('td', { text: r.result }), el('td', { class: 'small', text: r.reason })))
          : [el('tr', {}, el('td', { colspan: 8, class: 'empty', text: 'No audit entries yet.' }))]))))));
  }

  function renderRollback(root) {
    const lists = S.status?.known_lists || [];
    const sel = el('select', { id: 'rt-rb-list' }, ...(lists.length ? lists : ['']).map((l) => el('option', { value: l, text: l || '(no list yet)' })));
    root.append(el('article', { class: 'card pad rt-form' }, el('h2', { text: 'Roll back app-owned entries' }),
      el('p', { text: `Removes ONLY entries whose comment starts with "${S.status?.owner_comment || 'ipmgr-routing:'}" from the chosen list. Entries you added by hand and entries from other tools stay. Use this after changing the list name, or to stop routing quickly.` }),
      field('List', sel),
      el('button', { class: 'btn btn-danger', id: 'rt-rb-btn', type: 'button', disabled: !S.status?.writes_enabled || !lists.length, text: 'Remove app-owned entries',
        onclick: async () => {
          if (!sel.value || !window.confirm(`Remove all app-owned entries from "${sel.value}"?`)) return;
          try { const r = await T().api('/api/routing/rollback', { method: 'POST', body: { list_name: sel.value } });
            T().toast(`Removed ${r.removed} app-owned entries; kept ${r.kept_foreign} others.`); await refreshStatus(); }
          catch (e) { T().toast(e.message, 'err'); } } }),
      S.status?.writes_enabled ? null : el('p', { class: 'muted small', text: 'Disabled: ENABLE_ROUTER_WRITES is 0 on the server.' })));
  }

  function renderGuide(root) {
    const li = (...c) => el('li', {}, ...c);
    root.append(el('article', { class: 'card pad rt-guide' },
      el('h2', { text: 'Two separate decisions' }),
      el('ul', {}, li(el('strong', { text: 'This app (Subscriber source): ' }), 'decides whose traffic is observed and whose destination IPs are collected into the list.'),
        li(el('strong', { text: 'RouterOS mangle (src-address / src-address-list): ' }), 'decides whose traffic is actually sent to the other ISP. Keep both on the same customers.')),
      el('h2', { text: 'WinBox test with one PPPoE subscriber' }),
      el('ol', {},
        li('IP → Firewall → Address Lists: note the destination list name you set here (for example ', el('code', { text: 'ISP2_TRAFFIC' }), ').'),
        li('IP → Firewall → Mangle → add rule: chain=prerouting, src-address=<test user IP> (or a src-address-list), dst-address-list=<your destination list>, action=mark-routing, new-routing-mark=<ISP2 table>, passthrough=no.'),
        li('IP → Routes: add 0.0.0.0/0 via the second ISP gateway with routing-table=<ISP2 table> (and a higher-distance fallback for failover).'),
        li('Put this rule above any rule that would match the same traffic first, and keep FastTrack rules from swallowing marked traffic (check Mangle Rules page here).'),
        li('Check source NAT: masquerade/srcnat must cover the second ISP\'s out-interface.'),
        li('Browse from the test user, press Preview here, then Apply, and watch the list fill. New connections to those IPs should use ISP 2.')),
      el('p', { class: 'note', text: 'Connections that started before an IP was learned keep their old path until they end. Only new connections follow the list.' }),
      el('p', { class: 'muted small', text: 'This app never changes mangle, routes, NAT or FastTrack. It writes only timed, comment-tagged entries to the one destination list.' })));
  }

  // ---------------------------------------------------------------- data
  async function refreshStatus() {
    try { S.status = await T().api('/api/routing/status'); renderStatus(); } catch { /* keep old */ }
  }

  async function load(silent) {
    if (silent && S.draft) { await refreshStatus(); return; }
    renderTabs();
    try {
      const d = await T().api('/api/routing/settings');
      S.settings = d.settings; S.status = d.status;
      if (!S.dirty) S.draft = JSON.parse(JSON.stringify(d.settings));
      renderStatus(); renderBody();
      if (S.tab === 'audit') loadAudit();
    } catch (e) { T().toast(e.message, 'err'); }
  }

  async function loadMangle() {
    const tbody = T().clear(T().$('mangle-body'));
    const status = T().$('mangle-status');
    status.textContent = 'Loading…';
    if (!T().$('mangle-refresh').dataset.bound) { T().$('mangle-refresh').dataset.bound = '1'; T().$('mangle-refresh').addEventListener('click', loadMangle); }
    try {
      const rows = (await T().api('/api/routing/mangle')).rows;
      status.textContent = `${rows.length} rules`;
      const dash = (v) => v || '—';
      for (const r of rows) {
        tbody.append(el('tr', { class: r.disabled ? 'rt-disabled' : '' },
          el('td', { text: String(rows.indexOf(r)) }), el('td', { text: dash(r.chain) }), el('td', { text: dash(r.action) }),
          el('td', { class: 'small', text: [r.src_address, r.src_list && 'list:' + r.src_list].filter(Boolean).join(' ') || '—' }),
          el('td', { class: 'small', text: [r.dst_address, r.dst_list && 'list:' + r.dst_list].filter(Boolean).join(' ') || '—' }),
          el('td', { class: 'small', text: [r.connection_mark && 'conn:' + r.connection_mark, r.new_connection_mark && 'new-conn:' + r.new_connection_mark,
            r.routing_mark && 'rt:' + r.routing_mark, r.new_routing_mark && 'new-rt:' + r.new_routing_mark].filter(Boolean).join(' ') || '—' }),
          el('td', { text: dash(r.passthrough) }), el('td', { text: r.disabled ? 'disabled' : dash(r.state) }),
          el('td', { text: T().fmtNum(r.packets) }), el('td', { text: T().fmtNum(r.bytes) }), el('td', { class: 'small', text: dash(r.comment) })));
      }
      if (!rows.length) tbody.append(el('tr', {}, el('td', { colspan: 11, class: 'empty', text: 'No mangle rules.' })));
    } catch (e) { status.textContent = e.message; }
  }

  window.IPMGR.routing = { load, loadMangle };
})();
