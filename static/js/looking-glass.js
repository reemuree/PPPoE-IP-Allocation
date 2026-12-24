/* Looking Glass frontend: on-demand trace, user search, history, options.
   Rendered with DOM methods only (no innerHTML) like the rest of the app. */
(() => {
  'use strict';
  const { h, clear, toast, api, $, fmtTime } = window.IPMGR;
  let loaded = false;
  let polling = null;

  const MODE_TEXT = {
    off: 'Mode: off — enable it in Options below.',
    on_demand: 'Mode: on-demand — trace runs only when you search or click.',
    on_demand_auto: 'Mode: on-demand + auto — top destinations are traced on a schedule.',
  };

  function fmtBytes(n) {
    if (n == null) return '—';
    const u = ['B', 'KB', 'MB', 'GB'];
    let i = 0; let v = Number(n);
    while (v >= 1024 && i < u.length - 1) { v /= 1024; i += 1; }
    return `${v.toFixed(v >= 100 || i === 0 ? 0 : 1)} ${u[i]}`;
  }
  const ms = (v) => (v == null ? '—' : `${Number(v).toFixed(v < 10 ? 1 : 0)} ms`);

  function setStatus(text) { $('lg-status').textContent = text || ''; }

  // ------------------------------------------------------------ result view
  function asPathChips(run) {
    const box = h('div', { class: 'lg-path' });
    (run.as_path || []).forEach((step, i) => {
      if (i) box.append(h('span', { class: 'lg-arrow', text: '→' }));
      box.append(h('span', { class: `lg-chip lg-chip-${step.kind || 'peer'}`,
        title: step.service || step.label, text: step.label }));
    });
    return box;
  }

  function renderRun(run) {
    const box = clear($('lg-result'));
    const head = h('div', { class: 'lg-result-head' },
      h('strong', { text: `${run.target}` }),
      h('span', { class: 'muted small',
        text: ` ${run.resolved_ip !== run.target ? `(${run.resolved_ip}) ` : ''}` +
          `· via ${run.source_interface || 'main route'} · ${run.protocol.toUpperCase()} · ` +
          `${run.origin === 'auto' ? 'auto trace' : 'on-demand'} · ${fmtTime(run.created_iso)}` +
          (run.username ? ` · user ${run.username}` : '') +
          (run.service ? ` · ${run.service}` : '') }));
    if (run.path_changed) {
      head.append(h('span', { class: 'lg-changed', text: 'Path changed since last trace' }));
    }
    box.append(head, asPathChips(run));
    const rows = (run.hops || []).map((hop) => h('tr', { class: hop.hidden ? 'lg-hidden-row' : '' },
      h('td', { text: hop.ttl }),
      h('td', { class: 'mono', text: hop.hidden ? '* * *' : hop.address }),
      h('td', { class: 'mono', text: hop.hidden ? 'hidden hop (MPLS / no reply)' : (hop.hostname || '—') }),
      h('td', { text: hop.asn || '—' }),
      h('td', { class: 'num', text: ms(hop.avg_ms ?? hop.last_ms) }),
      h('td', { class: 'num', text: hop.loss ? `${hop.loss}%` : '0%' })));
    box.append(h('div', { class: 'table-scroll' },
      h('table', { class: 'table compact' },
        h('thead', {}, h('tr', {},
          h('th', { text: 'TTL' }), h('th', { text: 'Hop IP' }),
          h('th', { text: 'Hostname' }), h('th', { text: 'ASN / Organization' }),
          h('th', { class: 'num', text: 'RTT' }), h('th', { class: 'num', text: 'Loss' }))),
        h('tbody', {}, rows))));
  }

  // ------------------------------------------------------------ tracing
  async function pollJob(jobId, startedAt) {
    clearTimeout(polling);
    try {
      const { job } = await api(`/api/looking-glass/job/${jobId}`);
      if (job.status === 'running') {
        const secs = Math.round((Date.now() - startedAt) / 1000);
        setStatus(`Tracing from the MikroTik… ${secs} s (hop by hop, please wait)`);
        polling = setTimeout(() => pollJob(jobId, startedAt), 2000);
        return;
      }
      $('lg-trace-btn').disabled = false;
      if (job.status === 'done') {
        setStatus(`Trace finished in ${Math.round(job.run.duration_ms / 1000)} s.`);
        renderRun(job.run);
        loadHistory();
      } else {
        setStatus('');
        toast(job.error || 'Trace failed.', 'err');
      }
    } catch (e) {
      $('lg-trace-btn').disabled = false;
      setStatus('');
      toast(e.message, 'err');
    }
  }

  async function startTrace({ target, username = '', service = '' }) {
    if (!target) { toast('Enter a domain or IP address.', 'err'); return; }
    const source = $('lg-source').value || '';
    const [iface, addr] = source.split('|');
    $('lg-trace-btn').disabled = true;
    setStatus('Starting trace on the MikroTik…');
    try {
      const r = await api('/api/looking-glass/trace', { method: 'POST', body: {
        target, username, service,
        interface: iface || '', source_address: addr || '',
        protocol: $('lg-protocol').value,
      } });
      pollJob(r.job_id, Date.now());
    } catch (e) {
      $('lg-trace-btn').disabled = false;
      setStatus('');
      toast(e.message, 'err');
    }
  }

  // Called from Destination Traffic "Trace path" buttons.
  function traceDestination(destination, username, service) {
    if (location.hash !== '#looking-glass') location.hash = 'looking-glass';
    setTimeout(() => {
      $('lg-target').value = destination || '';
      startTrace({ target: destination, username: username || '', service: service || '' });
    }, 350);
  }

  // ------------------------------------------------------------ user search
  async function findUser() {
    const q = $('lg-user').value.trim();
    const box = clear($('lg-user-results'));
    if (!q) return;
    box.append(h('p', { class: 'muted small', text: 'Searching…' }));
    try {
      const r = await api(`/api/looking-glass/user?q=${encodeURIComponent(q)}`);
      clear(box);
      if (!r.users.length) {
        box.append(h('p', { class: 'muted small', text: r.monitor_enabled
          ? 'No destinations for that user yet. Open Destination Traffic for a minute so samples collect, then search again.'
          : 'Destination monitor is off (ENABLE_DESTINATION_MONITOR=0), so user destinations are unknown. Domain/IP trace still works.' }));
        return;
      }
      for (const user of r.users) {
        box.append(h('h3', { text: `${user.label} · ${user.ip || ''}` }));
        const rows = (user.links || []).map((l) => h('tr', {},
          h('td', { text: l.service || 'Unknown' }),
          h('td', { class: 'mono', text: l.destination }),
          h('td', { text: l.asn || '—' }),
          h('td', { class: 'num', text: fmtBytes(l.total) }),
          h('td', {}, h('button', { class: 'btn btn-sm', type: 'button',
            onclick: () => { $('lg-target').value = l.destination;
              startTrace({ target: l.destination, username: user.label, service: l.service }); },
          }, 'Trace path'))));
        box.append(h('div', { class: 'table-scroll' },
          h('table', { class: 'table compact' },
            h('thead', {}, h('tr', {},
              h('th', { text: 'Probable service' }), h('th', { text: 'Destination IP' }),
              h('th', { text: 'ASN' }), h('th', { class: 'num', text: 'Used' }),
              h('th', { text: 'Path' }))),
            h('tbody', {}, rows))));
      }
    } catch (e) {
      clear(box);
      toast(e.message, 'err');
    }
  }

  // ------------------------------------------------------------ history / status
  async function loadHistory() {
    try {
      const r = await api('/api/looking-glass/history?limit=30');
      const box = clear($('lg-history'));
      if (!r.runs.length) {
        box.append(h('p', { class: 'muted small', text: 'No traces yet.' }));
        return;
      }
      for (const run of r.runs) {
        const btn = h('button', { class: 'lg-hist-row', type: 'button',
            title: 'Show this trace' },
          h('span', { class: 'lg-hist-target', text: run.target }),
          h('span', { class: 'muted small',
            text: `${run.origin === 'auto' ? 'auto' : 'manual'} · ` +
              `${run.source_interface || 'main'} · ${fmtTime(run.created_iso)}` }),
          h('span', { class: 'muted small lg-hist-path',
            text: (run.as_path || []).map((s) => s.label).join(' → ') }));
        btn.addEventListener('click', () => {
          renderRun(run);
          $('lg-result').scrollIntoView({ behavior: 'smooth', block: 'start' });
        });
        box.append(btn);
      }
    } catch (e) { toast(e.message, 'err'); }
  }

  async function loadSources() {
    const select = $('lg-source');
    try {
      const r = await api('/api/looking-glass/sources');
      for (const src of r.sources) {
        const addr = (src.addresses || [])[0] || '';
        select.append(h('option', { value: `${src.name}|${addr}`,
          text: `${src.name}${src.type ? ` (${src.type})` : ''}${addr ? ` · ${addr}` : ''}` +
            (src.running ? '' : ' · down') }));
      }
    } catch (e) {
      select.append(h('option', { value: '', text: 'Sources unavailable (router offline?)' }));
    }
  }

  async function loadStatusAndOptions() {
    const r = await api('/api/looking-glass/status');
    const s = r.settings;
    $('lg-mode-note').textContent = MODE_TEXT[s.mode] || s.mode;
    $('lg-auto-note').textContent = s.mode === 'on_demand_auto'
      ? `Top ${s.auto_top_count} destinations every ${s.auto_interval_minutes} min. ${r.last_auto_note}` +
        (r.last_auto_at ? ` Last run ${fmtTime(r.last_auto_at)}.` : '')
      : 'Auto trace is off in the current mode.';
    $('lg-history-note').textContent =
      `${r.history_count} trace(s) kept · max ${s.max_history} · ${s.history_days} days`;
    $('lg-opt-mode').value = s.mode;
    $('lg-opt-interval').value = s.auto_interval_minutes;
    $('lg-opt-top').value = s.auto_top_count;
    $('lg-opt-targets').value = s.auto_targets || '';
    $('lg-opt-days').value = s.history_days;
    $('lg-opt-max').value = s.max_history;
    $('lg-protocol').value = s.protocol || 'icmp';
  }

  async function loadStorage() {
    try {
      const r = await api('/api/storage/status');
      const st = r.storage;
      const box = clear($('lg-storage'));
      const line = (label, value) => h('div', { class: 'lg-store-row' },
        h('span', { text: label }), h('strong', { text: value }));
      box.append(
        line('Database size', fmtBytes(st.db_bytes + st.db_wal_bytes)),
        line('PPPoE events kept', `${st.counts.pppoe_events ?? '—'} (auto-delete after ${st.event_retention_days} days)`),
        line('Trace history kept', `${st.counts.trace_runs ?? '—'} (max ${st.trace_max_history}, ${st.trace_history_days} days)`),
        h('p', { class: 'muted small', text: st.docker_log_note }));
    } catch (e) { /* storage card is informational only */ }
  }

  async function saveOptions() {
    try {
      await api('/api/looking-glass/settings', { method: 'PUT', body: {
        mode: $('lg-opt-mode').value,
        auto_interval_minutes: Number($('lg-opt-interval').value),
        auto_top_count: Number($('lg-opt-top').value),
        auto_targets: $('lg-opt-targets').value,
        history_days: Number($('lg-opt-days').value),
        max_history: Number($('lg-opt-max').value),
        protocol: $('lg-protocol').value,
      } });
      toast('Looking Glass options saved.');
      await loadStatusAndOptions();
      loadHistory(); loadStorage();
    } catch (e) { toast(e.message, 'err'); }
  }

  function wire() {
    $('lg-trace-btn').addEventListener('click', () =>
      startTrace({ target: $('lg-target').value.trim() }));
    $('lg-target').addEventListener('keydown', (e) => {
      if (e.key === 'Enter') startTrace({ target: $('lg-target').value.trim() });
    });
    $('lg-user-btn').addEventListener('click', findUser);
    $('lg-user').addEventListener('keydown', (e) => { if (e.key === 'Enter') findUser(); });
    $('lg-opt-save').addEventListener('click', saveOptions);
    $('lg-auto-now').addEventListener('click', async () => {
      $('lg-auto-now').disabled = true;
      setStatus('Auto trace running (top destinations, one by one)…');
      try {
        const r = await api('/api/looking-glass/auto-now', { method: 'POST' });
        toast(r.note);
        setStatus('');
        await loadStatusAndOptions(); loadHistory();
      } catch (e) { setStatus(''); toast(e.message, 'err'); }
      finally { $('lg-auto-now').disabled = false; }
    });
  }

  async function load() {
    if (!loaded) { wire(); loaded = true; loadSources(); }
    await loadStatusAndOptions();
    loadHistory();
    loadStorage();
  }

  window.IPMGR.lookingGlass = { load, traceDestination };
})();
