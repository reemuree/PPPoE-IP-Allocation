/* OLT Monitoring frontend. Reads cached snapshots only — opening this page
   never polls the OLT. DOM methods only, no innerHTML. */
(() => {
  'use strict';
  const { h, clear, toast, api, $, fmtNum, fmtTime } = window.IPMGR;
  const state = { olts: [], selected: null, wired: false, pollSeconds: 180 };

  const GRADE = {
    best: ['Best RX', '#047857'], good: ['Good RX', '#65a30d'],
    low: ['Low RX', '#d97706'], critical: ['Critical RX', '#dc2626'],
    unknown: ['Unknown RX', '#94a3b8'], offline: ['Offline', '#e11d48'],
  };

  function dbm(v) { return v == null ? '—' : `${v.toFixed(2)} dBm`; }

  function donut(counts) {
    const total = Math.max(1, counts.total);
    const parts = [
      ['best', counts.best], ['good', counts.good], ['low', counts.low],
      ['unknown', counts.unknown_rx], ['offline', counts.offline],
    ].filter(([, n]) => n > 0);
    let acc = 0;
    const stops = parts.map(([g, n]) => {
      const from = (acc / total) * 360; acc += n;
      return `${GRADE[g][1]} ${from}deg ${(acc / total) * 360}deg`;
    }).join(', ');
    return h('div', { class: 'olt-donut-wrap' },
      h('div', { class: 'olt-donut', style: `background: conic-gradient(${stops || '#e2e8f0 0deg 360deg'})` },
        h('div', { class: 'olt-donut-hole' },
          h('strong', { text: String(counts.total) }),
          h('span', { text: 'ONUs' }))),
      h('ul', { class: 'olt-legend' },
        [['best', counts.best], ['good', counts.good], ['low', counts.low],
         ['offline', counts.offline], ['unknown', counts.unknown_rx]]
          .map(([g, n]) => h('li', {},
            h('span', { class: 'olt-dot', style: `background:${GRADE[g][1]}` }),
            h('span', { text: GRADE[g][0] }), h('strong', { text: String(n) })))));
  }

  function oltCard(olt) {
    const s = olt.summary;
    const head = h('div', { class: 'olt-card-head' },
      h('div', {},
        h('h3', { text: olt.name }),
        h('p', { class: 'muted small', text: `${olt.host} · SNMP read-only` })),
      h('span', { class: 'olt-badge ' + (olt.last_error ? 'olt-bad' : 'olt-ok'),
        text: olt.last_error ? 'Error' : (s ? 'Live' : 'Waiting') }));
    if (!s) {
      return h('article', { class: 'card olt-card' }, head,
        h('p', { class: 'muted', text: olt.last_error
          || 'First poll cholche… ek minute por refresh koro.' }),
        cardActions(olt));
    }
    const cuts = s.possible_fiber_cuts || [];
    return h('article', { class: 'card olt-card' }, head,
      donut(s.counts),
      h('div', { class: 'olt-vitals' },
        vital('Online', `${s.counts.online}`), vital('Offline', `${s.counts.offline}`),
        vital('Low RX', `${s.counts.low}`),
        vital('CPU', s.cpu_pct == null ? '—' : `${s.cpu_pct}%`),
        vital('RAM', s.mem_pct == null ? '—' : `${s.mem_pct}%`),
        vital('Temp', s.temp_c == null ? '—' : `${s.temp_c}°C`)),
      cuts.length
        ? h('p', { class: 'olt-cut', text: `⚠ Possible fiber cut: PON ${cuts.join(', ')}` })
        : null,
      (s.walk_errors && s.walk_errors.length)
        ? h('p', { class: 'olt-cut', text: `Kichu table ashe nai: ${s.walk_errors.join(' · ')}` })
        : null,
      h('p', { class: 'muted small',
        text: `Last poll ${fmtTime(s.polled_at)} · ${s.poll_ms} ms · proti ${state.pollSeconds}s-e auto` }),
      cardActions(olt));
  }

  function vital(label, value) {
    return h('div', { class: 'olt-vital' },
      h('span', { class: 'muted small', text: label }), h('strong', { text: value }));
  }

  function cardActions(olt) {
    const view = h('button', { class: 'btn btn-sm btn-primary', type: 'button', text: 'ONU details' });
    view.addEventListener('click', () => selectOlt(olt.id));
    const poll = h('button', { class: 'btn btn-sm', type: 'button', text: 'Poll now' });
    poll.addEventListener('click', async () => {
      poll.disabled = true;
      try {
        const r = await api(`/api/olt/${olt.id}/poll`, { method: 'POST', body: {} });
        toast(r.skipped ? 'Ektu agei poll hoyeche — OLT-ke chap na dite 1 min wait.' : 'Poll done');
        await load();
      } catch (e) { toast(e.message, 'err'); }
      poll.disabled = false;
    });
    const del = h('button', { class: 'btn btn-sm', type: 'button', text: 'Remove' });
    del.addEventListener('click', async () => {
      if (!confirm(`Remove OLT "${olt.name}"?`)) return;
      await api(`/api/olt/${olt.id}`, { method: 'DELETE' });
      if (state.selected === olt.id) state.selected = null;
      await load();
    });
    return h('div', { class: 'olt-actions' }, view, poll, del);
  }

  function ponBars(olt) {
    const s = olt.summary;
    if (!s || !s.pons.length) return null;
    return h('article', { class: 'card' },
      h('header', { class: 'card-head' }, h('h2', { text: `${olt.name} — PON ports` })),
      h('div', { class: 'olt-pon-grid' }, s.pons.map((p) => {
        const pct = Math.min(100, (p.total / 64) * 100);
        return h('div', { class: 'olt-pon' },
          h('div', { class: 'olt-pon-head' },
            h('strong', { text: `PON ${p.pon}` }),
            h('span', { class: 'muted small', text: p.tx_dbm == null ? 'TX —' : `TX ${dbm(p.tx_dbm)}` })),
          h('div', { class: 'olt-bar' },
            h('div', { class: 'olt-bar-fill' + (pct > 90 ? ' olt-bar-hot' : ''),
              style: `width:${pct}%` })),
          h('p', { class: 'muted small',
            text: `${p.total} / 64 · ${p.online} online · ${p.offline} offline`
              + (p.low_rx ? ` · ${p.low_rx} low RX` : '')
              + (p.temp_c != null ? ` · ${p.temp_c}°C` : '') }));
      })),
      s.uplinks && s.uplinks.length
        ? h('div', { class: 'olt-uplinks' },
            h('h3', { text: 'Uplinks' }),
            s.uplinks.filter((u) => u.link_up || u.down_bytes).map((u) =>
              h('p', { class: 'small' },
                h('strong', { text: u.name }),
                ` ${u.link_up ? 'up' : 'down'}${u.speed ? ' · ' + u.speed : ''}`
                + (u.rx_dbm != null ? ` · RX ${dbm(u.rx_dbm)}` : '')
                + (u.tx_dbm != null ? ` · TX ${dbm(u.tx_dbm)}` : '')
                + (u.down_bytes != null ? ` · ↓${fmtNum(u.down_bytes)} B ↑${fmtNum(u.up_bytes || 0)} B` : ''))))
        : null);
  }

  async function loadOnus() {
    const box = clear($('olt-onus'));
    if (!state.selected) {
      box.append(h('p', { class: 'muted', text: 'Upor theke ekta OLT select koro.' }));
      return;
    }
    const q = $('olt-search').value.trim();
    const status = $('olt-status').value;
    const data = await api(`/api/olt/${state.selected}/onus?q=${encodeURIComponent(q)}&status=${status}`);
    if (!data.onus.length) {
      box.append(h('p', { class: 'muted', text: 'Kono ONU mile nai.' }));
      return;
    }
    const rows = data.onus.map((o) => h('tr', {},
      h('td', { text: `${o.pon}/${o.onu}` }),
      h('td', {}, h('span', { class: 'olt-dot', style: `background:${GRADE[o.grade][1]}` }),
        o.online ? ' Online' : ` Offline${o.dereg_reason ? ' (' + o.dereg_reason + ')' : ''}`),
      h('td', { class: 'mono small', text: o.mac || '—' }),
      h('td', { text: o.description || '—' }),
      h('td', { text: dbm(o.rx_dbm) }),
      h('td', { text: dbm(o.tx_dbm) }),
      h('td', { text: dbm(o.olt_rx_dbm) }),
      h('td', { text: o.distance_m == null ? '—' : `${o.distance_m} m` }),
      h('td', { class: 'muted small', text: o.online ? (o.alive || '') : (o.last_dereg || '') })));
    box.append(h('div', { class: 'table-wrap' }, h('table', { class: 'table' },
      h('thead', {}, h('tr', {}, ['PON/ONU', 'Status', 'MAC', 'Description', 'ONU RX',
        'ONU TX', 'OLT RX', 'Distance', 'Alive / Last down']
        .map((t) => h('th', { text: t })))),
      h('tbody', {}, rows))));
  }

  function selectOlt(id) {
    state.selected = id;
    renderDetail();
    loadOnus().catch((e) => toast(e.message, 'err'));
  }

  function renderDetail() {
    const box = clear($('olt-detail'));
    const olt = state.olts.find((o) => o.id === state.selected);
    if (olt) { const bars = ponBars(olt); if (bars) box.append(bars); }
  }

  async function load() {
    const data = await api('/api/olt');
    state.olts = data.olts;
    state.pollSeconds = data.poll_seconds;
    const box = clear($('olt-cards'));
    if (!state.olts.length) {
      box.append(h('p', { class: 'muted',
        text: 'Ekhono kono OLT add kora hoy nai. Niche theke add koro — IP ar Read-Only community lagbe.' }));
    } else {
      state.olts.forEach((o) => box.append(oltCard(o)));
      if (!state.selected) state.selected = state.olts[0].id;
    }
    renderDetail();
    await loadOnus();
  }

  function wire() {
    if (state.wired) return;
    state.wired = true;
    $('olt-add-btn').addEventListener('click', async () => {
      const name = $('olt-name').value.trim();
      const host = $('olt-host').value.trim();
      const community = $('olt-community').value.trim() || 'public';
      if (!name || !host) { toast('Name ar OLT IP lagbe', 'err'); return; }
      try {
        await api('/api/olt', { method: 'POST', body: { name, host, community } });
        toast('OLT add hoyeche — first poll cholche');
        $('olt-name').value = ''; $('olt-host').value = ''; $('olt-community').value = '';
        setTimeout(() => load().catch(() => {}), 4000);
        await load();
      } catch (e) { toast(e.message, 'err'); }
    });
    let timer;
    $('olt-search').addEventListener('input', () => {
      clearTimeout(timer);
      timer = setTimeout(() => loadOnus().catch((e) => toast(e.message, 'err')), 300);
    });
    $('olt-status').addEventListener('change', () =>
      loadOnus().catch((e) => toast(e.message, 'err')));
  }

  window.IPMGR.olt = { load: () => { wire(); return load(); } };
})();
