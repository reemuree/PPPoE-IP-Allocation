/* IP Explorer frontend: search any IP / subnet / user / MAC and see every
   MikroTik service using it. DOM methods only, no innerHTML. */
(() => {
  'use strict';
  const { h, clear, toast, api, $, fmtNum, fmtTime } = window.IPMGR;
  const state = { kind: '', page: 1, pages: 1, summary: null, wired: false };

  const KIND_ICON = {
    interface_address: 'Router', ppp_secret: 'PPP user', ppp_active: 'Online',
    ppp_profile: 'Profile', dhcp_lease: 'DHCP', dhcp_network: 'DHCP net',
    pool: 'Pool', pool_used: 'Pool used', arp: 'ARP', route: 'Route',
    routing_rule: 'Rule', address_list: 'List', nat: 'NAT', mangle: 'Mangle',
    filter: 'Filter', queue: 'Queue', dns_static: 'DNS',
    hotspot_host: 'Hotspot', hotspot_user: 'Hotspot user', service: 'Service',
  };

  function usageRow(u) {
    return h('div', { class: 'ipx-usage' + (u.state === 'disabled' ? ' ipx-disabled' : '') },
      h('span', { class: `ipx-kind ipx-kind-${u.kind}`, text: KIND_ICON[u.kind] || u.kind_label }),
      h('div', { class: 'ipx-usage-main' },
        h('div', { class: 'ipx-usage-label', text: u.label }),
        u.detail ? h('div', { class: 'muted small', text: u.detail }) : null),
      h('span', { class: `ipx-state ipx-state-${u.state}`, text: u.state }));
  }

  function ipCard(entry, { open = false } = {}) {
    const kinds = [...new Set(entry.usages.map((u) => KIND_ICON[u.kind] || u.kind))];
    const head = h('button', { class: 'ipx-ip-head', type: 'button' },
      h('span', { class: 'mono ipx-ip', text: entry.ip }),
      entry.conflict ? h('span', { class: 'lg-changed', text: 'Conflict' }) : null,
      h('span', { class: 'muted small',
        text: entry.usage_count
          ? `${entry.usage_count} use(s): ${kinds.join(' · ')}`
          : 'No exact use found' }),
      h('span', { class: 'ipx-chev', text: open ? '▾' : '▸' }));
    const body = h('div', { class: 'ipx-ip-body' }, entry.usages.map(usageRow));
    body.hidden = !open;
    head.addEventListener('click', () => {
      body.hidden = !body.hidden;
      head.querySelector('.ipx-chev').textContent = body.hidden ? '▸' : '▾';
    });
    return h('div', { class: 'ipx-ip-card' + (entry.conflict ? ' ipx-conflict' : '') },
      head, body);
  }

  function containingBox(list) {
    if (!list || !list.length) return null;
    return h('div', { class: 'ipx-containing' },
      h('h3', { text: 'Inside these networks / pools / ranges' }),
      list.map((u) => h('div', { class: 'ipx-usage' },
        h('span', { class: `ipx-kind ipx-kind-${u.kind}`, text: KIND_ICON[u.kind] || u.kind_label }),
        h('div', { class: 'ipx-usage-main' },
          h('div', { class: 'ipx-usage-label', text: `${u.label} — ${u.ref}` }),
          u.detail ? h('div', { class: 'muted small', text: u.detail }) : null))));
  }

  // ------------------------------------------------------------ search
  async function search(q) {
    const box = clear($('ipx-result'));
    if (!q) return;
    $('ipx-status').textContent = `Searching ${q}…`;
    try {
      const { result } = await api(`/api/ip-explorer/search?q=${encodeURIComponent(q)}`);
      clear(box);
      if (result.type === 'ip') {
        const entry = result.ips[0];
        $('ipx-status').textContent = entry.usage_count
          ? `${entry.ip} is used in ${entry.usage_count} place(s).`
          : `${entry.ip} has no exact use on the router — check the networks below, it may still be inside a pool or subnet.`;
        box.append(ipCard(entry, { open: true }));
        const c = containingBox(result.containing);
        if (c) box.append(c);
      } else if (result.type === 'subnet') {
        const sn = result.subnet;
        $('ipx-status').textContent =
          `${sn.label}: ${fmtNum(sn.used)} used · ${fmtNum(sn.free)} free of ${fmtNum(sn.size)} addresses.`;
        const bar = h('div', { class: 'ipx-subnet-bar' },
          h('i', { class: 'ipx-subnet-used' }));
        bar.querySelector('i').style.width =
          `${sn.size ? Math.max(1, Math.round(100 * sn.used / sn.size)) : 0}%`;
        box.append(bar);
        result.ips.forEach((e) => box.append(ipCard(e)));
        const c = containingBox(sn.containing);
        if (c) box.append(c);
      } else {
        $('ipx-status').textContent = result.total
          ? `${fmtNum(result.total)} IP(s) match “${q}”.`
          : `No IP matches “${q}”. Try an IP, subnet, username, MAC or hostname.`;
        result.ips.forEach((e) => box.append(ipCard(e, { open: result.ips.length === 1 })));
      }
    } catch (e) {
      $('ipx-status').textContent = '';
      toast(e.message, 'err');
    }
  }

  // ------------------------------------------------------------ browse
  async function browse() {
    const params = new URLSearchParams({ page: state.page, page_size: 50 });
    if (state.kind) params.set('kind', state.kind);
    const r = await api(`/api/ip-explorer/list?${params}`);
    state.pages = r.pages;
    const box = clear($('ipx-browse'));
    if (!r.rows.length) {
      box.append(h('p', { class: 'muted small', text: 'No IPs in this category.' }));
    }
    r.rows.forEach((e) => box.append(ipCard(e)));
    $('ipx-browse-note').textContent = `${fmtNum(r.total)} IP(s)`;
    $('ipx-page-info').textContent = `Page ${r.page} of ${r.pages}`;
    $('ipx-page-num').textContent = `${r.page} / ${r.pages}`;
    $('ipx-prev').disabled = r.page <= 1;
    $('ipx-next').disabled = r.page >= r.pages;
  }

  function renderChips(summary) {
    const box = clear($('ipx-chips'));
    const chip = (kind, label, count) => {
      const b = h('button', { type: 'button',
        class: 'ipx-chip' + (state.kind === kind ? ' active' : ''),
        text: `${label} · ${fmtNum(count)}` });
      b.addEventListener('click', () => {
        state.kind = kind; state.page = 1;
        $('ipx-browse-title').textContent = kind
          ? `${label} IPs` : 'All IPs in use';
        renderChips(summary);
        browse().catch((e) => toast(e.message, 'err'));
      });
      return b;
    };
    box.append(chip('', 'All services', summary.total_ips));
    summary.kinds.filter((k) => k.ips > 0)
      .forEach((k) => box.append(chip(k.kind, k.label, k.ips)));
  }

  async function loadSummary(refresh = false) {
    const r = await api(`/api/ip-explorer/summary${refresh ? '?refresh=1' : ''}`);
    state.summary = r.summary;
    const s = r.summary;
    $('ipx-note').textContent =
      `${fmtNum(s.total_ips)} IPs · ${fmtNum(s.total_usages)} usages · ` +
      `${fmtNum(s.network_refs)} networks/pools · ${fmtNum(s.conflicts)} conflict(s) · ` +
      `read from router ${fmtTime(s.fetched_at)}` +
      (s.unavailable.length ? ` · unavailable: ${s.unavailable.join(', ')}` : '');
    const glance = clear($('ipx-glance'));
    const top = s.kinds.filter((k) => k.ips > 0)
      .sort((a, b) => b.ips - a.ips).slice(0, 5);
    top.forEach((k) => glance.append(h('div', { class: 'lg-store-row' },
      h('span', { text: k.label }), h('strong', { text: fmtNum(k.ips) }))));
    if (s.conflicts) {
      glance.append(h('p', { class: 'hero-empty',
        text: `${s.conflicts} IP conflict(s) — search the IP to see both owners.` }));
    }
    renderChips(s);
    return s;
  }

  function wire() {
    if (state.wired) return;
    state.wired = true;
    $('ipx-search-btn').addEventListener('click', () => search($('ipx-search').value.trim()));
    $('ipx-search').addEventListener('keydown', (e) => {
      if (e.key === 'Enter') search($('ipx-search').value.trim());
    });
    let debounce = null;
    $('ipx-search').addEventListener('input', () => {
      clearTimeout(debounce);
      const q = $('ipx-search').value.trim();
      if (q.length >= 3) debounce = setTimeout(() => search(q), 450);
    });
    $('ipx-refresh').addEventListener('click', async () => {
      try {
        await loadSummary(true);
        await browse();
        toast('IP usage refreshed from the router.');
      } catch (e) { toast(e.message, 'err'); }
    });
    $('ipx-prev').addEventListener('click', () => { state.page -= 1; browse(); });
    $('ipx-next').addEventListener('click', () => { state.page += 1; browse(); });
  }

  async function load() {
    wire();
    await loadSummary();
    await browse();
  }

  // ------------------------------------------------------------ dashboard
  async function loadDashboard() {
    const s = await loadSummary();
    $('dash-ipx-note').textContent =
      `${fmtNum(s.total_ips)} IPs in use across ${s.kinds.filter((k) => k.ips).length} services · ` +
      `${fmtNum(s.conflicts)} conflict(s) · updated ${fmtTime(s.fetched_at)}`;
    const kpi = (label, value, sub) => h('article', { class: 'card kpi' },
      h('div', { class: 'kpi-label', text: label }),
      h('div', { class: 'kpi-value', text: value }),
      h('div', { class: 'kpi-sub', text: sub }));
    const byKind = Object.fromEntries(s.kinds.map((k) => [k.kind, k.ips]));
    clear($('dash-ipx-kpis')).append(
      kpi('IPs in use', fmtNum(s.total_ips), `${fmtNum(s.total_usages)} total usages`),
      kpi('PPP users with IP', fmtNum((byKind.ppp_secret || 0)),
        `${fmtNum(byKind.ppp_active || 0)} online now`),
      kpi('DHCP leases', fmtNum(byKind.dhcp_lease || 0),
        `${fmtNum(byKind.arp || 0)} ARP entries`),
      kpi('IP conflicts', fmtNum(s.conflicts),
        s.conflicts ? 'Same IP, multiple owners — check IP Explorer' : 'No double-claimed IPs'));
    const grid = clear($('dash-ipx-kinds'));
    s.kinds.filter((k) => k.ips > 0).forEach((k) => {
      const b = h('button', { class: 'ipx-kind-card', type: 'button' },
        h('span', { class: 'ipx-kind-name', text: k.label }),
        h('strong', { text: fmtNum(k.ips) }),
        h('span', { class: 'muted small', text: 'IPs' }));
      b.addEventListener('click', () => {
        state.kind = k.kind; state.page = 1;
        location.hash = 'ip-explorer';
      });
      grid.append(b);
    });
    const goSearch = () => {
      const q = $('dash-ipx-search').value.trim();
      location.hash = 'ip-explorer';
      setTimeout(() => { $('ipx-search').value = q; if (q) search(q); }, 350);
    };
    $('dash-ipx-btn').onclick = goSearch;
    $('dash-ipx-search').onkeydown = (e) => { if (e.key === 'Enter') goSearch(); };
  }

  window.IPMGR.ipExplorer = { load, loadDashboard, search };
})();
