import { recordPicker, renderTool, saveDownload } from './tools.js';

const app = document.querySelector('#app');
const banner = document.querySelector('#notice');
const savedViews = new Map();
const detailOrigins = new Map();
let returnPosition = null;
let user = null,
  csrf = '',
  cases = [],
  caseId = '',
  version = 0,
  timer;
const teams = ['RedZro', 'BlueZro', 'PurpleZro'];
const kinds = ['finding', 'incident', 'task', 'intel', 'rule', 'handoff'];
const severities = ['critical', 'high', 'medium', 'low', 'info'];
const statuses = ['open', 'in_progress', 'in_review', 'blocked', 'resolved', 'closed'];
const closed = ['resolved', 'closed'];
const nav = [
  [
    'Workspace',
    [
      ['overview', 'Overview', 'overview'],
      ['records', 'Records', 'records'],
      ['board', 'Task board', 'task']
    ]
  ],
  ['Team desks', teams.map((team) => [team.toLowerCase(), team, 'team'])],
  [
    'Case resources',
    [
      ['evidence', 'Evidence vault', 'vault'],
      ['reports', 'Reports & imports', 'reports'],
      ['brief', 'Private brief', 'brief'],
      ['audit', 'Audit trail', 'activity']
    ]
  ]
];
const paths = {
  overview:
    '<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/>',
  records: '<rect x="5" y="4" width="15" height="17" rx="2"/><path d="M8 4V2M16 4V2M9 10h7M9 14h7"/>',
  vault:
    '<rect x="3" y="5" width="18" height="15" rx="2"/><circle cx="11" cy="12" r="3"/><path d="M17 10v4M7 19v2m10-2v2"/>',
  reports: '<path d="M6 3h9l4 4v14H6zM14 3v5h5M9 12h7M9 16h5"/>',
  brief:
    '<path d="M11 5H5v16h14v-6"/><rect x="13" y="6" width="8" height="7" rx="1"/><path d="M15 6V4a2 2 0 0 1 4 0v2M8 16h7"/>',
  activity: '<path d="M2 13h5l3-7 4 13 3-8h5"/>',
  lock: '<rect x="5" y="10" width="14" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3M12 14v3"/>',
  scope: '<path d="M3 7V5a1 1 0 0 1 1-1h6l2 3h8a1 1 0 0 1 1 1v11a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1z"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  close: '<path d="m5 5 14 14M19 5 5 19"/>',
  menu: '<path d="M3 6h18M3 12h18M3 18h18"/>',
  stop: '<path d="M6 3h7v5M6 3v18h7v-5m-2-4h11m-5-5 5 5-5 5"/>',
  incident:
    '<path d="M9.9 4.4a2.4 2.4 0 0 1 4.2 0l7 12.3a2.4 2.4 0 0 1-2.1 3.6H5a2.4 2.4 0 0 1-2.1-3.6zM12 9v4m0 3v.1"/>',
  finding: '<path d="M4 21V4m0 1c6-5 10 5 17 0l-2 8c-7 5-9-5-15 0"/>',
  task: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="m7 12 3 3 7-7"/>',
  arrow: '<path d="m12 5-7 7 7 7m-7-7h15"/>',
  download: '<path d="M12 3v12m-5-5 5 5 5-5M4 16v5h16v-5"/>',
  edit: '<path d="m4 16 11-11 4 4-11 11-5 1zM13 7l4 4"/>',
  bars: '<path d="M4 20h17M7 16v-4m5 4V5m5 11v-7"/>',
  chain:
    '<path d="m8 16-2 2a3 3 0 0 1-4-4l5-5a3 3 0 0 1 4 0m2 6a3 3 0 0 0 4 0l5-5a3 3 0 0 0-4-4l-2 2M8 15l8-8"/>',
  shield: '<path d="m12 2 8 4v6c0 5-4 8-8 10-4-2-8-5-8-10V6z"/><path d="m8 12 3 3 5-6"/>',
  layers: '<path d="m12 3 10 5-10 5L2 8zm-9 10 9 5 9-5M3 17l9 5 9-5"/>'
};
function icon(name) {
  return `<svg class="icon" viewBox="0 0 24 24" aria-hidden="true">${paths[name] || paths.records}</svg>`;
}
function esc(value) {
  return String(value ?? '').replace(
    /[&<>"']/g,
    (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[ch]
  );
}
function nice(value) {
  return String(value || '')
    .replaceAll('_', ' ')
    .replaceAll('.', ' ')
    .replace(/^\w/, (c) => c.toUpperCase());
}
function badge(v) {
  return `<span class="badge ${[...severities, ...statuses, 'pass', 'fail', 'planned'].includes(v) ? v : ''}">${esc(nice(v))}</span>`;
}
function teamBadge(t) {
  return `<span class="team-label">${teamMark(t)}${esc(t)}</span>`;
}
function teamMark(t) {
  return `<span aria-hidden="true" class="team-symbol ${{ RedZro: 'red', BlueZro: 'blue', PurpleZro: 'purple' }[t] || ''}"></span>`;
}
function brand() {
  return '<span class="brand"><img src="/brand.svg" alt=""><span>Op<em>Zro</em><small>CYBERZRO COMMAND CENTER</small></span></span>';
}
function url(route, params = {}) {
  const p = new URLSearchParams({ ...(caseId ? { case: caseId } : {}), ...params });
  return `#/${route}${p.size ? '?' + p : ''}`;
}
app.addEventListener('click', (event) => {
  const a = event.target.closest('a[href^="#/record/"]');
  if (a && !event.ctrlKey && !event.metaKey && !event.shiftKey && !event.altKey) {
    const target = new URL(a.href).hash;
    detailOrigins.set(target, { hash: location.hash || url('overview'), y: window.scrollY });
  }
});

function recordUrl(id) {
  return url('record/' + encodeURIComponent(id));
}
function endpoint(tail = '') {
  return `/api/cases/${encodeURIComponent(caseId)}${tail}`;
}
function time(value) {
  if (!value) return '—';
  const d = new Date(value);
  return Number.isNaN(d.getTime())
    ? String(value)
    : new Intl.DateTimeFormat(undefined, {
        month: 'short',
        day: 'numeric',
        hour: '2-digit',
        minute: '2-digit',
        timeZone: 'UTC',
        hour12: false
      }).format(d) + ' UTC';
}
function options(values, current, all = '') {
  return `${all ? `<option value="">${esc(all)}</option>` : ''}${values.map((v) => `<option value="${esc(v)}"${v === current ? ' selected' : ''}>${esc(nice(v))}</option>`).join('')}`;
}
function notice(message, level = 'success') {
  clearTimeout(timer);
  banner.textContent = message;
  banner.dataset.level = level;
  timer = setTimeout(() => {
    banner.textContent = '';
  }, 4800);
}
async function api(path, { method = 'GET', body } = {}) {
  const headers = { Accept: 'application/json' };
  if (method !== 'GET' && csrf) headers['X-CSRF-Token'] = csrf;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const requestingUser = user,
    requestingCsrf = csrf;
  const response = await fetch(path, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    cache: 'no-store',
    credentials: 'same-origin'
  });
  let data;
  try {
    data = await response.json();
  } catch {
    data = null;
  }
  if (!response.ok) {
    const err = new Error(data?.error || `Request failed (${response.status})`);
    err.status = response.status;
    if (
      response.status === 401 &&
      user &&
      user === requestingUser &&
      csrf === requestingCsrf &&
      path !== '/api/login'
    ) {
      clearSession();
      login('Your session expired. Sign in to reopen your workspace.');
    }
    throw err;
  }
  return data;
}
// A failed integrity check must stay visible and must never save an API error as a report.
async function onDownload(event) {
  const anchor = event.target.closest('a[download]');
  if (!anchor) return;
  event.preventDefault();
  if (anchor.getAttribute('aria-busy') === 'true') return;
  anchor.setAttribute('aria-busy', 'true');
  try {
    await saveDownload(anchor.href, anchor.textContent.trim());
  } catch (err) {
    notice(err.message, 'error');
  } finally {
    anchor.removeAttribute('aria-busy');
  }
}
app.addEventListener('click', onDownload);
function clearSession() {
  user = null;
  cases = [];
  csrf = '';
  caseId = '';
  version++;
  closeDialog();
  savedViews.clear();
  detailOrigins.clear();
  returnPosition = null;
  banner.textContent = '';
}
function adopt(s) {
  user = s.user;
  csrf = s.csrf;
  cases = s.cases || [];
  if (!cases.some((c) => c.id === caseId)) caseId = cases[0]?.id || '';
}
function closeDialog() {
  document.querySelector('dialog[open]')?.close();
}
function login(message = '') {
  document.title = 'Sign in · OpZro';
  app.innerHTML = `<main class="login"><section class="login-main">${brand()}<div class="signin"><p class="eyebrow">Operator access</p><h1>Sign in to OpZro</h1><p>Open your assigned CyberZro engagements with your named operator account.</p><form id="signin"><label class="field">Username<input required autocomplete="username" name="username" autofocus maxlength="128"></label><label class="field">Password<input required type="password" autocomplete="current-password" name="password"></label><p class="alert" role="alert">${esc(message)}</p><button type="submit" class="btn primary">Sign in</button></form></div><div class="signin-footer">${icon('lock')} Private team workspace</div></section><aside class="login-art" aria-hidden="true"><div class="artmark"><img src="/brand.svg" alt=""></div><div class="art-text"><h2>CyberZro Command Center</h2><p>RedZro &nbsp;/&nbsp; BlueZro &nbsp;/&nbsp; PurpleZro</p></div></aside></main>`;
  const f = document.querySelector('#signin');
  f.addEventListener('submit', async (e) => {
    e.preventDefault();
    const btn = f.querySelector('button'),
      msg = f.querySelector('.alert');
    btn.disabled = true;
    msg.textContent = '';
    try {
      adopt(await api('/api/login', { method: 'POST', body: Object.fromEntries(new FormData(f)) }));
      await refresh();
    } catch (err) {
      msg.textContent = err.message;
      f.elements.password.value = '';
      f.elements.password.focus();
    } finally {
      btn.disabled = false;
    }
  });
}
function routeInfo() {
  const raw = location.hash.slice(1).replace(/^\/?/, ''),
    idx = raw.indexOf('?');
  const route = (idx < 0 ? raw : raw.slice(0, idx)) || 'overview';
  return { route, params: new URLSearchParams(idx < 0 ? '' : raw.slice(idx + 1)) };
}
function navLabel(route) {
  return (
    nav.flatMap((n) => n[1]).find((n) => n[0] === route)?.[1] ||
    (route.startsWith('record/') ? 'Record details' : route === 'settings' ? 'Case access' : 'Workspace')
  );
}
function shell(route) {
  const section = route.startsWith('record/') ? 'records' : route;
  const activeCase = cases.find((c) => c.id === caseId);
  const canManage = user.role === 'admin' || (user.role === 'analyst' && activeCase?.owner_id === user.id);
  const links =
    nav
      .map(
        ([group, entries]) =>
          `<div class="group-name">${group}</div>${entries.map(([r, label, ic]) => `<a class="nav-link" href="${esc(url(r))}"${r === section ? ' aria-current="page"' : ''}>${ic === 'team' ? teamMark(label) : icon(ic)}<span>${label}</span></a>`).join('')}`
      )
      .join('') +
    (canManage && activeCase
      ? `<a class="nav-link" href="${esc(url('settings'))}"${section === 'settings' ? ' aria-current="page"' : ''}>${icon('lock')}<span>Case access</span></a>`
      : '');
  app.innerHTML = `<a class="skip" href="#content">Skip to content</a><div class="shell"><button class="scrim" tabindex="-1" aria-label="Close menu"></button><aside class="rail" aria-label="Workspace navigation" id="rail"><div class="rail-brand"><a href="${esc(url('overview'))}">${brand()}</a><button class="icon-btn mobile-only" id="close-menu" aria-label="Close navigation">${icon('close')}</button></div><nav class="rail-nav" aria-label="Workspace">${links}</nav><div class="rail-footer"><div class="avatar" aria-hidden="true">${esc(user.username.slice(0, 2).toUpperCase())}</div><div class="identity"><strong>${esc(user.username)}</strong><small>${esc(nice(user.role))}</small></div><button class="icon-btn" id="signout" aria-label="Sign out" title="Sign out">${icon('stop')}</button></div></aside><div class="screen"><header class="topbar"><button class="icon-btn mobile-only" id="menu" aria-controls="rail" aria-expanded="false" aria-label="Open navigation">${icon('menu')}</button><span class="mobile-brand" aria-hidden="true"><img src="/brand.svg" alt="">OpZro</span><div class="crumb">${icon('layers')}<span class="outer">Workspace</span><span class="slash">/</span><strong>${esc(navLabel(route))}</strong></div><div class="scope">${icon('scope')}<label class="scope-label" for="case-select">ENGAGEMENT</label><select id="case-select" aria-label="Engagement">${cases.map((c) => `<option value="${esc(c.id)}"${c.id === caseId ? ' selected' : ''}>${esc(c.title)}</option>`).join('')}${user.role !== 'viewer' ? '<option value="_new">＋ New engagement</option>' : ''}</select></div>${activeCase ? `<p class="mobile-scope-name">${esc(activeCase.title)}</p>` : ''}</header><main id="content" class="content" tabindex="-1"><div class="loading" role="status">Loading workspace…</div></main></div></div>`;
  const menu = document.querySelector('#menu'),
    rail = document.querySelector('#rail'),
    screen = document.querySelector('.screen');
  function toggle(open) {
    document.querySelector('.shell').classList.toggle('menu-open', open);
    menu.setAttribute('aria-expanded', String(open));
    screen.inert = open;
    if (open) document.querySelector('#close-menu').focus();
    else menu.focus();
  }
  menu.onclick = () => toggle(true);
  document.querySelector('#close-menu').onclick = () => toggle(false);
  document.querySelector('.scrim').onclick = () => toggle(false);
  rail.onkeydown = (e) => {
    if (menu.getAttribute('aria-expanded') !== 'true') return;
    if (e.key === 'Escape') toggle(false);
    if (e.key === 'Tab') {
      const fs = [...rail.querySelectorAll('button,a')],
        f = fs[0],
        l = fs.at(-1);
      if (e.shiftKey && document.activeElement === f) {
        e.preventDefault();
        l.focus();
      } else if (!e.shiftKey && document.activeElement === l) {
        e.preventDefault();
        f.focus();
      }
    }
  };
  rail.querySelectorAll('a').forEach(
    (a) =>
      (a.onclick = () => {
        if (menu.getAttribute('aria-expanded') === 'true') toggle(false);
      })
  );
  document.querySelector('.skip').onclick = (e) => {
    e.preventDefault();
    document.querySelector('#content').focus();
  };
  document.querySelector('#case-select').onchange = (e) => {
    const selected = e.target.value;
    if (selected === '_new') {
      e.target.value = caseId;
      newCase();
      return;
    }
    caseId = selected;
    location.hash = url('overview');
  };
  document.querySelector('#signout').onclick = async () => {
    try {
      await api('/api/logout', { method: 'POST', body: {} });
      clearSession();
      history.replaceState(null, '', location.pathname);
      login();
    } catch (err) {
      if (user) notice(err.message, 'error');
    }
  };
}
function pageHead(name, subtitle, actions = '', eyebrow = 'Engagement workspace') {
  return `<header class="pagehead"><div><p class="eyebrow">${esc(eyebrow)}</p><h1>${esc(name)}</h1>${subtitle ? `<p>${esc(subtitle)}</p>` : ''}</div>${actions ? `<div class="actions">${actions}</div>` : ''}</header>`;
}
function addButton() {
  return user.role !== 'viewer'
    ? `<button class="btn primary" data-new>${icon('plus')}New record</button>`
    : '';
}
function bindNew(root, defaults = {}) {
  root.querySelector('[data-new]')?.addEventListener('click', () => recordForm(null, defaults));
}
function panel(title, ic, body, action = '') {
  return `<section class="panel"><div class="panel-head"><h2>${icon(ic)}${esc(title)}</h2>${action}</div>${body}</section>`;
}
function details(items) {
  return `<dl class="definition">${items.map(([term, value, full]) => `<div${full ? ' class="span"' : ''}><dt>${esc(term)}</dt><dd>${esc(value || 'Not recorded')}</dd></div>`).join('')}</dl>`;
}
function table(records) {
  return records.length
    ? `<div class="table-wrap"><table class="record-table"><thead><tr><th>Record</th><th>Team</th><th>Status</th><th>Severity</th><th>Updated</th></tr></thead><tbody>${records.map((r) => `<tr><td><a class="record-link" href="${esc(recordUrl(r.id))}">${esc(r.title)}</a><small class="secondary">${esc(nice(r.kind))}</small></td><td>${teamBadge(r.team)}</td><td class="state-cell">${badge(r.status)}</td><td>${badge(r.severity)}</td><td class="date-cell"><small>${esc(time(r.updated_at))}</small></td></tr>`).join('')}</tbody></table></div>`
    : '<div class="empty">No records match this view.</div>';
}
function auditList(events, full = false) {
  return events?.length
    ? `<ol class="recent-list">${events.map((e) => `<li><span class="audit-mark">${icon('activity')}</span><div><div class="event-title">${esc(nice(e.action))}</div>${full && e.detail ? `<div class="event-meta">${esc(e.detail)}</div>${e.record_id ? `<a class="audit-record-link" href="${esc(recordUrl(e.record_id))}">Open record</a>` : ''}` : ''}<div class="event-meta">${esc(e.actor)} · ${esc(time(e.created_at))}</div></div></li>`).join('')}</ol>`
    : '<p class="empty">No audit events yet.</p>';
}
function metric(label, n, ic, color, route, params, meta) {
  return `<a class="metric" href="${esc(url(route, params))}"><span class="metric-label">${label}</span><span class="metric-icon ${color}">${icon(ic)}</span><strong class="count">${esc(n ?? 0)}</strong><span class="metric-meta">${esc(meta)}</span></a>`;
}
function incidentCard(r) {
  if (!r)
    return `<section class="panel handoff"><div class="panel-body"><p class="kicker">Incident handoff</p><h2 class="incident-title">No active incident</h2><a class="text-link" href="${esc(url('records', { kind: 'incident' }))}">View incident register</a></div></section>`;
  return `<section class="panel handoff"><div class="panel-body"><div class="handoff-top"><span class="kicker">${icon('incident')} Incident handoff</span>${badge(r.severity)}</div><h2 class="incident-title">${esc(r.title)}</h2>${details(
    [
      ['Impact', r.impact],
      ['Last verified observation', r.observation],
      ['Unknowns', r.unknowns],
      ['Decision owner', r.owner],
      ['Next update', r.next_update],
      ...(r.operations?.observation_at ? [['Observation recorded', time(r.operations.observation_at)]] : []),
      ...(r.operations?.assignee
        ? [['Assigned operator', r.operations.assignee + (r.operations.assignee_active ? '' : ' (inactive)')]]
        : []),
      ...(r.operations?.due_at
        ? [
            [
              'Follow-up deadline',
              time(r.operations.due_at) + (Date.parse(r.operations.due_at) < Date.now() ? ' · Overdue' : '')
            ]
          ]
        : [])
    ]
  )}<div class="handoff-footer"><a class="btn small" href="${esc(recordUrl(r.id))}">View incident</a><a class="btn small ghost" download href="${esc(endpoint('/exports/handoff?record_id=' + encodeURIComponent(r.id)))}">${icon('download')}Download handoff</a></div></div></section>`;
}
function overview(root, data) {
  const c = data.counts || {},
    by = c.by_severity || {},
    total = Object.values(by).reduce((a, b) => a + Number(b), 0);
  const chart = panel(
    'Severity distribution',
    'bars',
    `<div class="panel-body scale">${severities.map((s) => `<div class="scale-row ${s}"><span>${nice(s)}</span><progress aria-label="${nice(s)} severity" value="${Number(by[s]) || 0}" max="${Math.max(1, total)}"></progress><b>${Number(by[s]) || 0}</b></div>`).join('')}<div class="scale-foot"><b>${esc(total)}</b> case records</div></div>`
  );
  root.innerHTML =
    pageHead('Operations overview', data.case.summary || data.case.title, addButton(), data.case.id) +
    `<div class="metric-grid">${metric('Open incidents', c.open_incidents, 'incident', 'inc', 'records', { kind: 'incident', active: '1' }, 'of ' + (c.by_kind?.incident || 0) + ' total')}${metric('Open findings', c.open_findings, 'finding', 'find', 'records', { kind: 'finding', active: '1' }, 'of ' + (c.by_kind?.finding || 0) + ' total')}${metric('Open tasks', c.open_tasks, 'task', 'work', 'records', { kind: 'task', active: '1' }, 'of ' + (c.by_kind?.task || 0) + ' total')}${metric('Evidence items', c.evidence, 'vault', 'proof', 'evidence', {}, '')}</div><div class="overview-row">${incidentCard(data.active_incident)}${chart}</div>${panel('Recent records', 'records', table((data.recent_records || []).slice(0, 5)), `<a class="text-link" href="${esc(url('records'))}">View all records</a>`)}${panel('Recent activity', 'activity', auditList((data.recent_audit || []).slice(0, 3)), `<a class="text-link" href="${esc(url('audit'))}">View audit trail</a>`)}`;
  const incidents = data.active_incidents || [];
  if (incidents.length > 1)
    root.querySelector('.overview-row').after(
      Object.assign(document.createElement('div'), {
        innerHTML: panel(
          'Active incident queue',
          'incident',
          table(incidents) + pager({ total: c.open_incidents }, 'records', new URLSearchParams()),
          `<a class="text-link" href="${esc(url('records', { kind: 'incident', active: '1' }))}">View all active incidents</a>`
        )
      })
    );
  else if (!c.records && user.role !== 'viewer') {
    root.insertAdjacentHTML(
      'beforeend',
      panel(
        'Start this engagement',
        'scope',
        `<div class="panel-body"><p>Add the first record, then confirm case scope, operators and recovery ownership.</p>
       <a href="${esc(url('settings'))}">Review case access</a></div>`
      )
    );
  }
  bindNew(root);
}

function pager(data, route, params) {
  const base = Object.fromEntries(params);
  delete base.case;
  const first = { ...base };
  delete first.cursor;
  delete first.before;
  return `<div class="table-foot"><span>${esc(data.total)} ${data.total === 1 ? 'result' : 'results'}</span><div class="actions">${params.has('cursor') || params.has('before') ? `<a class="btn small" href="${esc(url(route, first))}">First page</a>` : ''}${data.previous_cursor ? `<a class="btn small" href="${esc(url(route, { ...first, before: data.previous_cursor }))}">Previous page</a>` : ''}${data.next_cursor ? `<a class="btn small" href="${esc(url(route, { ...first, cursor: data.next_cursor }))}">Next page</a>` : ''}</div></div>`;
}
async function register(root, route, params) {
  const team = teams.find((t) => t.toLowerCase() === route);
  const filter = new URLSearchParams();
  for (const key of [
    'q',
    'kind',
    'severity',
    'status',
    'team',
    'cursor',
    'before',
    'active',
    'assignee',
    'sort'
  ])
    if (params.get(key)) filter.set(key, params.get(key));
  if (team) filter.set('team', team);
  filter.set('limit', '25');
  const [result, retests, priorityQueue] = await Promise.all([
    api(endpoint('/records?' + filter)),
    team === 'PurpleZro' ? api(endpoint('/records?kind=finding&status=in_review&limit=5')) : null,
    team === 'PurpleZro'
      ? api(endpoint('/review-queue?' + new URLSearchParams({ mine: params.get('mine') || '0' })))
      : team === 'BlueZro'
        ? api(endpoint('/records?kind=incident&active=1&limit=5'))
        : team === 'RedZro'
          ? api(endpoint('/records?team=RedZro&kind=finding&status=open&limit=5'))
          : null
  ]);
  const subtitle = team
    ? {
        RedZro: 'Manual observations and findings assigned to RedZro.',
        BlueZro: 'Incident response and remediation records assigned to BlueZro.',
        PurpleZro: 'Validation and independent review records assigned to PurpleZro.'
      }[team]
    : 'Search the full engagement and filter records by ownership, severity, and status.';
  function select(name, label, values) {
    return `<label class="field">${label}<select name="${name}" aria-label="${label}">${options(values, filter.get(name), 'All ' + (label === 'Status' ? 'statuses' : label.toLowerCase() + (label === 'Severity' ? ' levels' : 's')))}</select></label>`;
  }
  const viewKey = caseId + ':' + route;
  const filterOrder =
    '<label class="field">Sort<select name="sort" aria-label="Sort"><option value="">Recently updated</option>' +
    '<option value="title"' +
    (filter.get('sort') === 'title' ? ' selected' : '') +
    '>Title (Z–A)</option></select></label>';
  const form = `<form class="filterbar"><label class="field search">Search records<input type="search" name="q" value="${esc(filter.get('q'))}" placeholder="Search titles and details"></label>${select('kind', 'Kind', kinds)}${select('severity', 'Severity', severities)}${select('status', 'Status', statuses)}${team ? '' : select('team', 'Team', teams)}${filterOrder}<button class="btn">Apply</button>${[...filter.keys()].some((k) => !['limit', 'team'].includes(k)) || (!team && filter.has('team')) ? `<a class="btn ghost" href="${esc(url(route))}">Clear</a>` : ''}</form>`;
  root.innerHTML =
    pageHead(
      team ? team + ' desk' : 'Case records',
      subtitle,
      addButton(),
      team ? 'Team operations' : 'Case register'
    ) +
    `<section class="panel" aria-label="Record results"><div class="view-actions"><a class="btn small" href="${esc(url(route, { ...Object.fromEntries(filter), cursor: '', before: '', assignee: 'me' }))}">My work</a><button class="btn small" data-save-view>Save view for this session</button>${savedViews.has(viewKey) ? '<button class="btn small" data-open-view>Open saved view</button>' : ''}</div>${form}${filter.has('active') ? '<div class="panel-body muted">Showing active records.</div>' : ''}${table(result.items)}${pager(result, route, params)}</section>`;
  root.querySelector('[data-save-view]').onclick = () => {
    const saved = Object.fromEntries(filter);
    for (const field of ['limit', 'cursor', 'before']) delete saved[field];
    savedViews.set(viewKey, saved);
    const open = root.querySelector('[data-open-view]');
    if (!open) {
      const button = document.createElement('button');
      button.className = 'btn small';
      button.textContent = 'Open saved view';
      button.dataset.openView = '';
      button.onclick = () => {
        location.hash = url(route, savedViews.get(viewKey));
      };
      root.querySelector('.view-actions').append(button);
    }
    notice('View saved for this sign-in.');
  };
  const openSaved = root.querySelector('[data-open-view]');
  if (openSaved)
    openSaved.onclick = () => {
      location.hash = url(route, savedViews.get(viewKey));
    };
  root.querySelector('form').onsubmit = (e) => {
    e.preventDefault();
    const values = Object.fromEntries([...new FormData(e.target)].filter(([, v]) => v));
    if (filter.has('active') && !values.status) values.active = '1';
    if (filter.has('assignee')) values.assignee = filter.get('assignee');
    location.hash = url(route, values);
  };
  if (retests) {
    root.insertAdjacentHTML(
      'beforeend',
      panel(
        'Findings awaiting review',
        'shield',
        table(retests.items),
        '<a class="text-link" href="' +
          esc(url('records', { kind: 'finding', status: 'in_review' })) +
          '">View review queue</a>'
      )
    );
  }
  if (priorityQueue && team === 'PurpleZro') {
    const queue = priorityQueue
      .map((item) => {
        const age = Math.max(0, Math.floor((Date.now() - Date.parse(item.started_at)) / 86400000));
        return `<li><a href="${esc(recordUrl(item.id))}">${esc(item.title)}</a>
        <p>Assigned to ${esc(item.reviewer)} · revision ${esc(item.revision)} · ${age} days open</p></li>`;
      })
      .join('');
    root.insertAdjacentHTML(
      'beforeend',
      panel(
        'Assigned review plans',
        'shield',
        queue
          ? `<ul class="history">${queue}</ul>`
          : '<p class="empty">No assigned plans on current revisions.</p>',
        `<a class="text-link" href="${esc(url(route, { ...Object.fromEntries(filter), mine: params.get('mine') === '1' ? '0' : '1' }))}">${params.get('mine') === '1' ? 'All plans' : 'My plans'}</a>`
      )
    );
  } else if (priorityQueue && team) {
    const incidents = team === 'BlueZro';
    root
      .querySelector('.pagehead')
      .insertAdjacentHTML(
        'afterend',
        panel(
          incidents ? 'Active incidents' : 'Findings to triage',
          incidents ? 'incident' : 'finding',
          table(priorityQueue.items)
        )
      );
  }
  bindNew(
    root,
    team
      ? { team, kind: team === 'BlueZro' ? 'incident' : team === 'PurpleZro' ? 'task' : 'finding' }
      : filter.has('kind')
        ? { kind: filter.get('kind') }
        : {}
  );
}
async function board(root, params) {
  const lanes = ['open', 'in_progress', 'in_review', 'blocked', 'resolved', 'closed'];
  const filter = new URLSearchParams();
  for (const key of ['team', 'assignee']) if (params.get(key)) filter.set(key, params.get(key));
  const currentCase = caseId;
  const [pages, staff] = await Promise.all([api(endpoint('/task-board?' + filter)), api(endpoint('/staff'))]);
  const compact = params.get('view') === 'list';
  const changes = user.role !== 'viewer';
  const controls = `<form class="filterbar">
    <label class="field">Team<select name="team">${options(teams, filter.get('team'), 'All teams')}</select></label>
    <label class="field">Assignee<select name="assignee" aria-label="Assignee"><option value="">Anyone</option>
    <option value="me"${filter.get('assignee') === 'me' ? ' selected' : ''}>Assigned to me</option>
    ${staff.map((o) => `<option value="${esc(o.id)}"${String(o.id) === filter.get('assignee') ? ' selected' : ''}>${esc(o.username)}</option>`).join('')}
    </select></label>
    <label class="field">View<select name="view" aria-label="View"><option value="">Board</option><option value="list"${compact ? ' selected' : ''}>Compact list</option></select></label>
    <button class="btn">Apply</button>
  </form>`;
  const tasks = new Map();
  const columns = lanes
    .map((status) => {
      const page = pages[status];
      const cards = page.items
        .map((task) => {
          tasks.set(task.id, task);
          const deadline = task.due_at ? time(task.due_at) : '';
          const late = task.due_at && Date.parse(task.due_at) < Date.now() && !closed.includes(task.status);
          return `<div class="task-tile">
        <a class="task-card" href="${esc(recordUrl(task.id))}">${badge(task.severity)}
        <strong>${esc(task.title)}</strong><span class="task-meta">${teamBadge(task.team)}
        <span>${esc(task.assignee || task.owner || 'Unassigned')}</span></span>
        ${deadline ? `<span class="${late ? 'danger-text' : 'muted'}">${esc((late ? 'Overdue · ' : 'Due · ') + deadline)}</span>` : ''}
        ${task.blocked_reason ? `<small class="muted">Blocker · ${esc(task.blocked_reason)}</small>` : ''}</a>
        ${changes ? `<button type="button" class="btn small ghost" data-quick="${esc(task.id)}">Change status</button>` : ''}
        </div>`;
        })
        .join('');
      if (compact && !page.total) return '';
      return `<section class="panel task-column"><div class="panel-head"><h2>${esc(nice(status))}</h2>
      <span class="badge">${esc(page.total)}</span></div><div class="panel-body task-stack">
      ${cards || '<p class="muted">No tasks</p>'}
      ${page.next_cursor ? `<a href="${esc(url('records', { ...Object.fromEntries(filter), kind: 'task', status }))}">View all ${esc(page.total)} tasks</a>` : ''}
      </div></section>`;
    })
    .join('');
  root.innerHTML =
    pageHead('Task board', 'Track active, blocked and completed case work.', addButton(), 'Case operations') +
    `<section class="panel">${controls}</section><div class="board-grid${compact ? ' compact' : ''}">${columns || '<p class="empty">No matching tasks.</p>'}</div>`;
  root.querySelector('form').onsubmit = (event) => {
    event.preventDefault();
    location.hash = url(
      'board',
      Object.fromEntries([...new FormData(event.currentTarget)].filter(([, v]) => v))
    );
  };
  for (const button of root.querySelectorAll('[data-quick]')) {
    const task = tasks.get(button.dataset.quick);
    button.onclick = () =>
      modal(
        'Change task status',
        `<label class="field">Status<select name="status" aria-label="Status">${options(statuses, task.status)}</select></label>`,
        'Save status',
        async (value) => {
          if (value.status === task.status) return;
          await api(
            '/api/cases/' + encodeURIComponent(currentCase) + '/records/' + encodeURIComponent(task.id),
            {
              method: 'PATCH',
              body: { ...value, revision: task.revision }
            }
          );
          notice('Task updated.');
          await refresh();
        }
      );
  }
  bindNew(root, { kind: 'task', team: 'BlueZro' });
}
async function audit(root, params) {
  const q = new URLSearchParams({ limit: '30' });
  const fields = [
    ['q', 'Search audit'],
    ['actor', 'Operator'],
    ['action', 'Action code'],
    ['since', 'From UTC date'],
    ['until', 'Before UTC date']
  ];
  for (const key of ['cursor', 'before', ...fields.map(([name]) => name)])
    if (params.get(key)) q.set(key, params.get(key));
  const d = await api(endpoint('/audit?' + q));
  const form = `<form class="filterbar">${fields.map(([name, label]) => `<label class="field">${label}<input name="${name}" type="${['since', 'until'].includes(name) ? 'date' : name === 'q' ? 'search' : 'text'}" value="${esc(q.get(name))}"></label>`).join('')}<button class="btn">Filter</button><a href="${esc(url('audit'))}" class="btn ghost">Clear</a></form>`;
  root.innerHTML =
    pageHead(
      'Audit trail',
      'Case activity recorded with the operator and UTC timestamp.',
      '',
      'Accountability'
    ) + panel('Event history', 'activity', form + auditList(d.items, true) + pager(d, 'audit', params));
  root.querySelector('form').onsubmit = (event) => {
    event.preventDefault();
    location.hash = url(
      'audit',
      Object.fromEntries([...new FormData(event.currentTarget)].filter(([, v]) => v))
    );
  };
}
function modal(title, body, button, submit, conflict = null) {
  closeDialog();
  const origin = document.activeElement;
  const dlg = document.createElement('dialog');
  dlg.className = 'dialog';
  dlg.setAttribute('aria-labelledby', 'dialog-heading');
  dlg.innerHTML = `<form><div class="dialog-head"><h2 id="dialog-heading">${esc(title)}</h2><button type="button" class="icon-btn" data-cancel aria-label="Close dialog">${icon('close')}</button></div><div class="dialog-body">${body}<div class="alert" role="alert"></div></div><div class="dialog-foot"><button type="button" class="btn ghost" data-cancel>Cancel</button><button class="btn primary" type="submit">${esc(button)}</button></div></form>`;
  document.body.append(dlg);
  dlg.querySelectorAll('[data-cancel]').forEach((b) => (b.onclick = () => dlg.close()));
  dlg.addEventListener(
    'close',
    () => {
      dlg.remove();
      if (origin?.isConnected) origin.focus();
    },
    { once: true }
  );
  const form = dlg.querySelector('form');
  form.onsubmit = async (e) => {
    e.preventDefault();
    const send = form.querySelector('[type=submit]'),
      out = form.querySelector('.alert');
    out.textContent = '';
    send.disabled = true;
    try {
      await submit(Object.fromEntries(new FormData(form)), dlg);
      if (dlg.open) dlg.close();
    } catch (err) {
      out.textContent = err.message;
      if (err.status === 409 && conflict) {
        try {
          await conflict(out, form);
        } catch (e) {
          out.textContent = e.message;
        }
      } else if (err.status === 409) {
        out.append(' ');
        const reload = document.createElement('button');
        reload.type = 'button';
        reload.className = 'btn small';
        reload.textContent = 'Reload current record';
        reload.onclick = () => {
          dlg.close();
          void refresh();
        };
        out.append(reload);
      }
    } finally {
      send.disabled = false;
    }
  };
  dlg.showModal();
  (
    form.querySelector('input:not([type=hidden]),select,textarea') || form.querySelector('[type=submit]')
  ).focus();
  return dlg;
}
function input(name, label, value, opts = {}) {
  const { full = false, required = false, area = false, max = 5000 } = opts;
  return `<label class="field${full ? ' full' : ''}">${label}${area ? `<textarea aria-label="${esc(label)}" name="${name}" maxlength="${max}"${required ? ' required' : ''}>${esc(value)}</textarea>` : `<input aria-label="${esc(label)}" name="${name}" maxlength="${max}" value="${esc(value)}"${required ? ' required' : ''}>`}</label>`;
}
function newCase() {
  if (user.role === 'viewer') return;
  modal(
    'New engagement',
    `<div class="form-grid">${input('title', 'Engagement title', '', { full: true, required: true, max: 200 })}${input('summary', 'Summary', '', { area: true, full: true, max: 4000 })}</div>`,
    'Create engagement',
    async (values) => {
      const created = await api('/api/cases', { method: 'POST', body: values });
      adopt(await api('/api/session'));
      caseId = created.id;
      notice('Engagement created.');
      if (location.hash === url('overview')) await refresh();
      else location.hash = url('overview');
    }
  );
}
function recordForm(record, defaults = {}) {
  const r = record || defaults;
  let current = record;
  const fields = (name, label, values, initial) =>
    `<label class="field">${label}<select name="${name}" aria-label="${label}">${options(values, r[name] || initial)}</select></label>`;
  const incident = `${input('impact', 'Impact', r.impact, { area: true, max: 4000 })}${input('unknowns', 'Unknowns', r.unknowns, { area: true, max: 4000 })}${input('next_update', 'Next update', r.next_update, { max: 200 })}`;
  const ops = r.operations || {};
  const checklistText = (items = []) =>
    items.map((item) => `[${item.done ? 'x' : ' '}] ${item.label}`).join('\n');
  const entry = `<div class="form-grid">
     ${input('title', 'Title', r.title, { full: true, required: true, max: 200 })}
     ${fields('kind', 'Kind', kinds, 'finding')}${fields('team', 'Team', teams, 'RedZro')}
     ${fields('severity', 'Severity', severities, 'medium')}${fields('status', 'Status', statuses, 'open')}
     ${input('owner', 'Owner', record ? r.owner : (r.owner ?? user.username), { max: 160 })}
     ${input('source', 'Source', r.source, { max: 900 })}
     ${input('details', 'Details', r.details, { full: true, area: true, max: 16000 })}
     ${input('observation', 'Last verified observation', r.observation, { full: true, area: true, max: 4000 })}
     <div class="form-grid full" data-incident>${incident}</div>
     <div class="full" data-link-picker></div>
     <input type="hidden" name="linked_id" value="${esc(r.linked_id)}">
     <details class="full record-operations"><summary>Assignment, deadline and playbook</summary><div class="form-grid">
       <label class="field">Assigned operator<select name="assignee_id" aria-label="Assigned operator"><option value="">Unassigned</option>
       ${ops.assignee_id ? `<option value="${esc(ops.assignee_id)}" selected>${esc(ops.assignee || 'Previous assignee')}</option>` : ''}
       </select></label>
       ${input('due_at', 'Deadline with time zone', ops.due_at, { max: 60 })}
       <small class="muted full">Use ISO 8601, for example 2026-12-04T15:00:00Z.</small>
       ${input('blocked_reason', 'Blocked reason', ops.blocked_reason, { full: true, max: 500 })}
       ${input('checklist', 'Playbook checklist', checklistText(ops.checklist), { full: true, area: true, max: 6400 })}
       <small class="muted full">Use one check per line. Mark completed checks with [x].</small>
     </div></details></div>`;
  const endpointAtOpen = endpoint('/records' + (record ? '/' + encodeURIComponent(record.id) : ''));
  const caseAtOpen = caseId;
  const recordValue = (item, key) => {
    if (key === 'checklist') return checklistText(item.operations?.checklist);
    return String(
      item.operations && key in item.operations ? (item.operations[key] ?? '') : (item[key] ?? '')
    );
  };
  const dlg = modal(
    record ? 'Edit record' : 'New record',
    entry,
    record ? 'Save changes' : 'Create record',
    async (values) => {
      if ((current?.kind || values.kind) !== 'incident')
        for (const k of ['impact', 'unknowns', 'next_update']) delete values[k];
      if (current) {
        for (const k of Object.keys(values)) if (recordValue(current, k) === values[k]) delete values[k];
        if (!Object.keys(values).length) {
          notice('No changes to save.');
          return;
        }
        values.revision = current.revision;
      }
      if ('assignee_id' in values) values.assignee_id = Number(values.assignee_id) || null;
      if ('checklist' in values)
        values.checklist = values.checklist
          .split('\n')
          .map((line) => line.trim())
          .filter(Boolean)
          .map((line) => ({ label: line.replace(/^\[[ xX]\]\s*/, ''), done: /^\[x\]/i.test(line) }));
      const saved = await api(endpointAtOpen, { method: current ? 'PATCH' : 'POST', body: values });
      if (caseId !== caseAtOpen || !dlg.open) return;
      notice(current ? 'Changes saved.' : 'Record created.');
      if (routeInfo().route === 'record/' + saved.id) await refresh();
      else location.hash = recordUrl(saved.id);
    },
    record
      ? async (alert, form) => {
          const latest = await api(endpointAtOpen);
          if (!dlg.open || latest.revision === current.revision) return;
          alert.replaceChildren();
          const title = document.createElement('p');
          title.textContent =
            'A newer revision was saved. Compare the conflicting fields and choose which draft values to keep.';
          alert.append(title);
          const fields = [...new FormData(form)].filter(
            ([key, value]) => value !== recordValue(current, key)
          );
          const choices = new Map();
          for (const [name, draft] of fields) {
            const existing = recordValue(latest, name);
            if (existing === recordValue(current, name) || existing === draft) continue;
            const label = document.createElement('label');
            label.className = 'conflict-choice';
            const keep = document.createElement('input');
            keep.type = 'checkbox';
            choices.set(name, keep);
            const text = document.createElement('span');
            text.textContent = `${nice(name)} · Saved: ${existing || '(blank)'} · Draft: ${draft || '(blank)'}`;
            label.append(keep, text);
            alert.append(label);
          }
          const apply = document.createElement('button');
          apply.type = 'button';
          apply.className = 'btn small';
          apply.textContent = 'Use latest revision and keep selected draft';
          apply.onclick = () => {
            const pending = new Map(fields);
            for (const [name] of new FormData(form)) {
              const choice = choices.get(name);
              const useDraft = pending.has(name) && (!choice || choice.checked);
              const next = useDraft ? pending.get(name) : recordValue(latest, name);
              const control = form.elements.namedItem(name);
              if (
                control instanceof HTMLSelectElement &&
                !Array.from(control.options).some((o) => o.value === next)
              ) {
                control.add(new Option(next, next));
              }
              control.value = next;
            }
            current = latest;
            const linked = form.elements.namedItem('linked_id').value;
            if (linked && !Array.from(picker.select.options).some((o) => o.value === linked))
              picker.select.add(new Option(linked, linked));
            picker.select.value = linked;
            alert.textContent = 'Draft updated to the latest revision. Review it before saving.';
          };
          alert.append(apply);
        }
      : null
  );
  const picker = recordPicker(
    { caseId: caseAtOpen, api },
    { optional: true, initialRecord: r.linked_id || '' }
  );
  dlg.querySelector('[data-link-picker]').replaceChildren(picker.node);
  picker.select.addEventListener('change', () => {
    dlg.querySelector('[name=linked_id]').value = picker.select.value;
  });
  const assigned = dlg.querySelector('[name=assignee_id]');
  void api(endpoint('/staff'))
    .then((staff) => {
      if (!dlg.open) return;
      for (const operator of staff) {
        const prior = Array.from(assigned.options).find((o) => o.value === String(operator.id));
        if (prior) prior.text = operator.username;
        else assigned.add(new Option(operator.username, String(operator.id)));
      }
    })
    .catch((err) => {
      if (dlg.open) notice(err.message, 'error');
    });
  const kind = dlg.querySelector('[name=kind]'),
    section = dlg.querySelector('[data-incident]');
  if (record) kind.disabled = true;
  function update() {
    section.hidden = kind.value !== 'incident';
    section.querySelectorAll('input,textarea').forEach((i) => (i.disabled = section.hidden));
  }
  kind.onchange = update;
  update();
}

async function reviewRecovery(record, id) {
  const caseAtOpen = caseId;
  const activeVersion = version;
  const staff = record.can_manage_review ? await api(endpoint('/staff')) : [];
  if (caseId !== caseAtOpen || version !== activeVersion) return;
  const plan = record.reviews.find((entry) => entry.id === id);
  const eligible = staff.filter(
    (operator) => ![record.created_by, record.updated_by, plan.reviewer_id].includes(operator.id)
  );
  const assign = eligible
    .map((operator) => `<option value="${esc(operator.id)}">${esc(operator.username)}</option>`)
    .join('');
  modal(
    'Recover pending review',
    `<div class="form-grid">
    <p class="muted full">Pending plan by ${esc(plan.reviewer)} on revision ${esc(plan.revision)}.</p>
    <label class="field full">Action<select name="action" aria-label="Action"><option value="cancel">Cancel pending plan</option>
    ${assign ? '<option value="reassign">Reassign to a different reviewer</option>' : ''}</select></label>
    ${assign ? `<label class="field full">New reviewer<select name="assignee_id" aria-label="Assigned operator">${assign}</select></label>` : ''}
    ${input('reason', 'Recovery reason', '', { full: true, area: true, required: true, max: 500 })}
    </div>`,
    'Record recovery',
    async (body) => {
      body.assignee_id = Number(body.assignee_id) || null;
      await api(endpoint('/records/' + encodeURIComponent(record.id) + '/review/recovery'), {
        method: 'POST',
        body: { ...body, review_id: id, revision: record.revision }
      });
      notice('Review recovery recorded in the audit trail.');
      await refresh();
    }
  );
}

function reviewUI(r) {
  const base = endpoint('/records/' + encodeURIComponent(r.id) + '/review');
  const own = (r.reviews || []).find(
    (v) => v.reviewer === user.username && v.result === 'planned' && v.revision === r.revision
  );
  const evidence = r.evidence || [];
  const opts = own ? ['pass', 'fail'] : ['planned'];
  const body = `<p class="muted">Review of revision ${esc(r.revision)}. Record the expected result before verifying the observed result against attached evidence.</p><div class="form-grid"><label class="field full">Result<select name="result" aria-label="Result">${options(opts, opts[0])}</select></label>${own ? `<label class="field full">Evidence<select name="evidence_id" aria-label="Evidence" required><option value="">Select linked evidence</option>${evidence.map((e) => `<option value="${esc(e.id)}">${esc(e.name)}</option>`).join('')}</select></label>${input('observed', 'Observed result', '', { full: true, area: true, required: true, max: 4000 })}` : input('expected', 'Expected result', '', { full: true, area: true, required: true, max: 4000 })}</div>`;
  modal('Review finding', body, 'Save review', async (values) => {
    await api(base, { method: 'POST', body: { ...values, revision: r.revision } });
    notice('Review saved.');
    await refresh();
  });
}
async function detail(root, id) {
  const r = await api(endpoint('/records/' + encodeURIComponent(id)));
  const from = detailOrigins.get(location.hash);
  const backlink = from?.hash || url('records');
  const controls = `${r.kind === 'incident' ? `<a class="btn" download href="${esc(endpoint('/exports/handoff?record_id=' + encodeURIComponent(id)))}">${icon('download')}Download handoff</a>` : ''}${user.role !== 'viewer' ? `<button class="btn primary" data-edit>${icon('edit')}Edit record</button>` : ''}`;
  const evidence = (r.evidence || [])
    .map(
      (e) =>
        `<li><a download href="${esc(endpoint('/evidence/' + encodeURIComponent(e.id)))}">${esc(e.name)}</a> <small class="muted">· ${esc(e.size)} bytes</small></li>`
    )
    .join('');
  const linked = (r.linked_records || [])
    .map(
      (e) =>
        `<li><a href="${esc(recordUrl(e.id))}">${esc(e.title)}</a> <small class="muted">· ${esc(nice(e.kind))}</small></li>`
    )
    .join('');
  const review = (r.reviews || [])
    .map(
      (v) =>
        `<li>${badge(v.result)} <strong>${esc(v.reviewer)}</strong> <small class="muted">Revision ${esc(v.revision)}</small><p>Expected · ${esc(v.expected || 'Unspecified')}</p>${v.observed ? `<p>${v.result === 'cancelled' ? 'Recovery reason' : 'Observed'} · ${esc(v.observed)}</p>` : ''}
        ${v.evidence_id ? `<p>Evidence · ${esc(r.evidence.find((e) => e.id === v.evidence_id)?.name || v.evidence_id)}</p>` : ''}
        ${
          v.result === 'planned' &&
          !closed.includes(r.status) &&
          user.role !== 'viewer' &&
          (r.can_manage_review || v.reviewer_id === user.id)
            ? `<button class="btn small" data-recover="${esc(v.id)}">Recover plan</button>`
            : ''
        }</li>`
    )
    .join('');
  root.innerHTML =
    `<div><a class="back" href="${esc(backlink)}" data-context-back>${icon('arrow')}${from ? 'Back to previous view' : 'Case records'}</a></div>` +
    pageHead(r.title, `${nice(r.kind)} · Revision ${r.revision}`, controls, r.team + ' desk') +
    `<div class="actions">${badge(r.status)}${badge(r.severity)}${teamBadge(r.team)}
    ${r.validated_revision ? `<span class="badge pass">Validated revision ${esc(r.validated_revision)}</span>` : ''}</div>` +
    panel(
      r.kind === 'incident' ? 'Incident handoff' : 'Record details',
      r.kind === 'incident' ? 'incident' : 'records',
      `<div class="panel-body">${details([
        ['Details', r.details, true],
        ['Last verified observation', r.observation],
        ...(r.kind === 'incident'
          ? [
              ['Impact', r.impact],
              ['Unknowns', r.unknowns],
              ['Next update', r.next_update]
            ]
          : []),
        ['Decision owner', r.owner],
        [
          'Assigned operator',
          r.operations.assignee && r.operations.assignee + (r.operations.assignee_active ? '' : ' (inactive)')
        ],
        ['Follow-up deadline', r.operations.due_at && time(r.operations.due_at)],
        ['Blocked reason', r.operations.blocked_reason],
        ['Source', r.source],
        ['Record ID', r.id],
        ['Last updated', time(r.updated_at)]
      ])}</div>`
    ) +
    `<div class="overview-row">${panel('Linked evidence', 'vault', evidence ? `<ul class="history">${evidence}</ul>` : '<p class="empty">No evidence linked to this record.</p>', `<a class="text-link" href="${esc(url('evidence', { record_id: r.id }))}">Open vault</a>`)}${panel('Linked records', 'chain', linked ? `<ul class="history">${linked}</ul>` : '<p class="empty">No linked records.</p>')}</div>` +
    (r.kind === 'finding'
      ? panel(
          'Independent validation',
          'shield',
          review
            ? `<ul class="history">${review}</ul>`
            : '<p class="empty">No reviews recorded for this finding.</p>',
          user.role !== 'viewer' &&
            ![r.created_by, r.updated_by].includes(user.id) &&
            !closed.includes(r.status)
            ? '<button class="btn small" data-review>Review finding</button>'
            : ''
        )
      : '');
  const timeline = r.timeline || [];
  if (r.kind === 'incident')
    root.insertAdjacentHTML('beforeend', panel('Incident activity', 'activity', auditList(timeline, true)));
  if (r.operations.checklist.length)
    root.insertAdjacentHTML(
      'beforeend',
      panel(
        'Playbook checklist',
        'task',
        `<ul class="history">${r.operations.checklist.map((item) => `<li>${item.done ? 'Complete' : 'Pending'} · ${esc(item.label)}</li>`).join('')}</ul>`
      )
    );
  for (const button of root.querySelectorAll('[data-recover]'))
    button.onclick = () => {
      void reviewRecovery(r, Number(button.dataset.recover)).catch((e) => notice(e.message, 'error'));
    };
  if (from)
    root.querySelector('[data-context-back]').onclick = () => {
      returnPosition = from;
    };
  root.querySelector('[data-edit]')?.addEventListener('click', () => recordForm(r));
  root.querySelector('[data-review]')?.addEventListener('click', () => reviewUI(r));
}
async function settings(root, params) {
  const base = endpoint('/settings');
  const q = params.get('q') || '';
  const data = await api(base + '?' + new URLSearchParams({ q }));
  const rows = data.members
    .map(
      (m) =>
        `<li><strong>${esc(m.username)}</strong> · ${esc(nice(m.role))}
     ${m.id === data.owner_id ? ' · Case owner' : ''}${m.disabled ? ' · Disabled' : ''}
     ${m.id !== data.owner_id && m.role !== 'admin' ? ` <button class="btn small" data-revoke="${esc(m.username)}">Revoke</button>` : ''}</li>`
    )
    .join('');
  const candidates = data.candidates
    .map(
      (m) =>
        `<li><button class="btn small ghost" data-account="${esc(m.username)}">${esc(m.username)} · ${esc(nice(m.role))}</button></li>`
    )
    .join('');
  const directory =
    user.role === 'admin'
      ? `<form class="form-grid" data-directory>
    <label class="field full">Search accounts<input type="search" name="q" value="${esc(q)}" maxlength="96"></label>
    <button class="btn small">Search directory</button></form>
    ${candidates ? `<ul class="history">${candidates}</ul>` : q ? '<p class="muted">No matching active accounts.</p>' : ''}`
      : '';
  const targets = data.staff
    .filter((m) => m.id !== data.owner_id)
    .map((m) => `<option value="${esc(m.id)}">${esc(m.username)} · ${esc(nice(m.role))}</option>`)
    .join('');
  root.innerHTML =
    pageHead(
      'Case access',
      'Manage scope for this engagement. Account creation and disablement remain host operator actions.'
    ) +
    `<div class="overview-row">
    ${panel(
      'Membership',
      'lock',
      `<ul class="history">${rows || '<li>No assigned operators.</li>'}</ul>
      <div class="panel-body stack">${directory}<form class="form-grid" data-grant>
      <label class="field full">Account to grant<input name="username" required maxlength="96" autocomplete="off"></label>
      <button class="btn small">Grant case access</button></form></div>`
    )}
    ${panel(
      'Viewer permissions',
      'shield',
      `<div class="panel-body"><form class="stack" data-policy>
      <label class="check-field"><input type="checkbox" name="viewer_exports"${data.policy.viewer_exports ? ' checked' : ''}> Download reports and original evidence</label>
      <label class="check-field"><input type="checkbox" name="viewer_brief"${data.policy.viewer_brief ? ' checked' : ''}> Read the private callback brief</label>
      <button class="btn primary">Save viewer permissions</button></form></div>`
    )}
    </div>
    ${panel(
      'Transfer ownership',
      'chain',
      `<div class="panel-body"><form class="stack" data-transfer>
      <label class="field">Active case operator<select name="id" aria-label="Active case operator" required><option value="">Choose new owner</option>${targets}</select></label>
      <button class="btn small"${targets ? '' : ' disabled'}>Review transfer</button></form></div>`
    )}
    ${panel('Access history', 'activity', auditList(data.history, true))}`;
  const change = async (body) => {
    await api(base, { method: 'PATCH', body });
    notice('Case access updated.');
    if (body.action === 'transfer' && user.role !== 'admin') {
      adopt(await api('/api/session'));
      location.hash = url('overview');
      return;
    }
    adopt(await api('/api/session'));
    await refresh();
  };
  const grant = root.querySelector('[data-grant]');
  for (const item of root.querySelectorAll('[data-account]'))
    item.onclick = () => {
      grant.elements.username.value = item.dataset.account;
      grant.elements.username.focus();
    };
  const onSubmit = (selector, callback) => {
    const form = root.querySelector(selector);
    if (form)
      form.onsubmit = (e) => {
        e.preventDefault();
        const button = e.submitter;
        if (button) button.disabled = true;
        void Promise.resolve()
          .then(() => callback(new FormData(form)))
          .catch((err) => notice(err.message, 'error'))
          .finally(() => {
            if (button) button.disabled = false;
          });
      };
  };
  onSubmit('[data-directory]', (form) => {
    location.hash = url('settings', { q: form.get('q') });
  });
  onSubmit('[data-grant]', (form) => change({ action: 'grant', username: form.get('username') }));
  onSubmit('[data-policy]', (form) =>
    change({
      action: 'policy',
      viewer_exports: form.has('viewer_exports'),
      viewer_brief: form.has('viewer_brief')
    })
  );
  onSubmit('[data-transfer]', (form) => {
    const operator = data.staff.find((m) => m.id === Number(form.get('id')));
    modal(
      'Transfer engagement ownership',
      `<p>Transfer ownership to ${esc(operator.username)}? Your existing membership remains unless revoked.</p>`,
      'Transfer ownership',
      () => change({ action: 'transfer', id: operator.id })
    );
  });
  for (const button of root.querySelectorAll('[data-revoke]'))
    button.onclick = () => {
      const username = button.dataset.revoke;
      modal(
        'Revoke case membership',
        `<p>Remove ${esc(username)} from this engagement?</p>`,
        'Revoke membership',
        () => change({ action: 'revoke', username })
      );
    };
}

async function refresh() {
  if (!user) return;
  const run = ++version;
  closeDialog();
  const { route, params } = routeInfo();
  const preferred = params.get('case');
  if (preferred && cases.some((c) => c.id === preferred)) caseId = preferred;
  if (preferred && !cases.some((c) => c.id === preferred)) {
    shell(route);
    const c = document.querySelector('#content');
    c.innerHTML = `<div class="alert" role="alert">This engagement is unavailable to your account.</div><a href="${esc(url('overview'))}">Open assigned engagement</a>`;
    return;
  }
  shell(route);
  document.title = navLabel(route) + ' · OpZro';
  const content = document.querySelector('#content'),
    root = document.createElement('div');
  root.className = 'page';
  try {
    if (!caseId) {
      root.innerHTML =
        pageHead('Engagements', 'Your assigned engagements appear here.', '', 'Command center') +
        `<section class="panel"><div class="panel-body stack"><h2>No assigned engagements</h2><p class="muted">${user.role !== 'viewer' ? 'Create an engagement to start recording case work.' : 'A workspace administrator can assign you an engagement.'}</p>${user.role !== 'viewer' ? '<button class="btn primary" id="create-case">New engagement</button>' : ''}</div></section>`;
      root.querySelector('#create-case')?.addEventListener('click', newCase);
    } else if (route === 'overview') overview(root, await api(endpoint()));
    else if (route === 'board') await board(root, params);
    else if (route === 'records' || teams.some((t) => t.toLowerCase() === route))
      await register(root, route, params);
    else if (/^record\/[^/]+$/.test(route)) await detail(root, decodeURIComponent(route.slice(7)));
    else if (route === 'audit') await audit(root, params);
    else if (route === 'settings') await settings(root, params);
    else if (['evidence', 'brief', 'reports'].includes(route))
      await renderTool(route, { root, caseId, user, csrf, api, refresh, notice });
    else
      root.innerHTML =
        pageHead('Page unavailable', 'This workspace link is unknown.') +
        `<div><a class="btn" href="${esc(url('overview'))}">Return to overview</a></div>`;
  } catch (err) {
    if (run !== version) return;
    if ([403, 404].includes(err.status)) {
      try {
        const session = await api('/api/session');
        if (run !== version) return;
        const old = caseId;
        adopt(session);
        if (old !== caseId) {
          history.replaceState(null, '', url('overview'));
          notice('Case access changed. Showing your assigned workspace.', 'error');
          return refresh();
        }
      } catch {
        if (run !== version) return;
      }
    }
    root.innerHTML = `<section class="panel"><div class="panel-body stack"><h1>Workspace unavailable</h1><p class="alert" role="alert">${esc(err.message)}</p><div><button class="btn" data-retry>Retry</button></div></div></section>`;
    root.querySelector('[data-retry]').onclick = refresh;
  }
  if (run === version) content.replaceChildren(root);
}
window.addEventListener('hashchange', () => {
  if (user) {
    window.scrollTo(0, 0);
    const target = location.hash;
    void refresh().then(() => {
      if (location.hash === target) {
        if (returnPosition?.hash === target) {
          window.scrollTo(0, returnPosition.y);
          returnPosition = null;
        }
        document.querySelector('#content')?.focus({ preventScroll: true });
      }
    });
  }
});
window.addEventListener('pageshow', (e) => {
  if (e.persisted) location.reload();
});
async function start() {
  try {
    adopt(await api('/api/session'));
    await refresh();
  } catch (err) {
    if (err.status === 401) login();
    else {
      app.innerHTML = `<main class="loading"><h1>Unable to open OpZro</h1><p>${esc(err.message)}</p><button class="btn">Retry</button></main>`;
      app.querySelector('button').onclick = start;
    }
  }
}
void start();
