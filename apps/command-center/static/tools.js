// All case-provided values are assigned through DOM properties or text nodes.
function el(tag, className, ...children) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  element.append(...children);
  return element;
}

function button(label, className = 'btn') {
  const control = el('button', className, label);
  control.type = 'button';
  return control;
}

let fieldId = 0;
function field(label, control) {
  const caption = el('label', '', label);
  control.id = 'tool-field-' + ++fieldId;
  caption.htmlFor = control.id;
  return el('div', 'field tool-field', caption, control);
}

function option(value, text) {
  const item = el('option', '', text);
  item.value = String(value);
  return item;
}

function header(title, description) {
  return el(
    'header',
    'pagehead tool-pagehead',
    el('div', '', el('h1', '', title), el('p', 'muted', description))
  );
}

function panel(title, ...children) {
  return el(
    'section',
    'panel tool-panel',
    el('div', 'panel-head', el('h2', '', title)),
    el('div', 'panel-body tool-panel-body', ...children)
  );
}

function status() {
  const node = el('p', 'tool-feedback');
  node.setAttribute('role', 'status');
  node.setAttribute('aria-live', 'polite');
  return node;
}

function message(node, text, isError = false) {
  node.textContent = text;
  node.classList.toggle('tool-error', isError);
}

function formatSize(value) {
  if (value < 1024) return value + ' B';
  if (value < 1048576) return (value / 1024).toFixed(1) + ' KiB';
  return (value / 1048576).toFixed(1) + ' MiB';
}

function time(value) {
  if (!value) return '—';
  const date = new Date(value);
  return Number.isNaN(date.getTime())
    ? value
    : date.toLocaleString(undefined, {
        month: 'short',
        day: 'numeric',
        year: 'numeric',
        hour: '2-digit',
        minute: '2-digit',
        timeZone: 'UTC',
        timeZoneName: 'short'
      });
}

export async function saveDownload(url, fallbackName) {
  const response = await fetch(url, { credentials: 'same-origin', cache: 'no-store' });
  if (!response.ok) {
    const value = await response.json().catch(() => ({}));
    const error = new Error(value.error || 'Download failed (' + response.status + ').');
    error.status = response.status;
    throw error;
  }
  const blob = await response.blob();
  const disposition = response.headers.get('Content-Disposition') || '';
  const encoded = /filename\*=UTF-8''([^;]+)/i.exec(disposition);
  let name = /filename="([^"]+)"/i.exec(disposition)?.[1] || fallbackName;
  if (encoded) {
    try {
      name = decodeURIComponent(encoded[1]);
    } catch {
      /* Keep the local fallback. */
    }
  }
  const link = el('a');
  link.href = URL.createObjectURL(blob);
  link.download = name.replace(/[\\/]/g, '_');
  document.body.append(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(link.href), 30000);
}

function download(label, url, fileName, feedback, className = 'btn') {
  const control = button(label, className);
  control.addEventListener('click', async () => {
    control.disabled = true;
    message(feedback, 'Preparing download…');
    try {
      await saveDownload(typeof url === 'function' ? url() : url, fileName);
      message(feedback, 'Download ready.');
    } catch (error) {
      message(feedback, error.message, true);
    } finally {
      control.disabled = false;
    }
  });
  return control;
}

function caseBase(caseId) {
  return '/api/cases/' + encodeURIComponent(caseId);
}

// Resolve record links through the scoped search API, including older pages.
export function recordPicker(ctx, { kind = '', optional = false, initialRecord = '' } = {}) {
  const isIncident = kind === 'incident';
  const name = isIncident ? 'Incident' : 'Linked record';
  const select = el('select');
  select.required = !optional;
  const search = el('input');
  search.type = 'search';
  search.placeholder = isIncident ? 'Find an incident' : 'Find a record';
  search.value = initialRecord;
  const more = button('Load more matches', 'btn small');
  more.hidden = true;
  const feedback = status();
  const wrapper = el(
    'div',
    'tool-picker',
    field(isIncident ? 'Search incidents' : 'Search records', search),
    field(name, select),
    more,
    feedback
  );
  let generation = 0;
  let cursor = null;
  let timer = 0;
  async function load(append, token) {
    more.disabled = true;
    const params = new URLSearchParams({ limit: '25' });
    if (kind) params.set('kind', kind);
    if (search.value.trim()) params.set('q', search.value.trim());
    if (append && cursor) params.set('cursor', cursor);
    try {
      const page = await ctx.api(caseBase(ctx.caseId) + '/records?' + params);
      if (token !== generation) return;
      const retained = select.selectedOptions[0]?.cloneNode(true);
      if (!append) select.replaceChildren(option('', optional ? 'Case only' : 'Choose an incident'));
      for (const row of page.items) select.append(option(row.id, row.title + ' · ' + row.id));
      if (retained?.value) {
        if (!Array.from(select.options).some((node) => node.value === retained.value))
          select.append(retained);
        select.value = retained.value;
      }
      cursor = page.next_cursor;
      more.hidden = !cursor;
      message(feedback, page.items.length || append ? '' : 'No matching records.');
      select.disabled = false;
    } catch (error) {
      if (token !== generation) return;
      message(feedback, error.message, true);
      select.disabled = !optional;
    } finally {
      if (token === generation) more.disabled = false;
    }
  }
  function reset() {
    window.clearTimeout(timer);
    generation += 1;
    cursor = null;
    more.hidden = true;
    select.disabled = true;
    const token = generation;
    timer = window.setTimeout(() => load(false, token), 140);
  }
  more.addEventListener('click', () => load(true, generation));
  search.addEventListener('input', reset);
  select.append(option('', optional ? 'Case only' : 'Choose an incident'));
  if (initialRecord) {
    select.append(option(initialRecord, initialRecord));
    select.value = initialRecord;
  }
  void load(false, generation);
  return { node: wrapper, select };
}

async function fileBase64(file) {
  const bytes = new Uint8Array(await file.arrayBuffer());
  const chunk = 16384;
  let binary = '';
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

function uploadForm(ctx, onUploaded, recordIdFilter) {
  const file = el('input');
  file.type = 'file';
  file.required = true;
  const pick = recordPicker(ctx, { optional: true, initialRecord: recordIdFilter });
  const submit = button('Store evidence', 'btn primary');
  submit.type = 'submit';
  const feedback = status();
  const guidance = el(
    'p',
    'muted',
    'Up to 8 MiB per file. The server retains and verifies the original bytes.'
  );
  const form = el('form', 'tool-form', field('Evidence file', file), guidance, pick.node, submit, feedback);
  file.addEventListener('change', () =>
    message(feedback, file.files[0] ? formatSize(file.files[0].size) + ' selected.' : '')
  );
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    const selected = file.files[0];
    if (!selected || submit.disabled) return;
    const recordId = pick.select.value;
    submit.disabled = true;
    try {
      if (selected.size > MAX_EVIDENCE) throw new Error('Evidence exceeds ' + formatSize(MAX_EVIDENCE) + '.');
      message(feedback, 'Reading ' + formatSize(selected.size) + '…');
      const payload = { name: selected.name, data: await fileBase64(selected), record_id: recordId || null };
      message(feedback, 'Uploading and verifying original bytes…');
      const stored = await ctx.api(caseBase(ctx.caseId) + '/evidence', { method: 'POST', body: payload });
      file.value = '';
      message(feedback, 'Evidence stored. SHA-256 ' + stored.sha256);
      await onUploaded();
    } catch (error) {
      message(feedback, error.message, true);
    } finally {
      submit.disabled = false;
    }
  });
  return el('details', 'tool-disclosure', el('summary', '', 'Add evidence'), form);
}

async function evidence(ctx) {
  const base = caseBase(ctx.caseId);
  const hint = new URLSearchParams(location.hash.split('?')[1] || '').get('record_id') || '';
  const feedback = status();
  const manifest = download('Download manifest', base + '/exports/manifest', 'manifest.json', feedback);
  const list = el('ul', 'tool-evidence-list');
  const count = el('span', 'badge');
  const search = el('input');
  search.type = 'search';
  search.placeholder = 'File name, digest, record ID or operator';
  const more = button('Load more evidence');
  more.hidden = true;
  const register = panel('Stored evidence', field('Search evidence', search), list, more);
  register.querySelector('.panel-head').append(count);
  ctx.root.append(
    header('Evidence vault', 'Preserve original files and verify their SHA-256 digests.'),
    el('div', 'toolbar tool-toolbar', manifest),
    feedback
  );
  if (hint) {
    const clear = el('a', '', 'Show all case evidence');
    clear.href = '#/evidence?' + new URLSearchParams({ case: ctx.caseId });
    ctx.root.append(el('div', 'toolbar tool-toolbar', el('span', 'badge', 'Record ' + hint), clear));
  }
  if (ctx.user.role !== 'viewer') ctx.root.append(uploadForm(ctx, () => load(false), hint));
  ctx.root.append(register);

  let cursor = null;
  let loadVersion = 0;
  let searchTimer = 0;
  async function load(append) {
    const version = ++loadVersion;
    more.disabled = true;
    const query = new URLSearchParams({ limit: '25' });
    if (hint) query.set('record_id', hint);
    if (search.value.trim()) query.set('q', search.value.trim());
    if (append && cursor) query.set('cursor', cursor);
    try {
      const page = await ctx.api(base + '/evidence?' + query);
      if (version !== loadVersion) return;
      if (!append) list.replaceChildren();
      more.textContent = 'Load more evidence';
      count.textContent = String(page.total) + (page.total === 1 ? ' file' : ' files');
      for (const item of page.items) {
        const info = el('div', 'tool-file-info', el('strong', '', item.name));
        const facts = [formatSize(item.size), item.actor, time(item.created_at)].filter(Boolean);
        info.append(el('span', 'muted', facts.join(' · ')));
        if (item.record_id) {
          const link = el('a', 'tool-record-link', item.record_id);
          link.href =
            '#/record/' +
            encodeURIComponent(item.record_id) +
            '?' +
            new URLSearchParams({ case: ctx.caseId });
          info.append(link);
        }
        const hash = el('code', 'tool-hash', item.sha256);
        const digest = el('details', 'tool-digest', el('summary', '', 'SHA-256 digest'), hash);
        const get = download(
          'Download',
          base + '/evidence/' + encodeURIComponent(item.id),
          item.name,
          feedback,
          'btn small'
        );
        get.setAttribute('aria-label', 'Download ' + item.name);
        list.append(el('li', 'tool-file', info, digest, get));
      }
      if (!page.total)
        list.append(
          el(
            'li',
            'empty',
            search.value.trim()
              ? 'No evidence matches this search.'
              : hint
                ? 'No evidence is linked to this record.'
                : 'No evidence has been added to this case.'
          )
        );
      cursor = page.next_cursor;
      more.hidden = !cursor;
    } catch (error) {
      if (version !== loadVersion) return;
      message(feedback, error.message, true);
      more.textContent = 'Retry loading evidence';
      more.hidden = false;
    } finally {
      if (version === loadVersion) more.disabled = false;
    }
  }
  more.addEventListener('click', () => load(Boolean(cursor)));
  search.addEventListener('input', () => {
    window.clearTimeout(searchTimer);
    loadVersion += 1;
    cursor = null;
    more.hidden = true;
    searchTimer = window.setTimeout(() => load(false), 140);
  });
  await load(false);
}

const MAX_EVIDENCE = 8 * 1024 * 1024;
const MAX_IMPORT = 1024 * 1024;

function reports(ctx) {
  const base = caseBase(ctx.caseId);
  const reportTypes = {
    summary: ['Case summary', 'summary.md'],
    redacted: ['Redacted counts only · JSON', 'redacted-summary.json'],
    markdown: ['Case report · Markdown', 'case.md'],
    json: ['Case records · JSON', 'case.json'],
    csv: ['Case register · CSV', 'register.csv'],
    audit: ['Audit history', 'audit.json'],
    manifest: ['Evidence manifest · JSON', 'manifest.json']
  };
  const format = el('select');
  Object.entries(reportTypes).forEach(([key, value]) => format.append(option(key, value[0])));
  const reportFeedback = status();
  const scope = el('p', 'muted');
  const inclusion = {
    summary: 'Case title, summary and totals.',
    redacted: 'Aggregate counts only. Omits identifiers, contact details and case text.',
    markdown: 'All register records and case text.',
    json: 'All case records with reviews, evidence metadata and audit events.',
    csv: 'Case register fields and free text.',
    audit: 'Case operator activity, audit descriptions and timestamps.',
    manifest: 'Evidence metadata and SHA-256 digests verified against original bytes.'
  };
  function showScope() {
    scope.textContent = inclusion[format.value];
  }
  format.addEventListener('change', showScope);
  showScope();
  const get = button('Download report', 'btn primary');
  get.addEventListener('click', async () => {
    const selected = format.value;
    get.disabled = true;
    message(reportFeedback, 'Preparing download…');
    try {
      await saveDownload(base + '/exports/' + selected, reportTypes[selected][1]);
      message(
        reportFeedback,
        selected === 'manifest'
          ? 'Download ready. All original evidence digests verified.'
          : 'Download ready.'
      );
    } catch (error) {
      message(reportFeedback, error.message, true);
    } finally {
      get.disabled = false;
    }
  });
  const printable = el('section', 'printable-report');
  printable.hidden = true;
  const preview = button('Preview printable summary');
  preview.addEventListener('click', async () => {
    preview.disabled = true;
    try {
      const report = await ctx.api(base + '/exports/redacted');
      const labels = {
        records: 'Records',
        open_incidents: 'Open incidents',
        open_findings: 'Open findings',
        open_tasks: 'Open tasks',
        evidence: 'Evidence items'
      };
      const list = el('dl', 'definition');
      for (const [key, label] of Object.entries(labels)) {
        list.append(el('div', '', el('dt', '', label), el('dd', '', String(report.counts[key]))));
      }
      const print = button('Print or save PDF', 'btn primary');
      print.addEventListener('click', () => window.print());
      printable.replaceChildren(
        el('h2', '', 'Redacted engagement summary'),
        el('p', 'muted', 'Aggregate counts only.'),
        list,
        print
      );
      printable.hidden = false;
      const heading = printable.querySelector('h2');
      heading.tabIndex = -1;
      heading.focus();
    } catch (error) {
      message(reportFeedback, error.message, true);
    } finally {
      preview.disabled = false;
    }
  });
  const pick = recordPicker(ctx, { kind: 'incident' });
  const incidentFeedback = status();
  const handoff = download(
    'Download incident handoff',
    () => {
      if (!pick.select.value) {
        pick.select.focus();
        throw new Error('Choose an incident for this handoff.');
      }
      return base + '/exports/handoff?' + new URLSearchParams({ record_id: pick.select.value });
    },
    'incident-handoff.md',
    incidentFeedback
  );

  const handoffPanel = panel('Incident handoff', pick.node, handoff, incidentFeedback);
  const filesPanel = panel(
    'Case reports',
    field('Report format', format),
    scope,
    get,
    preview,
    reportFeedback
  );
  ctx.root.append(
    header('Reports & imports', 'Export scoped case records and review incoming observations.'),
    el('div', 'tool-grid', filesPanel, handoffPanel),
    printable
  );
  if (ctx.user.role !== 'viewer') ctx.root.append(importPanel(ctx));
}

function previewPages(items) {
  const list = el('ul', 'tool-files');
  const previous = button('Previous', 'btn small');
  const next = button('Next', 'btn small');
  const count = el('span', 'muted');
  count.setAttribute('aria-live', 'polite');
  const navigation = el('nav', 'toolbar', previous, count, next);
  navigation.setAttribute('aria-label', 'Import preview pages');
  const perPage = 10;
  let offset = 0;
  function show() {
    const end = Math.min(offset + perPage, items.length);
    list.replaceChildren();
    for (const row of items.slice(offset, end)) {
      const details = el(
        'details',
        'tool-preview-item',
        el('summary', '', row.title),
        el('small', '', [row.kind, row.team, row.severity, row.source].filter(Boolean).join(' · '))
      );
      if (row.details) details.append(el('p', 'tool-observation', row.details));
      list.append(el('li', '', details));
    }
    count.textContent = offset + 1 + '–' + end + ' of ' + items.length;
    previous.disabled = offset === 0;
    next.disabled = end >= items.length;
    navigation.hidden = items.length <= perPage;
  }
  previous.addEventListener('click', () => {
    offset = Math.max(0, offset - perPage);
    show();
  });
  next.addEventListener('click', () => {
    offset += perPage;
    show();
  });
  show();
  return el('div', 'tool-preview', list, navigation);
}

function importPanel(ctx) {
  const format = el('select');
  format.append(
    option('sarif', 'SARIF results'),
    option('stix', 'STIX bundle'),
    option('opzro', 'OpZro cockpit snapshot'),
    option('tickets', 'Approved ticket observations')
  );
  const source = el('input');
  source.required = true;
  source.maxLength = 160;
  source.placeholder = 'Tool or source of these observations';
  const file = el('input');
  file.type = 'file';
  file.required = true;
  file.accept = '.json,.sarif,.stix,application/json';
  const preview = button('Preview import');
  preview.type = 'submit';
  const receiptNode = el('div', 'tool-receipt');
  receiptNode.hidden = true;
  const feedback = status();
  const form = el(
    'form',
    'tool-form',
    el('div', 'tool-grid', field('Import format', format), field('Source', source)),
    field('Import file', file),
    preview,
    feedback,
    receiptNode
  );
  let version = 0;
  let submitting = false;
  function invalidate() {
    version += 1;
    receiptNode.replaceChildren();
    receiptNode.hidden = true;
    message(feedback, '');
  }
  form.addEventListener('input', invalidate);
  function lock(isLocked) {
    submitting = isLocked;
    for (const control of [source, format, file, preview]) control.disabled = isLocked;
  }
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    if (submitting || !file.files[0]) return;
    invalidate();
    const token = version;
    const selected = file.files[0];
    const body = { format: format.value, source: source.value.trim() };
    lock(true);
    try {
      if (selected.size > MAX_IMPORT) throw new Error('Import exceeds ' + formatSize(MAX_IMPORT) + '.');
      body.payload = await selected.text();
      message(feedback, 'Checking import…');
      const result = await ctx.api(caseBase(ctx.caseId) + '/imports/preview', { method: 'POST', body });
      if (token !== version) return;
      message(feedback, '');
      const count = result.count;
      const commit = button('Commit import', 'btn primary');
      commit.disabled = count === 0;
      const summary = count === 1 ? '1 record in this import.' : count + ' records in this import.';
      receiptNode.append(el('h3', '', 'Import preview'), el('p', '', summary));
      if (result.items.length) receiptNode.append(previewPages(result.items));
      const commitFeedback = status();
      receiptNode.append(commit, commitFeedback);
      receiptNode.hidden = false;
      commit.addEventListener('click', async () => {
        if (submitting || token !== version || !ctx.root.isConnected) return;
        lock(true);
        commit.disabled = true;
        message(commitFeedback, 'Committing import…');
        try {
          const saved = await ctx.api(caseBase(ctx.caseId) + '/imports/commit', {
            method: 'POST',
            body: { ...body, receipt: result.receipt }
          });
          invalidate();
          file.value = '';
          message(
            feedback,
            'Import complete. Created ' + saved.created + ', duplicates ' + saved.duplicates + '.'
          );
        } catch (error) {
          commit.disabled = false;
          message(commitFeedback, error.message, true);
        } finally {
          lock(false);
        }
      });
    } catch (error) {
      if (token === version) message(feedback, error.message, true);
    } finally {
      lock(false);
    }
  });
  return panel('Import observations', form);
}

const BRIEF_FIELDS = [
  ['contact_name', 'Contact name', 160],
  ['callback', 'Callback number', 250],
  ['organization', 'Organization', 160],
  ['notes', 'Notes', 2000]
];

async function brief(ctx) {
  const url = caseBase(ctx.caseId) + '/brief';
  const heading = header(
    'Private brief',
    'Manage the case contact and record independent callback verification.'
  );
  const body = el('div', 'tool-view');
  ctx.root.append(heading, body);
  async function show(data) {
    const feedback = status();
    const form = el('form', 'tool-form');
    const inputs = {};
    for (const [key, label, max] of BRIEF_FIELDS) {
      const input = el(key === 'notes' ? 'textarea' : 'input');
      input.maxLength = max;
      input.value = data[key] || '';
      input.autocomplete = 'off';
      const control = field(label, input);
      form.append(control);
      inputs[key] = input;
    }
    const save = button('Save brief', 'btn primary');
    save.type = 'submit';
    form.append(save, feedback);
    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      if (save.disabled) return;
      const fields = { revision: data.revision };
      for (const [key] of BRIEF_FIELDS) fields[key] = inputs[key].value;
      save.disabled = true;
      try {
        const updated = await ctx.api(url, { method: 'PUT', body: fields });
        if (!ctx.root.isConnected) return;
        await show(updated);
        ctx.notice('Private brief saved.');
      } catch (error) {
        message(feedback, error.message, true);
        if (error.status === 409 && !form.querySelector('.tool-reload')) {
          const reload = button('Load latest brief', 'btn tool-reload');
          reload.addEventListener('click', ctx.refresh);
          form.append(reload);
        }
      } finally {
        save.disabled = false;
      }
    });
    const contact = el('dl', 'tool-brief-list');
    for (const [key, label] of BRIEF_FIELDS) {
      contact.append(el('div', '', el('dt', '', label), el('dd', '', data[key] || '—')));
    }
    const audit = status();
    const verification = panel(
      'Callback verification',
      el(
        'p',
        '',
        data.verified_by
          ? 'Verified by ' + data.verified_by + ' · ' + time(data.verified_at)
          : data.callback
            ? 'Awaiting independent callback verification.'
            : 'No callback is on file.'
      )
    );
    const vb = verification.querySelector('.panel-body');
    if (data.can_verify && data.contact_name && data.callback && !data.verified_by) {
      vb.append(el('p', 'muted', 'Confirm after completing the callback with the designated contact.'));
      const confirm = button('Verify callback');
      confirm.addEventListener('click', async () => {
        confirm.disabled = true;
        try {
          const updated = await ctx.api(url + '/verify', {
            method: 'POST',
            body: { revision: data.revision }
          });
          if (!ctx.root.isConnected) return;
          await show(updated);
          ctx.notice('Callback verified.');
        } catch (error) {
          message(audit, error.message, true);
          if (error.status === 409 && !vb.querySelector('.tool-reload')) {
            const reload = button('Load latest brief', 'btn tool-reload');
            reload.addEventListener('click', ctx.refresh);
            vb.append(reload);
          }
        } finally {
          confirm.disabled = false;
        }
      });
      vb.append(confirm);
    }
    vb.append(audit);
    body.replaceChildren(
      el('div', 'tool-grid', panel('Emergency contact', data.can_edit ? form : contact), verification)
    );
  }
  await show(await ctx.api(url));
}

export async function renderTool(route, context) {
  const view = el('div', 'tool-view');
  context.root.replaceChildren(view);
  const ctx = { ...context, root: view };
  try {
    if (route === 'evidence') await evidence(ctx);
    else if (route === 'reports') reports(ctx);
    else if (route === 'brief') await brief(ctx);
    else throw new Error('Unknown case tool.');
  } catch (error) {
    const retry = button('Retry');
    retry.addEventListener('click', () => renderTool(route, context));
    const alert = el('p', 'alert', error.message);
    alert.setAttribute('role', 'alert');
    view.append(alert, retry);
  }
}
