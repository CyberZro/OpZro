"""Run OpZro browser acceptance against a fresh temporary SQLite workspace.

From apps/command-center run:
    python -m pip install playwright==1.62.0
    python -m playwright install chromium
    python qa/browser_check.py --output /tmp/opzro-browser-review

A locally installed Chromium can be selected with --chromium /path/to/chromium.
Only loopback HTTP is permitted during the checks. Screenshots contain demo data.
"""

from __future__ import annotations

import argparse
import hashlib
from contextlib import closing, contextmanager
from importlib.metadata import version as package_version
import json
from pathlib import Path
import secrets
import sys
import tempfile
import threading
from urllib.parse import urlsplit

from playwright.sync_api import BrowserContext, Page, Route, expect, sync_playwright

APP = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(APP))


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def check_width(page: Page) -> None:
    width = page.evaluate("""() => ({
        viewport: document.documentElement.clientWidth,
        content: document.documentElement.scrollWidth,
        body: document.body.scrollWidth
    })""")
    require(max(width['body'], width['content']) <= width['viewport'] + 1,
            f'Horizontal overflow at {page.url}: {width}')


def guard_context(context: BrowserContext, origin: str, problems: list[str]) -> None:
    def check_request(route: Route) -> None:
        url = urlsplit(route.request.url)
        if url.scheme in {'http', 'https'} and f'{url.scheme}://{url.netloc}' != origin:
            problems.append(f'Off-origin HTTP attempt: {url.scheme}://{url.netloc}')
            route.abort()
            return
        route.continue_()

    context.route('**/*', check_request)

    def check_socket(socket) -> None:
        url = urlsplit(socket.url)
        if url.scheme != 'ws' or url.netloc != urlsplit(origin).netloc:
            problems.append(f'Off-origin WebSocket attempt: {url.scheme}://{url.netloc}')
            socket.close()
        else:
            socket.connect_to_server()

    context.route_web_socket('**/*', check_socket)

    def watch(page: Page) -> None:
        page.on('pageerror', lambda error: problems.append(f'JavaScript: {error}'))
        def console(message):
            # The intentional unsigned /api/session returns HTTP 401 on initial load.
            # Record policy violations and script diagnostics, including failed rendering.
            if message.type == 'error' and not message.text.startswith('Failed to load resource:'):
                problems.append(f'Browser console: {message.text}')
        page.on('console', console)
        def check_response(response):
            path = urlsplit(response.url).path
            if response.status >= 400 and (response.status, path) != (401, '/api/session'):
                problems.append(f'HTTP {response.status}: {path}')
        page.on('response', check_response)

    context.on('page', watch)


def navigate(page: Page, name: str) -> None:
    menu = page.get_by_role('button', name='Open navigation', exact=True)
    if menu.is_visible():
        menu.click()
    page.get_by_role('link', name=name, exact=True).click()
    expect(page.locator('nav a[aria-current="page"]')).to_have_text(name)
    expect(page.get_by_role('main').get_by_role('heading', level=1)).to_be_visible()
    check_width(page)


def login(page: Page, origin: str, username: str, password: str) -> None:
    page.goto(origin)
    page.get_by_label('Username', exact=True).fill(username)
    page.get_by_label('Password', exact=True).fill(password)
    page.get_by_role('button', name='Sign in', exact=True).click()
    expect(page.get_by_role('button', name='Sign in', exact=True)).to_have_count(0)
    expect(page.get_by_role('main')).to_be_visible()


def check_download(page: Page, label: str, directory: Path, *, link: bool = False) -> tuple[Path, str]:
    with page.expect_download() as pending:
        page.get_by_role('link' if link else 'button', name=label, exact=True).click()
    download = pending.value
    require(not download.failure(), f'Download failed: {label}')
    path = directory / Path(download.suggested_filename).name
    download.save_as(path)
    require(path.stat().st_size > 0, f'Empty download: {label}')
    return path, path.read_text(encoding='utf-8')


@contextmanager
def fixture(root: Path):
    import domain
    import server

    db_path = root / 'review.sqlite3'
    server.initialize(db_path)
    passwords = {role: secrets.token_urlsafe(24) for role in ('admin', 'analyst', 'viewer')}
    with closing(server.connect(db_path)) as db, server.transaction(db, write=True):
        users = {role: server.add_user(db, f'qa-{role}', pw, role)
                 for role, pw in passwords.items()}
        case = domain.seed_case(db, users['analyst'])
        hidden = domain.create_case(db, users['admin'], {'title': 'Zulu QA isolation'})
        server.change_membership(db, case['id'], users['viewer'], grant=True)
    httpd = server.make_server(db_path)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield f'http://127.0.0.1:{httpd.server_port}', passwords, case, hidden
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join()


def session(page: Page, origin: str) -> dict:
    response = page.request.get(f'{origin}/api/session')
    require(response.ok, f'Session endpoint returned {response.status}')
    return response.json()


def screenshot(page: Page, directory: Path, name: str) -> None:
    page.evaluate('document.fonts.ready')
    page.screenshot(path=directory / name, animations='disabled')


def signout(page: Page, origin: str) -> None:
    logout = page.get_by_role('button', name='Sign out', exact=True)
    menu = page.get_by_role('button', name='Open navigation', exact=True)
    if not logout.is_visible() and menu.is_visible():
        menu.click()
    logout.click()
    expect(page.get_by_label('Password', exact=True)).to_be_visible()
    require(page.request.get(f'{origin}/api/session').status == 401,
            'Authenticated session remained usable after sign-out')


def check_admin(page: Page, origin: str, password: str, case: dict, hidden: dict,
                output: Path, viewport: str) -> None:
    login(page, origin, 'qa-admin', password)
    payload = session(page, origin)
    require(payload['user']['role'] == 'admin', 'Expected administrator session')
    selector = page.get_by_role('combobox', name='Engagement', exact=True)
    selector.select_option(hidden['id'])
    expect(page.get_by_role('heading', name='Operations overview')).to_be_visible()
    expect(page.get_by_role('heading', name='No active incident', exact=True)).to_be_visible()
    require(selector.input_value() == hidden['id'], 'Could not select the second engagement')
    selector.select_option(case['id'])
    expect(page.get_by_text('Privileged sign-in alerts delayed', exact=True).first).to_be_visible()
    check_width(page)
    screenshot(page, output, f'overview-{viewport}.png')
    for name in ('Task board', 'RedZro', 'BlueZro', 'Audit trail', 'Overview'):
        navigate(page, name)
    navigate(page, 'PurpleZro')
    page.get_by_role('link', name='Privileged role changes bypass alert routing', exact=True).click()
    review = page.get_by_role('button', name='Review finding', exact=True)
    review.click()
    dialog = page.get_by_role('dialog')
    dialog.get_by_label('Expected result', exact=True).fill('Capture includes six synthetic identity events.')
    dialog.get_by_role('button', name='Save review', exact=True).click()
    expect(dialog).to_have_count(0)
    with tempfile.TemporaryDirectory(prefix='opzro-review-') as temporary:
        _, body = check_download(page, 'identity-audit-sample.json', Path(temporary), link=True)
    evidence = json.loads(body)
    require(evidence['fixture'] == 'synthetic' and evidence['identity_events'] == 6,
            'Synthetic identity evidence differs from the planned check')
    review.click()
    dialog.get_by_role('combobox', name='Result', exact=True).select_option('pass')
    dialog.get_by_role('combobox', name='Evidence', exact=True).select_option(label='identity-audit-sample.json')
    dialog.get_by_label('Observed result', exact=True).fill('Downloaded capture contains six synthetic events.')
    dialog.get_by_role('button', name='Save review', exact=True).click()
    expect(dialog).to_have_count(0)
    expect(page.get_by_text('Pass', exact=True)).to_be_visible()
    signout(page, origin)


def check_viewer(page: Page, origin: str, password: str, case: dict, hidden: dict) -> None:
    login(page, origin, 'qa-viewer', password)
    payload = session(page, origin)
    require(payload['user']['role'] == 'viewer', 'Expected viewer session')
    require([c['id'] for c in payload['cases']] == [case['id']], 'Unexpected visible engagements')
    expect(page.get_by_role('button', name='New record', exact=True)).to_have_count(0)
    response = page.request.post(f"{origin}/api/cases/{case['id']}/records",
                                 headers={'Origin': origin, 'X-CSRF-Token': payload['csrf']},
                                 data={'kind': 'task', 'title': 'Viewer must not create this'})
    require(response.status == 403, 'Viewer write was not rejected')
    require(page.request.get(f"{origin}/api/cases/{hidden['id']}").status == 404,
            'Viewer gained access to an unassigned engagement')
    navigate(page, 'Evidence vault')
    expect(page.get_by_role('heading', name='Evidence vault', exact=True)).to_be_visible()
    signout(page, origin)


def check_analyst(page: Page, origin: str, password: str, case: dict, root: Path) -> None:
    login(page, origin, 'qa-analyst', password)
    require(session(page, origin)['user']['role'] == 'analyst', 'Expected analyst session')
    navigate(page, 'PurpleZro')
    page.get_by_role('link', name='Privileged role changes bypass alert routing', exact=True).click()
    expect(page.get_by_role('button', name='Review finding', exact=True)).to_have_count(0)
    page.get_by_role('button', name='Edit record', exact=True).click()
    close = page.get_by_role('dialog')
    close.get_by_role('combobox', name='Status', exact=True).select_option('resolved')
    close.get_by_role('button', name='Save changes', exact=True).click()
    expect(page.get_by_text('Resolved', exact=True)).to_be_visible()
    navigate(page, 'Records')
    create = page.get_by_role('button', name='New record', exact=True)
    create.click()
    dialog = page.get_by_role('dialog')
    dialog.get_by_label('Title', exact=True).fill('Discarded acceptance draft')
    page.keyboard.press('Escape')
    expect(dialog).to_have_count(0)
    create.click()
    title = 'QA synthetic queue reconciliation'
    dialog.get_by_role('combobox', name='Kind', exact=True).select_option('incident')
    dialog.get_by_label('Title', exact=True).fill(title)
    dialog.get_by_role('combobox', name='Team', exact=True).select_option('BlueZro')
    dialog.get_by_role('combobox', name='Severity', exact=True).select_option('high')
    dialog.get_by_label('Owner', exact=True).fill('Review Operator')
    dialog.get_by_label('Impact', exact=True).fill('Synthetic shift test only')
    dialog.get_by_role('button', name='Create record', exact=True).click()
    expect(dialog).to_have_count(0)
    navigate(page, 'Records')
    page.get_by_label('Search records', exact=True).fill('QA synthetic')
    page.get_by_role('combobox', name='Kind', exact=True).select_option('incident')
    page.get_by_role('combobox', name='Severity', exact=True).select_option('high')
    page.get_by_role('button', name='Apply', exact=True).click()
    expect(page.get_by_role('link', name='Privileged sign-in alerts delayed', exact=True)).to_have_count(0)
    page.get_by_role('link', name=title, exact=True).click()
    page.get_by_role('button', name='Edit record', exact=True).click()
    edited = title + ' updated'
    dialog.get_by_label('Title', exact=True).fill(edited)
    dialog.get_by_role('button', name='Save changes', exact=True).click()
    expect(page.get_by_role('heading', name=edited, exact=True)).to_be_visible()
    page.reload()
    expect(page.get_by_role('heading', name=edited, exact=True)).to_be_visible()
    _, handoff = check_download(page, 'Download handoff', root, link=True)
    require(edited in handoff and 'Synthetic shift test only' in handoff and
            'Privileged sign-in alerts delayed' not in handoff,
            'Handoff download was not scoped to the edited incident')
    require('Discarded acceptance draft' not in page.request.get(
        f"{origin}/api/cases/{case['id']}/records").text(), 'Escape persisted the draft')
    navigate(page, 'Reports & imports')
    incidents = page.get_by_role('combobox', name='Incident', exact=True)
    choice = incidents.get_by_role('option').filter(has_text=edited)
    expect(choice).to_have_count(1)
    incidents.select_option(choice.get_attribute('value'))
    _, selected = check_download(page, 'Download incident handoff', root)
    require(edited in selected and 'Privileged sign-in alerts delayed' not in selected,
            'Report picker returned the wrong incident')
    page.get_by_role('combobox', name='Import format', exact=True).select_option('opzro')
    page.get_by_label('Source', exact=True).fill('Synthetic cockpit fixture')
    page.get_by_label('Import file', exact=True).set_input_files(APP / 'examples' / 'cockpit.json')
    page.get_by_role('button', name='Preview import', exact=True).click()
    expect(page.get_by_role('heading', name='Import preview', exact=True)).to_be_visible()
    expect(page.get_by_text('Missing artifact retention control', exact=True)).to_be_visible()
    page.get_by_role('button', name='Commit import', exact=True).click()
    expect(page.get_by_text('Import complete. Created 2, duplicates 0.', exact=True)).to_be_visible()
    navigate(page, 'Evidence vault')
    _, manifest = check_download(page, 'Download manifest', root)
    require('identity-audit-sample.json' in manifest, 'Evidence manifest omitted seeded file')
    json.loads(manifest)
    evidence_file, _ = check_download(page, 'Download identity-audit-sample.json', root)
    digest = hashlib.sha256(evidence_file.read_bytes()).hexdigest()
    require(digest in manifest, 'Evidence bytes differ from the digest in the manifest')
    navigate(page, 'Private brief')
    check_private_brief(page)
    navigate(page, 'Audit trail')
    expect(page.get_by_role('heading', name='Audit trail', exact=True)).to_be_visible()
    check_width(page)
    signout(page, origin)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True, help='Directory for synthetic screenshots')
    parser.add_argument('--chromium', type=Path, help='Use this Chromium executable')
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    report_path = args.output / 'browser-check.json'
    report_path.write_text('{"status":"incomplete"}\n', encoding='utf-8')
    problems: list[str] = []
    passed = []
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(
            executable_path=str(args.chromium) if args.chromium else None)
        browser_version = browser.version
        try:
            for label, width, height in [('desktop', 1440, 900), ('mobile', 390, 844)]:
                with tempfile.TemporaryDirectory(prefix='opzro-browser-') as temporary:
                    directory = Path(temporary)
                    with fixture(directory) as (origin, passwords, case, hidden):
                        for role in ('admin', 'analyst', 'viewer'):
                            context = browser.new_context(viewport={'width': width, 'height': height},
                                is_mobile=label == 'mobile', has_touch=label == 'mobile',
                                locale='en-US', timezone_id='UTC', service_workers='block')
                            context.set_default_timeout(7000)
                            try:
                                guard_context(context, origin, problems)
                                page = context.new_page()
                                if role == 'admin':
                                    check_admin(page, origin, passwords[role], case, hidden, args.output, label)
                                elif role == 'analyst':
                                    check_analyst(page, origin, passwords[role], case, directory)
                                    login(page, origin, 'qa-admin', passwords['admin'])
                                    navigate(page, 'Private brief')
                                    page.get_by_role('button', name='Verify callback', exact=True).click()
                                    expect(page.get_by_text('Verified by qa-admin', exact=False)).to_be_visible()
                                    signout(page, origin)
                                else:
                                    check_viewer(page, origin, passwords[role], case, hidden)
                                require(not problems, '\n'.join(problems))
                                passed.append(f'{label} {role}')
                                print(f'PASS {label} ({width}x{height}) {role}', flush=True)
                            finally:
                                context.close()
        finally:
            browser.close()
    report = {'status': 'passed', 'browser': f'Chromium {browser_version}',
              'playwright': package_version('playwright'),
              'dimensions': ['1440x900', '390x844'], 'passed': passed,
              'page_errors_or_external_requests': problems}
    report_path.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')


def check_private_brief(page: Page) -> None:
    expect(page.get_by_role('heading', name='Private brief', exact=True)).to_be_visible()
    page.get_by_label('Contact name', exact=True).fill('Synthetic Dispatch')
    page.get_by_label('Callback number', exact=True).fill('+1 202-555-0146')
    page.get_by_label('Organization', exact=True).fill('Northline Training')
    page.get_by_label('Notes', exact=True).fill('Synthetic browser verification. No live contact.')
    with page.expect_response(lambda r: r.url.endswith('/brief') and r.request.method == 'PUT') as save:
        page.get_by_role('button', name='Save brief', exact=True).click()
    require(save.value.ok, f'Brief save returned {save.value.status}')
    check_width(page)
    page.reload()
    expect(page.get_by_label('Contact name', exact=True)).to_have_value('Synthetic Dispatch')
    expect(page.get_by_label('Callback number', exact=True)).to_have_value('+1 202-555-0146')
    expect(page.get_by_role('button', name='Verify callback', exact=True)).to_have_count(0)


if __name__ == '__main__':
    main()
