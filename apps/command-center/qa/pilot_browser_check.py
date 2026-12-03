"""Exercise pilot workflow repairs in Chromium using disposable synthetic data."""

import argparse
import base64
from contextlib import closing
from pathlib import Path
import secrets
import tempfile

from playwright.sync_api import expect, sync_playwright

from browser_check import check_width, fixture, login, navigate
import domain
import server


def prepare(directory, owner_name, case_id):
    with closing(server.connect(directory / "review.sqlite3")) as db, server.transaction(db, write=True):
        owner, reviewer = [
            dict(db.execute("SELECT id,username,role FROM users WHERE username=?", (name,)).fetchone())
            for name in (owner_name, "qa-admin")
        ]
        departed = server.add_user(db, "qa-departed", secrets.token_urlsafe(32), "analyst")
        server.change_membership(db, case_id, departed, True)
        finding = domain.save_record(
            db, owner, case_id, {"kind": "finding", "title": "Pilot validation", "status": "in_review"}
        )
        evidence = domain.add_evidence(
            db,
            owner,
            case_id,
            {
                "record_id": finding["id"],
                "name": "training-receipt.txt",
                "content_base64": base64.b64encode(b"fictional validation receipt").decode(),
            },
        )
        plan = {"revision": 1, "result": "planned", "expected": "Check the receipt."}
        domain.review(db, departed, case_id, finding["id"], plan)
        domain.review(db, reviewer, case_id, finding["id"], plan)
        domain.review(
            db,
            reviewer,
            case_id,
            finding["id"],
            {"revision": 1, "result": "pass", "evidence_id": evidence["id"], "observed": "Receipt reviewed."},
        )
        server.disable_user(db, departed["username"])
        return finding


def checks(browser, directory, origin, passwords, case, viewport):
    page = browser.new_page(viewport=viewport)
    page.set_default_timeout(8000)
    login(page, origin, "qa-analyst", passwords["analyst"])
    navigate(page, "Records")
    page.get_by_label("Search records", exact=True).fill("Pilot validation")
    page.get_by_role("button", name="Apply", exact=True).click()
    expect(page.get_by_text("1 result", exact=True)).to_be_visible()
    page.get_by_role("link", name="Pilot validation", exact=True).click()
    expect(page.get_by_role("link", name="Back to previous view", exact=True)).to_be_visible()
    page.get_by_role("link", name="Back to previous view", exact=True).click()
    expect(page.get_by_label("Search records", exact=True)).to_have_value("Pilot validation")
    page.get_by_role("link", name="Pilot validation", exact=True).click()
    page.get_by_role("button", name="Edit record", exact=True).click()
    dialog = page.get_by_role("dialog")
    expect(dialog.get_by_label("Owner", exact=True)).to_have_value("")
    dialog.get_by_label("Status", exact=True).select_option("resolved")
    with page.expect_response(lambda response: response.request.method == "PATCH") as blocked:
        dialog.get_by_role("button", name="Save changes", exact=True).click()
    assert blocked.value.status == 409
    expect(dialog.get_by_role("alert")).to_contain_text("unfinished reviews")
    page.keyboard.press("Escape")
    page.get_by_role("button", name="Recover plan", exact=True).click()
    dialog.get_by_label("Recovery reason", exact=True).fill("Reviewer is offboarded.")
    dialog.get_by_role("button", name="Record recovery", exact=True).click()
    expect(dialog).to_have_count(0)
    expect(page.get_by_text("Cancelled", exact=True)).to_be_visible()
    page.get_by_role("button", name="Edit record", exact=True).click()
    dialog.get_by_label("Status", exact=True).select_option("resolved")
    dialog.get_by_role("button", name="Save changes", exact=True).click()
    expect(dialog).to_have_count(0)
    expect(page.get_by_text("Validated revision 1", exact=True)).to_be_visible()
    assert (
        page.request.get(origin + "/api/cases/" + case["id"] + "/records?q=Pilot%20validation").json()["items"][
            0
        ]["owner"]
        == ""
    )

    navigate(page, "Task board")
    page.get_by_label("View", exact=True).select_option("list")
    page.get_by_role("button", name="Apply", exact=True).click()
    expect(page.locator(".board-grid.compact")).to_be_visible()
    task = page.get_by_role("link", name="Reconcile identity events with the duty queue", exact=False)
    task.click()
    task_id = page.url.split("#/record/", 1)[1].split("?", 1)[0]
    page.get_by_role("button", name="Edit record", exact=True).click()
    dialog.get_by_label("Details", exact=True).fill("Analyst draft from the prior revision.")
    with closing(server.connect(directory / "review.sqlite3")) as db, server.transaction(db, write=True):
        admin = dict(db.execute("SELECT id,username,role FROM users WHERE username='qa-admin'").fetchone())
        before = domain.get_record(db, admin, case["id"], task_id)
        domain.save_record(
            db,
            admin,
            case["id"],
            {"revision": before["revision"], "details": "Concurrent operator note.", "owner": "Updated owner"},
            task_id,
        )
    with page.expect_response(lambda response: response.request.method == "PATCH") as conflict:
        dialog.get_by_role("button", name="Save changes", exact=True).click()
    assert conflict.value.status == 409
    expect(dialog.get_by_role("alert")).to_contain_text("Concurrent operator note.")
    dialog.get_by_role("checkbox").check()
    dialog.get_by_role("button", name="Use latest revision and keep selected draft", exact=True).click()
    expect(dialog.get_by_label("Details", exact=True)).to_have_value("Analyst draft from the prior revision.")
    expect(dialog.get_by_label("Owner", exact=True)).to_have_value("Updated owner")
    dialog.get_by_role("button", name="Save changes", exact=True).click()
    expect(dialog).to_have_count(0)
    expect(page.get_by_text("Analyst draft from the prior revision.", exact=True)).to_be_visible()

    navigate(page, "Audit trail")
    page.get_by_label("Action code", exact=True).fill("review.cancelled")
    page.get_by_role("button", name="Filter", exact=True).click()
    expect(page.get_by_text("1 result", exact=True)).to_be_visible()
    expect(page.get_by_role("link", name="Open record", exact=True)).to_be_visible()
    navigate(page, "Reports & imports")
    page.get_by_role("button", name="Preview printable summary", exact=True).click()
    expect(page.get_by_role("heading", name="Redacted engagement summary")).to_be_visible()
    expect(page.locator(".printable-report")).not_to_contain_text(case["title"])
    page.emulate_media(media="print")
    expect(page.get_by_role("heading", name="Redacted engagement summary")).to_be_visible()
    expect(page.get_by_role("button", name="Print or save PDF")).to_have_count(0)
    page.emulate_media(media="screen")
    navigate(page, "Case access")
    page.get_by_label("Read the private callback brief").uncheck()
    page.get_by_label("Download reports and original evidence").uncheck()
    with page.expect_response(lambda response: response.request.method == "PATCH") as operation:
        page.get_by_role("button", name="Save viewer permissions").click()
    assert operation.value.ok
    viewer = browser.new_page(viewport=viewport)
    login(viewer, origin, "qa-viewer", passwords["viewer"])
    for path in ("brief", "exports/redacted"):
        assert viewer.request.get(f"{origin}/api/cases/{case['id']}/{path}").status == 403
    assert viewer.request.get(f"{origin}/api/cases/{case['id']}").ok
    check_width(page)
    page.close()
    viewer.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chromium")
    args = parser.parse_args()
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(executable_path=args.chromium)
        for width, height in ((1440, 900), (390, 844), (320, 800)):
            with tempfile.TemporaryDirectory(prefix="opzro-pilot-") as temp:
                directory = Path(temp)
                with fixture(directory) as (origin, passwords, case, _):
                    prepare(directory, "qa-analyst", case["id"])
                    checks(browser, directory, origin, passwords, case, {"width": width, "height": height})
            print(f"PASS pilot workflow {width}×{height}", flush=True)
        browser.close()


if __name__ == "__main__":
    main()
