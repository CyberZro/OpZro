"""Check representative signed-in pages in desktop and mobile Chromium with axe-core."""

import argparse
import json
from pathlib import Path
import tempfile

from playwright.sync_api import sync_playwright

from browser_check import fixture, login, navigate


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--axe", required=True, type=Path, help="Path to the pinned axe-core browser bundle")
    parser.add_argument("--chromium")
    args = parser.parse_args()
    axe = args.axe.read_text(encoding="utf-8")
    routes = (
        "Overview",
        "Records",
        "Task board",
        "PurpleZro",
        "Evidence vault",
        "Reports & imports",
        "Private brief",
        "Audit trail",
        "Case access",
    )
    failures = []
    with tempfile.TemporaryDirectory(prefix="opzro-a11y-") as directory, sync_playwright() as playwright:
        with fixture(Path(directory)) as (origin, passwords, _, __):
            browser = playwright.chromium.launch(executable_path=args.chromium)
            for width, height in ((1440, 900), (390, 844)):
                page = browser.new_page(viewport={"width": width, "height": height})
                page.set_default_timeout(15000)
                login(page, origin, "qa-analyst", passwords["analyst"])
                for route in routes:
                    navigate(page, route)
                    page.evaluate(axe)
                    violations = page.evaluate("""async () => {
                      const report=await axe.run({runOnly:{
                        type:'tag', values:['wcag2a','wcag2aa','wcag21a','wcag21aa']
                      }});
                      return report.violations.map(v=>({id:v.id,targets:v.nodes.map(n=>n.target)}));
                    }""")
                    failures.extend({"width": width, "route": route, **issue} for issue in violations)
                page.close()
            browser.close()
    if failures:
        raise SystemExit(json.dumps(failures, indent=2))
    print(f"PASS {2 * len(routes)} automated accessibility state checks")


if __name__ == "__main__":
    main()
