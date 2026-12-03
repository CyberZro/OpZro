"""Create a byte-reproducible source release using an explicit file inventory."""
import argparse
import hashlib
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
FILES = (
    "README.md", "RELEASE.md", "PILOT.md", "backup_crypto.py", "operations.py", "domain.py", "exchange.py", "server.py", "snapshot_import.py",
    "test_domain.py", "test_operations.py", "test_exchange.py", "test_server.py", "test_snapshot_import.py",
    "examples/briefing.stix.json", "examples/ticket-observations.json", "examples/cockpit.json", "examples/review.sarif",
    "static/app.js", "static/brand.svg", "static/index.html", "static/styles.css", "static/tools.css", "static/tools.js",
    "qa/accessibility_check.py", "qa/benchmark.py", "qa/pilot_browser_check.py", "qa/browser_check.py", "qa/package_release.py", "qa/recovery_check.py",
)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("destination", type=Path, help="New .zip file outside the application tree")
    path = cli.parse_args().destination.resolve()
    if path.is_relative_to(ROOT) or path.suffix != ".zip":
        cli.error("Select a .zip destination outside the application tree.")
    items = []
    for name in sorted(FILES):
        source = ROOT / name
        if source.is_symlink() or not source.is_file():
            cli.error(f"Missing release input or symbolic link: {name}")
        items.append((name, source.read_bytes()))
    with ZipFile(path, "x") as archive:
        for name, data in items:
            entry = ZipInfo("OpZro/" + name, date_time=(2026, 1, 1, 0, 0, 0))
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            archive.writestr(entry, data, compress_type=ZIP_DEFLATED, compresslevel=9)
    with ZipFile(path) as archive:
        if archive.testzip() or len(archive.namelist()) != len(items):
            raise ValueError("Release ZIP verification failed.")
    with path.open("rb") as result:
        print(hashlib.file_digest(result, "sha256").hexdigest(), path.name)


if __name__ == "__main__":
    main()
