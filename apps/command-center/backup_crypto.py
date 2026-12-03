"""Optional OpenPGP encryption for SQLite recovery copies."""

from contextlib import closing
import os
from pathlib import Path
import re
import subprocess
import tempfile

import exchange
from domain import DomainError


def _gpg(args):
    try:
        return subprocess.run(
            ["gpg", "--no-options", "--batch", "--no-tty", *args],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=600,
        )
    except FileNotFoundError as err:
        raise DomainError(503, "GnuPG is required for encrypted recovery copies.") from err
    except subprocess.TimeoutExpired as err:
        raise DomainError(503, "The GnuPG operation timed out.") from err


def encrypt(source, destination, recipient):
    destination = Path(destination)
    if not re.fullmatch(r"[A-Fa-f0-9]{40}|[A-Fa-f0-9]{64}", recipient):
        raise DomainError(400, "Set the approved full OpenPGP key fingerprint.")
    if os.path.lexists(destination):
        raise DomainError(409, "The encrypted backup destination already exists.")
    # Plaintext staging stays in the approved private data directory.
    with tempfile.TemporaryDirectory(prefix=".backup-stage-", dir=Path(source).parent) as plain:
        backup = Path(plain) / "snapshot.sqlite3"
        exchange.backup(source, backup)
        with tempfile.TemporaryDirectory(prefix=".encrypted-stage-", dir=destination.parent) as stage:
            result = Path(stage) / "snapshot.gpg"
            status = _gpg(
                [
                    "--trust-model",
                    "always",
                    "--recipient",
                    recipient,
                    "--force-mdc",
                    "--output",
                    str(result),
                    "--encrypt",
                    str(backup),
                ]
            )
            if status.returncode or not result.is_file():
                raise DomainError(
                    409, "Encryption failed. Check the approved recipient key and available storage."
                )
            with closing(result.open("rb")) as file:
                os.fchmod(file.fileno(), 0o600)
                os.fsync(file.fileno())
            try:
                os.link(result, destination)
            except FileExistsError as err:
                raise DomainError(409, "The encrypted backup destination already exists.") from err
            parent = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(parent)
            finally:
                os.close(parent)


def decrypt_and_restore(source, destination):
    source = Path(source).absolute()
    destination = Path(destination)
    if source.is_symlink() or not source.is_file():
        raise DomainError(400, "Choose an existing encrypted recovery copy.")
    if any(destination.parent.iterdir()):
        raise DomainError(409, "Restore requires an empty private destination directory.")
    # The canonical plaintext output lives in a private staging sibling. It is
    # passed to the schema and evidence checker only after authenticated decryption.
    with tempfile.TemporaryDirectory(prefix=".restore-stage-", dir=destination.parent.parent) as stage:
        recovered = Path(stage) / "snapshot.sqlite3"
        status = _gpg(["--status-fd", "1", "--output", str(recovered), "--decrypt", str(source)])
        markers = {
            line.split()[1]
            for line in status.stdout.splitlines()
            if line.startswith(b"[GNUPG:] ") and len(line.split()) > 1
        }
        if (
            status.returncode
            or not {b"DECRYPTION_OKAY", b"GOODMDC"}.issubset(markers)
            or not recovered.is_file()
        ):
            raise DomainError(409, "Could not authenticate and decrypt the recovery copy.")
        exchange.restore(recovered, destination)
