# OpZro

OpZro is CyberZro’s local command center for named engagement teams. Each case brings observations, remediation, incident handoffs, control validation and evidence into one workspace. The app runs on Linux with Python 3.11 or newer, SQLite with `RETURNING` support (3.35+), and `hashlib.scrypt`. The application uses the Python standard library. A modern browser is required.

## Start an instance

Run the following from this directory, or from `OpZro/` inside the release ZIP. Choose a data directory on a private local filesystem. These commands create a new instance and prompt for a named administrator’s password. Use at least 12 characters.

```sh
export OPZRO_DATA="$PWD/../opzro-private-data"
```

```sh
python3 -B -S server.py --data-dir "$OPZRO_DATA" init --username case.admin
```

For a training instance, the following optional command creates the fictional Northline case and prints its engagement ID. Each invocation creates another case. For operational work, leave the case list empty and create a real engagement after sign-in.

```sh
python3 -B -S server.py --data-dir "$OPZRO_DATA" seed-demo --username case.admin
```

```sh
python3 -B -S server.py --data-dir "$OPZRO_DATA" serve --port 8765
```

Open `http://127.0.0.1:8765` on the same machine and sign in. The listener runs in the foreground. Ctrl+C stops it. Restart it with the same data directory to reopen existing cases. An existing destination with private data is never an initialization target.

## Give a colleague case access

Use a separate terminal on the service host, with the same `OPZRO_DATA` value. Use an actual employee account name. An administrator can access all engagements. Analysts can create engagements and edit records in their assigned cases. Viewers can read assigned cases. Case owners and administrators use **Case access** to grant memberships, transfer ownership, and choose whether viewers can download case material or read the private brief. RedZro, BlueZro and PurpleZro identify work ownership within a case.

```sh
python3 -B -S server.py --data-dir "$OPZRO_DATA" add-user --username colleague.name --role analyst
```

```sh
python3 -B -S server.py --data-dir "$OPZRO_DATA" grant --case ENG-ID --username colleague.name
```

Replace `ENG-ID` with the exact value from the demo command or the selected engagement URL. The operator CLI requires access to the service OS account and its private directory. A centrally hosted instance should have a dedicated OS service owner. Where the team already has approved SSH access, forward the **same port number** at both ends. Each employee then signs into OpZro with their individual account.

```sh
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:8765:127.0.0.1:8765 operator@internal-host
```

The live database and standard SQLite backups contain sensitive case material in plaintext. The pilot guide documents optional GnuPG-encrypted backups. Protect the host, local browser, and backup storage. The account store is local. Employee identity federation, MFA and external audit anchoring require separate deployment work.

## Take over an incident and validate a fix

1. **Open Overview.** Pick the engagement. The active incident shows its impact, last observation, unknowns, decision owner and next update. Open the incident record for the complete handoff. The team desks and register use the same underlying records.
2. **Record the observation.** Create a RedZro finding. Record the source and the observation, then upload the original bytes in Evidence and link them to that finding. Downloads verify the stored size and SHA-256. Each evidence item may contain up to 8 MiB.
3. **Coordinate remediation.** Create a linked BlueZro incident or task. Assign a named operator and record the impact, next update, zoned deadline, blockers, and playbook checks. Use an intel record for attributed source material and a rule record for a detection draft. Keep dedicated callback details in the private brief. Free text is included in reports.
4. **Review the exact revision.** An independent named analyst opens the finding, starts a review and records the expected outcome. The reviewer completes it with an observation, linked evidence and a pass or fail. If the finding changes, open a new review on the updated revision. Closing checks the passing evidence again. A later failed review blocks closure until there is a subsequent eligible pass. Use **Recover plan** to cancel or reassign an abandoned plan with an audit reason.
5. **Hand off or export.** Open Reports and select the individual incident for a handoff, including one already resolved. Reports cover the entire engagement despite register pagination. The evidence manifest rehashes original bytes. Use the printable redacted summary for aggregate counts only. Review the export before sharing it outside the case.
6. **Verify contact details.** The case owner or an administrator saves the callback brief. After a callback through the team’s approved channel, another authorized operator records the attestation. A change to identity or callback details requires fresh verification.

Record edits carry a revision. A conflict means another operator saved first. Compare the saved and draft values, select the draft changes to keep, then save against the latest revision. Register, audit and evidence lists use cursors tied to the case and filters. A refresh includes new and recently moved records.

## Import reviewed data

Open Reports, select a source format, name its origin and choose the local JSON file. Review the preview, then confirm. The receipt is bound to the account, case, format, source and payload. A retry of the same commit preserves deduplication. The [example files](examples/) are synthetic.

- **SARIF** imports supported result messages as reviewable findings. **STIX** imports supported objects as attributed intelligence.
- **OpZro cockpit snapshot** imports findings and tasks from the repository’s web cockpit format. In that cockpit, open **Engagement Cockpit → Export to OpZro**. The resulting file includes the source engagement UUID and the reviewable records. The destination case is selected explicitly at import. Its identity and memberships remain local.
- **Approved ticket observations** imports an [offline ticket snapshot](examples/ticket-observations.json) as attributed local tasks.
- The private center creates open records. Source confidence, state and mode are attributed data. Validation, assignment and closure are local operator decisions. Existing graph and plan data has no operational effect here.

## Offboarding and recovery

To remove a specific membership, run the first command. To disable all sign-in for one account and invalidate sessions, run the second. An owner’s membership is retained while that account owns the case. A local administrator can operate an owner’s cases.

```sh
python3 -B -S server.py --data-dir "$OPZRO_DATA" revoke --case ENG-ID --username colleague.name
```

```sh
python3 -B -S server.py --data-dir "$OPZRO_DATA" disable-user --username colleague.name
```

Password reset invalidates sessions and reactivates the account. Use it only when reinstatement is intended.

```sh
python3 -B -S server.py --data-dir "$OPZRO_DATA" reset-password --username colleague.name
```

Create a backup to a new filename in private storage. The operation snapshots the live SQLite database and checks the copy. A backup contains account password hashes, memberships, case and evidence data, including private contacts. Sessions are stripped. Store the backup with recorded provenance, a separate trusted digest and approved encryption at rest.

```sh
python3 -B -S server.py --data-dir "$OPZRO_DATA" backup "$OPZRO_DATA/recovery-01.sqlite3"
```

Restore to a fresh directory. For an upgrade from the preceding Git release, create the backup with that release’s CLI and follow the pilot guide. The old instance can remain available on its original port during the rehearsal.

```sh
python3 -B -S server.py --data-dir "$PWD/../opzro-restored" restore "$OPZRO_DATA/recovery-01.sqlite3"
```

```sh
python3 -B -S server.py --data-dir "$PWD/../opzro-restored" serve --port 8766
```

Reconcile password resets, disabled users and membership revocations made after the backup before returning the restored instance to service. Sign in afresh, inspect the restored engagement and its review history, and download an evidence file. Compare its digest with the trusted record. To roll back, stop the replacement and restart the matching known-good source against its independently restored backup. Reconcile any writes made since that snapshot before allowing normal use.

For deployment and recovery details, see the [pilot operations guide](PILOT.md).

## Verification

Run from the application directory. The suite and benchmark create temporary synthetic databases. Chromium and Python Playwright are test-only dependencies.

```sh
python3 -B -S -m unittest discover -p 'test_*.py' -v
```

```sh
python3 -B qa/browser_check.py --chromium /usr/bin/chromium --output ../opzro-qa
python3 -B qa/pilot_browser_check.py --chromium /usr/bin/chromium
```

```sh
python3 -B -S qa/benchmark.py --samples 24
```

```sh
python3 -B -S qa/recovery_check.py
```

To reproduce a source ZIP, use a new output filename outside this directory. The packager reads the explicit source inventory and prints the archive SHA-256.

```sh
python3 -B -S qa/package_release.py ../OpZro-private.zip
```

The release verification record describes the tested environment, source revision, measurements and remaining compatibility limits. See [RELEASE.md](RELEASE.md).
