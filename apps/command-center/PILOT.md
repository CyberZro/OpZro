# OpZro pilot operations

OpZro serves one private SQLite workspace on loopback. The repository is source delivery. Keep case data, backups, logs, identity setup, environment files, and operator credentials in the approved private environment. The GitHub destination used for this source was public when checked.

## Access and identity

Use a dedicated, non-root service account and a filesystem encrypted under CyberZro's endpoint or host policy. Put an organization-managed access boundary with MFA in front of the host. An SSH tunnel through an approved, MFA-gated internal bastion provides one deployment path while the application remains loopback-only. Keep OpenSSH host key verification and map access to named employees. OpZro authenticates the employee's separate local account and checks case membership on each request. Identity federation depends on the organization's provider, ingress and recovery setup. Unsigned proxy identity headers have no application authority.

Use the Case access screen to grant scoped memberships, transfer case ownership, review recent access changes and control viewer exports and private contact access. Existing cases initially retain their former viewer access. Confirm those settings before a pilot case contains real data. Host administrators provision or disable local accounts. Disable leavers at the organization access boundary, run `disable-user` to revoke their OpZro sessions and review their active case assignments. Transfer each owned case to an active operator. Recover an abandoned pending plan through the finding's **Recover plan** action. Recovery records the reason and a named operator. It never turns a cancelled plan into a pass.

## Health, recovery and audit custody

Configure a supervisor to run the foreground service and protect its log directory. Check readiness from the service host with both commands below. Send a failure to the approved monitoring channel. Keep customer case text out of monitoring labels. Watch storage use and WAL growth during exports. Set capacity thresholds from a synthetic rehearsal sized to the intended audience.

```sh
curl --fail --silent http://127.0.0.1:8765/api/health
python3 -B -S server.py --data-dir "$OPZRO_DATA" check --min-free-mib 1024
```

Approve storage locations, recovery time and recovery point objectives, retention and authorized deletion before onboarding data. Back up regularly into approved off-host storage. GnuPG is optional and used only for the encrypted commands. Import the approved recovery public key into the service operator's keyring and verify its full fingerprint out of band before using it. Keep the corresponding private key in recovery custody. The command stages a verified SQLite snapshot in the private data directory. The service account does not need the private key to encrypt.

```sh
python3 -B -S server.py --data-dir "$OPZRO_DATA" backup /approved/private/backup-001.gpg --encrypt-to "$OPZRO_BACKUP_FINGERPRINT"
python3 -B -S server.py --data-dir "$OPZRO_RESTORE_DATA" restore /approved/private/backup-001.gpg --encrypted
```

The recovery operator needs the approved keyring and private key. Decryption and staging take place on the private recovery host. Restore authenticates the encrypted payload, checks SQLite schema and evidence integrity, strips sessions and receipts, and requires a fresh target. Reconcile offboarding and membership changes after the snapshot before reopening the restored copy. Record actual recovery timings and verify precise evidence bytes, review state and access. Use host disk encryption for staging and the live database even when backups are encrypted separately.

Run the following under the service account and store its JSON with a timestamp in an independently controlled, append-only destination. This commits to ordered audit events through the returned `last_event` ID. The checkpoint contains no event text. A stored checkpoint has value only if it is outside the control of the same host operator. To compare with an earlier checkpoint after new writes, use `--through LAST_EVENT` with the saved ID.

```sh
python3 -B -S server.py --data-dir "$OPZRO_DATA" audit-checkpoint --case ENG-ID
```

## Upgrade and rollback

From the prior checked-out candidate `0983f1b`, produce a verified, clean backup with that release's CLI. Restore it using this release into a new directory, then run synthetic access, evidence, reporting and review-recovery checks before cutting over. The restored copy gains the new case policy and record operations tables. Keep the original backup and matching code for rollback. The unrelated historical application described in the initial handoff was never provided. Its database format remains outside this tested migration.

## Operator workflow

- Use the overview for active incidents and their deadlines. In the record editor, assign a named operator, use a deadline with a zone, and record a blocker or playbook checks. The incident detail shows the case timeline and checks. A finding displays the validated revision beside its final status.
- Filter and sort the register, save a view for the current sign-in, or open **My work**. When opening a record from a filtered view, **Back to previous view** returns to that context. Use the scoped picker for linked records. The task board offers a compact list and a revision-checked status action.
- Compare saved and draft values when an edit conflicts. Select the draft values to retain. Apply the reconciliation and explicitly save again. A recovery decision or another operator's successful review cannot be overwritten by a stale edit.
- Filter the audit trail by text, actor, action or UTC date. Use the redacted summary preview for a counts-only print or PDF. Review other reports for case content before sharing. Cleartext brief fields stay outside case reports.
- Import approved ticket snapshots through `examples/ticket-observations.json` or the existing cockpit, SARIF and STIX inputs. Preview and commit under the selected case. Source ticket statuses and assignments have no local authority. Live provider connections need a defined source, authorization model and data-handling approval.

## Acceptance

Run the core suite, the Chromium suite, the pilot browser workflow at 1440, 390 and 320 CSS px, and the recovery rehearsal. Use the benchmark with measured pilot-sized synthetic fixtures before drawing production capacity conclusions.

```sh
python3 -B -S -m unittest discover -v
python3 -B qa/browser_check.py --chromium /usr/bin/chromium --output /tmp/opzro-browser
python3 -B qa/pilot_browser_check.py --chromium /usr/bin/chromium
python3 -B -S qa/recovery_check.py
python3 -B -S qa/benchmark.py --samples 24
```
