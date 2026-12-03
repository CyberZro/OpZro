# OpZro | CyberZro Command Center

OpZro is CyberZro’s private engagement workspace for documenting findings, coordinating incident response, and independently verifying remediation. Each case keeps the people, decisions, original evidence, and review history needed to hand work from RedZro to BlueZro and PurpleZro.

## Start a local pilot

The command center runs on Linux with Python 3.11+, SQLite 3.35+, and a modern browser. The app uses the Python standard library and binds to loopback. GnuPG is optional for encrypted backups.

From the repository root, choose a fresh private data directory outside the checkout. Initialization prompts for the named administrator’s password.

```sh
export OPZRO_DATA="$PWD/../opzro-pilot-data"
python3 -B -S apps/command-center/server.py --data-dir "$OPZRO_DATA" init --username case.admin
```

To explore with fictional data, seed the Northline training engagement before starting the service. Skip this command for an empty workspace.

```sh
python3 -B -S apps/command-center/server.py --data-dir "$OPZRO_DATA" seed-demo --username case.admin
```

```sh
python3 -B -S apps/command-center/server.py --data-dir "$OPZRO_DATA" serve --port 8765
```

Open [127.0.0.1:8765](http://127.0.0.1:8765) on the service host. Sign in as `case.admin` with the password you set. The [operator guide](apps/command-center/README.md) covers adding users, granting case access, running checks, and recovering a workspace.

## How teams use it

| Team | Workflow |
| --- | --- |
| **RedZro** | Record a finding, attribute its source, and attach the original evidence. |
| **BlueZro** | Open an incident or remediation task, assign a named operator, and record the next update, blockers, and playbook checks. |
| **PurpleZro** | Review the exact finding revision, record a pass or fail against linked evidence, and recover abandoned review plans with an audit trail. |

Named accounts and case membership scope access. Case owners and administrators can manage membership, transfer ownership, and set viewer permissions for downloads and the private callback brief. Revision checks detect conflicting edits and let operators compare and preserve their drafts. Evidence downloads verify the original SHA-256 digest against the stored receipt.

Use the task and incident queues for handoffs, filter the audit trail by operator or action, and export a selected incident, the full case, an evidence manifest, or a redacted summary. The counts-only summary can be printed or saved as a PDF. SARIF, STIX, approved ticket snapshots, and cockpit snapshots enter through a case-scoped preview and confirmation.

## Repository and operating boundaries

- [Command center](apps/command-center/) contains the standalone Python and SQLite app, operator guides, synthetic examples, and tests.
- [Existing RedOps cockpit](apps/web/) is a separate application. Its **Export to OpZro** action produces a review file that can be imported into a chosen engagement.
- [Pilot operations guide](apps/command-center/PILOT.md) covers private hosting, account offboarding, readiness checks, audit checkpoints, encrypted backup, and upgrade and rollback.
- [Release verification](apps/command-center/RELEASE.md) records the tested workflows, performance fixture, and recovery and compatibility limits.

Keep operational data and credentials in the approved private environment. Shared hosting, organization identity and MFA, and external audit retention require a deployment plan. A backup from the previous Git release has been restored successfully. Compatibility with the older SQLite format described in the original handoff is unverified.

## Run the core checks

```sh
cd apps/command-center
python3 -B -S -m unittest discover -p 'test_*.py' -v
python3 -B -S qa/recovery_check.py
```

The [CI workflow](.github/workflows/opzro-command-center.yml) also covers browser acceptance and automated accessibility checks with synthetic data.
