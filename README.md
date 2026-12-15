# Tamper-Evident Audit Log (WordPress plugin)

A security audit log for WordPress that **cannot be quietly edited**. Every entry is linked to the one
before it with an HMAC whose key lives in `wp-config.php`, not in the database. Someone who breaks in and
edits, deletes, inserts or reorders log entries to cover their tracks leaves a break in the chain, and
the integrity check shows exactly where.

[![CI](https://github.com/codeROCK-IZZY/tamper-evident-audit-log/actions/workflows/ci.yml/badge.svg)](https://github.com/codeROCK-IZZY/tamper-evident-audit-log/actions/workflows/ci.yml)

**Stack:** PHP 8.1+ · WordPress 6.5+ (tested on 7.1) · HMAC-SHA256 hash chain · MySQL named locks ·
WP-CLI commands · PHPUnit 10 · WordPress Coding Standards 3 · PHPStan level 8 · Docker end-to-end tests
on WordPress + MariaDB · GitHub Actions

![The integrity check pinpoints the entry an attacker edited to hide a promotion to administrator](docs/images/verify-failed.png)

*Someone promoted "mallory" to administrator, then edited the log entry in the database to say
"subscriber". The check names the edited entry.*

## Why

Audit trails are required by SOC 2, ISO 27001, PCI DSS and most security questionnaires, and they are the
first thing an intruder cleans up. Most WordPress activity-log plugins write to an ordinary table: anyone
with database access (a SQL injection, a stolen database password, a compromised backup tool) can remove
the evidence, and nothing notices.

## What it records

Logins and failed logins (with the attempted username), password resets, users created or deleted, role
changes (promotion to administrator is `critical`), plugins installed, activated, deactivated, deleted
and updated, theme switches, application passwords created, and changes to `admin_email`, `siteurl`,
`home`, `users_can_register`, `default_role` and `blog_public`. Deactivating the plugin is itself
recorded and anchored before the hooks go away.

## How it works

- **HMAC chain.** `hash(n) = HMAC-SHA256(key, hash(n-1) + canonical(entry n))`. The canonical form fixes
  the field order, sorts JSON keys and normalises database types, so the same entry always hashes the same.
- **The key is not in the database.** It comes from `AUDIT_LOG_KEY` in `wp-config.php`, or is derived
  from the salts there. Database access alone cannot produce valid hashes.
- **External anchors.** Removing the newest entries leaves a valid, shorter chain. Every 100 entries,
  every day, and on deactivation, a checkpoint (entry id plus hash) is POSTed to a webhook outside the
  server. `wp audit-log verify --anchors=file.json` checks the log against those external copies.
- **No forks under load.** Appends are serialised with a MySQL named lock (`GET_LOCK`), so simultaneous
  events cannot both link to the same predecessor.
- **Retention without losing verifiability.** Pruning old entries stores the hash of the last removed
  entry as the new starting point.
- **Operational details:** explicit column formats on every insert (WordPress core's global
  `field_types` map would otherwise turn `object_id = "admin_email"` into `0`, found by the end-to-end
  test), a CSV export protected against spreadsheet formula injection, and JSON-lines export for SIEMs.

## Results

From `php eval/run.php` and `tests/integration/run.sh` ([full report](eval/reports/evaluation.md)).
The attacker can read and write the database and knows the code, but cannot read `wp-config.php` or the
external anchors. "Rewrite" attacks recompute every hash after their change with SHA-256, the only hash
they can compute.

| design | tampering attacks detected (11) |
|---|---|
| plain log table (most activity-log plugins) | **0** |
| SHA-256 hash chain, no key | 4 (anyone can recompute the chain) |
| HMAC chain, key in wp-config.php | 10 (all but deleting the newest entries) |
| **HMAC chain + external anchors (this plugin)** | **11** |

No design raises a false alarm on an untampered log.

**Concurrent writes** on WordPress 7.1 + MariaDB, 40 failed logins sent at the same moment:

| append method | entries | chain problems |
|---|---|---|
| this plugin (named lock) | 40 | **0** |
| naive (read last hash, insert, then hash) | 40 | 37 |

The end-to-end test also checks on a real site that activation, user creation, promotion to
administrator, an `admin_email` change, a failed login and deactivation are recorded, that
`wp audit-log verify` passes on an untouched log, and that it fails after an entry is edited in the
database.

## Use it

1. Install and activate. For a key you control, add `define( 'AUDIT_LOG_KEY', '...64 random characters...' );`
   to `wp-config.php` before activation.
2. **Tools > Audit log**: recent events, **Verify integrity**, CSV export, retention and the anchor webhook.
3. CLI: `wp audit-log verify [--anchors=<file>]`, `wp audit-log anchor`, `wp audit-log export`.

## Known limitations

- **Anchors only help if they are kept elsewhere.** The local copies (an option in the same database)
  catch nothing that the attacker can also edit. Configure the webhook.
- **A full server compromise** (an attacker who can read `wp-config.php`) can forge a new chain from
  scratch; only the external anchors then reveal the change.
- **Events are recorded by WordPress hooks.** Changes made directly in the database (for example a new
  administrator inserted with SQL) are not recorded, because no hook runs.
- **Lock timeouts drop the entry** (after 5 seconds) rather than fork the chain.
- IP addresses are taken from `REMOTE_ADDR`; behind a proxy, configure the server to pass the real
  client address.

## Development

```bash
composer install
composer lint && composer analyse && composer test
php eval/run.php --gate          # tamper evaluation
bash tests/integration/run.sh    # Docker: WordPress + MariaDB end to end, concurrent writes
```

## License

GPL-2.0-or-later
