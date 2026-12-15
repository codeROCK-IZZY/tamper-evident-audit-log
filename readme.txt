=== Tamper-Evident Audit Log ===
Contributors: coderockizzy
Tags: security, audit log, activity log, compliance, hash chain
Requires at least: 6.5
Tested up to: 7.1
Requires PHP: 8.1
Stable tag: 1.0.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

A security audit log whose entries are linked by an HMAC chain, so editing, deleting, inserting or reordering them is detectable.

== Description ==

Records logins, failed logins, password resets, user and role changes, plugin and theme changes, application passwords and critical settings. Every entry is chained to the previous one with an HMAC keyed from wp-config.php, and checkpoints can be sent to an external webhook so that deleting the newest entries is detectable too.

* Tools > Audit log: recent events, integrity check, CSV export, retention and the anchor webhook.
* WP-CLI: `wp audit-log verify`, `wp audit-log anchor`, `wp audit-log export`.

== Changelog ==

= 1.0.0 =
* First release.
