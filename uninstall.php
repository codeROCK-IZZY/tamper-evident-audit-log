<?php
/**
 * Uninstall keeps the log table: an audit trail should not disappear with a click. Delete it by hand if
 * that is really intended.
 *
 * @package AuditLog
 */

defined( 'WP_UNINSTALL_PLUGIN' ) || exit;

delete_option( 'tal_retention_days' );
delete_option( 'tal_anchor_webhook' );
