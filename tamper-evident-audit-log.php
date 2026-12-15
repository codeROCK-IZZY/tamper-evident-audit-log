<?php
/**
 * Plugin Name:       Tamper-Evident Audit Log
 * Description:       Records logins, failed logins, role changes, plugin and theme changes and critical settings in an HMAC hash chain, so edits, deletions, insertions and reordering of the log are detectable.
 * Version:           1.0.0
 * Requires at least: 6.5
 * Requires PHP:      8.1
 * Author:            Israel Rocklyn
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       tamper-evident-audit-log
 *
 * @package AuditLog
 */

declare(strict_types=1);

namespace AuditLog;

defined( 'ABSPATH' ) || exit;

spl_autoload_register(
	static function ( string $class_name ): void {
		if ( str_starts_with( $class_name, __NAMESPACE__ . '\\' ) ) {
			$path = __DIR__ . '/src/' . substr( $class_name, strlen( __NAMESPACE__ ) + 1 ) . '.php';
			if ( is_readable( $path ) ) {
				require $path;
			}
		}
	}
);

register_activation_hook(
	__FILE__,
	static function (): void {
		Plugin::store()->install();
		if ( ! wp_next_scheduled( 'tal_daily' ) ) {
			wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', 'tal_daily' );
		}
		Plugin::log( 'audit_log_enabled', 'notice', array(), 'plugin', plugin_basename( __FILE__ ) );
	}
);

register_deactivation_hook(
	__FILE__,
	static function (): void {
		// Recorded before the hooks go away, so a deactivation to hide activity is itself on the record.
		Plugin::log( 'audit_log_disabled', 'critical', array(), 'plugin', plugin_basename( __FILE__ ) );
		Anchors::create();
		wp_clear_scheduled_hook( 'tal_daily' );
	}
);

Plugin::register();
if ( is_admin() ) {
	Admin::register();
}
if ( defined( 'WP_CLI' ) && WP_CLI ) {
	\WP_CLI::add_command( 'audit-log', Cli::class );
}
