<?php
/**
 * Admin screen and WP-CLI commands.
 *
 * @package AuditLog
 */

declare(strict_types=1);

namespace AuditLog;

/**
 * Tools > Audit log: recent events, an integrity check, CSV export and settings.
 */
final class Admin {

	/**
	 * Hooks.
	 */
	public static function register(): void {
		add_action(
			'admin_menu',
			static function (): void {
				add_management_page( __( 'Audit log', 'tamper-evident-audit-log' ), __( 'Audit log', 'tamper-evident-audit-log' ), 'manage_options', 'audit-log', array( self::class, 'page' ) );
			}
		);
		add_action( 'admin_post_tal_export', array( self::class, 'export' ) );
		add_action( 'admin_post_tal_settings', array( self::class, 'save_settings' ) );
	}

	/**
	 * The page.
	 */
	public static function page(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		$event  = isset( $_GET['event'] ) ? sanitize_key( wp_unslash( $_GET['event'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only filter.
		$verify = null;
		if ( isset( $_GET['verify'] ) ) {
			check_admin_referer( 'tal_verify' ); // Dies on a bad nonce.
			$verify = Plugin::verify();
		}
		echo '<div class="wrap"><h1>' . esc_html__( 'Audit log', 'tamper-evident-audit-log' ) . '</h1>';
		if ( null !== $verify ) {
			$class = $verify['ok'] ? 'notice-success' : 'notice-error';
			$text  = $verify['ok']
				/* translators: %d: number of entries */
				? sprintf( __( 'Integrity check passed: %d entries, chain intact.', 'tamper-evident-audit-log' ), $verify['checked'] )
				/* translators: %d: number of entries */
				: sprintf( __( 'Integrity check FAILED on %d entries:', 'tamper-evident-audit-log' ), $verify['checked'] );
			echo '<div class="notice ' . esc_attr( $class ) . '"><p><strong>' . esc_html( $text ) . '</strong></p>';
			if ( $verify['problems'] ) {
				echo '<ul>';
				foreach ( array_slice( $verify['problems'], 0, 20 ) as $p ) {
					echo '<li>' . esc_html( $p ) . '</li>';
				}
				echo '</ul>';
			}
			echo '</div>';
		}
		echo '<p><a class="button button-primary" href="' . esc_url( wp_nonce_url( admin_url( 'tools.php?page=audit-log&verify=1' ), 'tal_verify' ) ) . '">' . esc_html__( 'Verify integrity', 'tamper-evident-audit-log' ) . '</a> ';
		echo '<a class="button" href="' . esc_url( wp_nonce_url( admin_url( 'admin-post.php?action=tal_export' ), 'tal_export' ) ) . '">' . esc_html__( 'Export CSV (with hashes)', 'tamper-evident-audit-log' ) . '</a></p>';
		echo '<table class="widefat striped"><thead><tr><th>#</th><th>' . esc_html__( 'When (UTC)', 'tamper-evident-audit-log' ) . '</th><th>' . esc_html__( 'Event', 'tamper-evident-audit-log' ) . '</th><th>' . esc_html__( 'Severity', 'tamper-evident-audit-log' ) . '</th><th>' . esc_html__( 'User', 'tamper-evident-audit-log' ) . '</th><th>IP</th><th>' . esc_html__( 'Object', 'tamper-evident-audit-log' ) . '</th><th>' . esc_html__( 'Details', 'tamper-evident-audit-log' ) . '</th></tr></thead><tbody>';
		foreach ( Plugin::store()->latest( 200, $event ) as $r ) {
			printf(
				'<tr><td>%s</td><td>%s</td><td><a href="%s">%s</a></td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td><code>%s</code></td></tr>',
				esc_html( (string) $r['id'] ),
				esc_html( substr( (string) $r['created_at'], 0, 19 ) ),
				esc_url( add_query_arg( 'event', $r['event'], admin_url( 'tools.php?page=audit-log' ) ) ),
				esc_html( (string) $r['event'] ),
				esc_html( (string) $r['severity'] ),
				esc_html( '' !== $r['user_login'] ? (string) $r['user_login'] : '-' ),
				esc_html( (string) $r['ip'] ),
				esc_html( trim( $r['object_type'] . ' ' . $r['object_id'] ) ),
				esc_html( (string) $r['details'] )
			);
		}
		echo '</tbody></table>';
		echo '<h2>' . esc_html__( 'Settings', 'tamper-evident-audit-log' ) . '</h2><form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		wp_nonce_field( 'tal_settings' );
		printf(
			'<input type="hidden" name="action" value="tal_settings"><table class="form-table"><tr><th><label for="tal-ret">%s</label></th><td><input id="tal-ret" name="retention" type="number" min="0" value="%d"> %s</td></tr><tr><th><label for="tal-hook">%s</label></th><td><input id="tal-hook" class="regular-text" name="webhook" type="url" value="%s"><p class="description">%s</p></td></tr></table>',
			esc_html__( 'Keep entries for', 'tamper-evident-audit-log' ),
			(int) get_option( 'tal_retention_days', 365 ),
			esc_html__( 'days (0 = forever)', 'tamper-evident-audit-log' ),
			esc_html__( 'Anchor webhook', 'tamper-evident-audit-log' ),
			esc_attr( (string) get_option( 'tal_anchor_webhook', '' ) ),
			esc_html__( 'Checkpoints of the chain are POSTed here (a log service or write-once storage outside this server). Without an external copy, deleting the newest entries cannot be detected.', 'tamper-evident-audit-log' )
		);
		submit_button();
		echo '</form></div>';
	}

	/**
	 * Save settings.
	 */
	public static function save_settings(): void {
		check_admin_referer( 'tal_settings' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You are not allowed to do that.', 'tamper-evident-audit-log' ), 403 );
		}
		$days = isset( $_POST['retention'] ) ? absint( $_POST['retention'] ) : 365;
		$hook = isset( $_POST['webhook'] ) ? esc_url_raw( wp_unslash( $_POST['webhook'] ) ) : '';
		Plugin::log(
			'audit_settings_changed',
			'warning',
			array(
				'retention_days' => $days,
				'webhook_set'    => '' !== $hook,
			),
			'option',
			'tal'
		);
		update_option( 'tal_retention_days', $days );
		update_option( 'tal_anchor_webhook', $hook );
		wp_safe_redirect( admin_url( 'tools.php?page=audit-log' ) );
		exit;
	}

	/**
	 * Stream a CSV export with the hashes, so the chain can be verified offline.
	 */
	public static function export(): void {
		check_admin_referer( 'tal_export' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You are not allowed to do that.', 'tamper-evident-audit-log' ), 403 );
		}
		Plugin::log( 'audit_exported', 'notice', array(), 'audit_log' );
		header( 'Content-Type: text/csv; charset=utf-8' );
		header( 'Content-Disposition: attachment; filename="audit-log-' . gmdate( 'Ymd-His' ) . '.csv"' );
		$out = fopen( 'php://output', 'w' );
		if ( false === $out ) {
			exit;
		}
		fputcsv( $out, array_merge( Chain::FIELDS, array( 'prev_hash', 'hash' ) ) );
		foreach ( Plugin::store()->rows() as $r ) {
			$line = array();
			foreach ( array_merge( Chain::FIELDS, array( 'prev_hash', 'hash' ) ) as $f ) {
				$v      = (string) ( $r[ $f ] ?? '' );
				$line[] = preg_match( '/^[=+\-@]/', $v ) ? "'" . $v : $v; // No spreadsheet formula injection.
			}
			fputcsv( $out, $line );
		}
		fclose( $out ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
		exit;
	}
}
