<?php
/**
 * Wiring: events, anchors, retention.
 *
 * @package AuditLog
 */

declare(strict_types=1);

namespace AuditLog;

/**
 * Records security-relevant WordPress events and keeps the chain anchored and within retention.
 */
final class Plugin {

	/**
	 * Options whose changes are recorded (site takeover usually touches one of these).
	 */
	public const WATCHED_OPTIONS = array( 'admin_email', 'siteurl', 'home', 'users_can_register', 'default_role', 'blog_public' );

	/**
	 * The store, created on first use.
	 *
	 * @var Store|null
	 */
	private static ?Store $store = null;

	/**
	 * The secret for the HMAC chain: a constant in wp-config.php, or derived from the salts there. Either way
	 * it is not in the database.
	 */
	public static function key(): string {
		if ( defined( 'AUDIT_LOG_KEY' ) && is_string( AUDIT_LOG_KEY ) && strlen( AUDIT_LOG_KEY ) >= 32 ) {
			return AUDIT_LOG_KEY;
		}
		return hash_hmac( 'sha256', 'tamper-evident-audit-log', wp_salt( 'auth' ) . wp_salt( 'secure_auth' ) );
	}

	/**
	 * The store.
	 */
	public static function store(): Store {
		if ( null === self::$store ) {
			global $wpdb;
			$mode        = defined( 'TAL_EVALUATION' ) ? (string) get_option( 'tal_append_mode', 'locked' ) : 'locked';
			self::$store = new Store( $wpdb, new Chain( self::key() ), $mode );
		}
		return self::$store;
	}

	/**
	 * Record an event.
	 *
	 * @param string               $event       Event name, e.g. "login_failed".
	 * @param string               $severity    info | notice | warning | critical.
	 * @param array<string, mixed> $details     Extra facts.
	 * @param string               $object_type What the event is about.
	 * @param string               $object_id   Its id.
	 * @param \WP_User|null        $user        Acting user (defaults to the current user).
	 */
	public static function log( string $event, string $severity, array $details = array(), string $object_type = '', string $object_id = '', ?\WP_User $user = null ): int {
		$user  = $user ?? wp_get_current_user();
		$ip    = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '';
		$id    = self::store()->append(
			array(
				'created_at'  => gmdate( 'Y-m-d H:i:s' ) . sprintf( '.%06d', (int) ( fmod( microtime( true ), 1 ) * 1e6 ) ),
				'event'       => $event,
				'severity'    => $severity,
				'user_id'     => $user->ID,
				'user_login'  => (string) $user->user_login,
				'ip'          => filter_var( $ip, FILTER_VALIDATE_IP ) ? $ip : '',
				'object_type' => $object_type,
				'object_id'   => substr( $object_id, 0, 191 ),
				'details'     => $details,
			)
		);
		$every = (int) apply_filters( 'tal_anchor_every', 100 );
		if ( $id > 0 && $every > 0 && 0 === $id % $every ) {
			Anchors::create();
		}
		return $id;
	}

	/**
	 * Hook into WordPress.
	 */
	public static function register(): void {
		add_action(
			'wp_login',
			static function ( string $login, \WP_User $user ): void {
				self::log( 'login', 'info', array(), 'user', (string) $user->ID, $user );
			},
			10,
			2
		);
		add_action(
			'wp_login_failed',
			static function ( string $username ): void {
				self::log( 'login_failed', 'warning', array( 'username' => substr( $username, 0, 60 ) ), 'user', '', new \WP_User( 0 ) );
			}
		);
		add_action(
			'after_password_reset',
			static function ( \WP_User $user ): void {
				self::log( 'password_reset', 'notice', array(), 'user', (string) $user->ID, $user );
			}
		);
		add_action(
			'retrieve_password',
			static function ( string $login ): void {
				self::log( 'password_reset_requested', 'info', array( 'username' => substr( $login, 0, 60 ) ), 'user' );
			}
		);
		add_action(
			'set_user_role',
			static function ( int $user_id, string $role, array $old_roles ): void {
				$severity = 'administrator' === $role ? 'critical' : 'notice';
				self::log(
					'role_changed',
					$severity,
					array(
						'from' => array_values( $old_roles ),
						'to'   => $role,
					),
					'user',
					(string) $user_id
				);
			},
			10,
			3
		);
		add_action(
			'user_register',
			static function ( int $user_id ): void {
				self::log( 'user_created', 'notice', array( 'roles' => get_userdata( $user_id ) ? get_userdata( $user_id )->roles : array() ), 'user', (string) $user_id );
			}
		);
		add_action(
			'delete_user',
			static function ( int $user_id ): void {
				self::log( 'user_deleted', 'warning', array(), 'user', (string) $user_id );
			}
		);
		add_action(
			'activated_plugin',
			static function ( string $plugin ): void {
				self::log( 'plugin_activated', 'notice', array(), 'plugin', $plugin );
			}
		);
		add_action(
			'deactivated_plugin',
			static function ( string $plugin ): void {
				self::log( 'plugin_deactivated', 'notice', array(), 'plugin', $plugin );
			}
		);
		add_action(
			'deleted_plugin',
			static function ( string $plugin, bool $ok ): void {
				self::log( 'plugin_deleted', 'warning', array( 'ok' => $ok ), 'plugin', $plugin );
			},
			10,
			2
		);
		add_action(
			'switch_theme',
			static function ( string $name ): void {
				self::log( 'theme_switched', 'notice', array(), 'theme', $name );
			}
		);
		add_action(
			'upgrader_process_complete',
			static function ( $upgrader, array $extra ): void {
				$what = array_merge( (array) ( $extra['plugins'] ?? array() ), (array) ( $extra['themes'] ?? array() ) );
				if ( ! $what && is_object( $upgrader ) && isset( $upgrader->result['destination_name'] ) ) {
					$what = array( (string) $upgrader->result['destination_name'] ); // New installs name the folder here.
				}
				self::log( (string) ( $extra['action'] ?? 'update' ) . '_' . (string) ( $extra['type'] ?? 'unknown' ), 'notice', array( 'items' => $what ), (string) ( $extra['type'] ?? '' ) );
			},
			10,
			2
		);
		add_action(
			'updated_option',
			static function ( string $option, $old_value, $value ): void {
				if ( in_array( $option, self::WATCHED_OPTIONS, true ) ) {
					self::log(
						'option_changed',
						'critical',
						array(
							'from' => $old_value,
							'to'   => $value,
						),
						'option',
						$option
					);
				}
			},
			10,
			3
		);
		add_action(
			'wp_create_application_password',
			static function ( int $user_id, array $item ): void {
				self::log( 'application_password_created', 'warning', array( 'name' => $item['name'] ?? '' ), 'user', (string) $user_id );
			},
			10,
			2
		);
		add_action( 'tal_daily', array( self::class, 'daily' ) );
	}

	/**
	 * Daily: anchor the chain and apply retention.
	 */
	public static function daily(): void {
		Anchors::create();
		$days = (int) get_option( 'tal_retention_days', 365 );
		if ( $days > 0 ) {
			self::store()->prune( gmdate( 'Y-m-d H:i:s', time() - $days * DAY_IN_SECONDS ) );
		}
	}

	/**
	 * Verify the stored chain.
	 *
	 * @param list<array{id: int, hash: string}>|null $anchors External anchors; null uses the local copies.
	 * @return array{ok: bool, checked: int, problems: list<string>}
	 */
	public static function verify( ?array $anchors = null ): array {
		$store = self::store();
		$g     = $store->genesis();
		return ( new Chain( self::key() ) )->verify( $store->rows( $g['id'] ), $g['hash'], $anchors ?? Anchors::local() );
	}
}
