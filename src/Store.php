<?php
/**
 * Database storage for the audit log.
 *
 * @package AuditLog
 */

declare(strict_types=1);

namespace AuditLog;

/**
 * Appends entries to the chain and reads them back.
 *
 * Appending reads the last entry, computes the next hash and inserts the new entry. Two requests doing that
 * at the same time would both link to the same predecessor and fork the chain, so appends are serialised
 * with a MySQL named lock (GET_LOCK). The 'naive' mode (no lock, insert then hash) exists only for the
 * evaluation and can be selected only when TAL_EVALUATION is defined.
 */
final class Store {

	private const LOCK = 'tamper_evident_audit_log';

	/**
	 * Column formats, always passed explicitly: without them wpdb looks names up in its global
	 * field_types map, where core declares object_id as an integer, and "admin_email" would be stored as 0.
	 */
	private const FORMATS = array(
		'id'          => '%d',
		'created_at'  => '%s',
		'event'       => '%s',
		'severity'    => '%s',
		'user_id'     => '%d',
		'user_login'  => '%s',
		'ip'          => '%s',
		'object_type' => '%s',
		'object_id'   => '%s',
		'details'     => '%s',
		'prev_hash'   => '%s',
		'hash'        => '%s',
	);

	/**
	 * Formats for a row, in the row's key order.
	 *
	 * @param array<string, mixed> $row Row.
	 * @return list<string>
	 */
	private static function formats( array $row ): array {
		return array_map( static fn( string $k ): string => self::FORMATS[ $k ] ?? '%s', array_keys( $row ) );
	}

	/**
	 * Constructor.
	 *
	 * @param \wpdb  $db    Database.
	 * @param Chain  $chain Chain.
	 * @param string $mode  'locked' or 'naive'.
	 */
	public function __construct( private \wpdb $db, private Chain $chain, private string $mode = 'locked' ) {
		if ( 'naive' === $mode && ! defined( 'TAL_EVALUATION' ) ) {
			$this->mode = 'locked';
		}
	}

	/**
	 * Table name.
	 */
	public function table(): string {
		return $this->db->prefix . 'audit_log';
	}

	/**
	 * Create or upgrade the table.
	 */
	public function install(): void {
		require_once ABSPATH . 'wp-admin/includes/upgrade.php';
		$charset = $this->db->get_charset_collate();
		dbDelta(
			"CREATE TABLE {$this->table()} (
				id bigint unsigned NOT NULL AUTO_INCREMENT,
				created_at varchar(32) NOT NULL,
				event varchar(64) NOT NULL,
				severity varchar(16) NOT NULL,
				user_id bigint unsigned NOT NULL DEFAULT 0,
				user_login varchar(60) NOT NULL DEFAULT '',
				ip varchar(45) NOT NULL DEFAULT '',
				object_type varchar(32) NOT NULL DEFAULT '',
				object_id varchar(191) NOT NULL DEFAULT '',
				details longtext NOT NULL,
				prev_hash char(64) NOT NULL,
				hash char(64) NOT NULL,
				PRIMARY KEY  (id),
				KEY event (event),
				KEY created_at (created_at)
			) $charset;"
		);
	}

	/**
	 * Append one entry. Returns its id, or 0 if it could not be written.
	 *
	 * @param array<string, mixed> $entry Entry without id, prev_hash and hash.
	 */
	public function append( array $entry ): int {
		$entry['details'] = (string) wp_json_encode( $entry['details'] ?? array() );
		if ( 'naive' === $this->mode ) {
			return $this->append_naive( $entry );
		}
		$got = $this->db->get_var( $this->db->prepare( 'SELECT GET_LOCK(%s, %d)', self::LOCK, 5 ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		if ( '1' !== (string) $got ) {
			return 0; // Could not serialise: better to drop one entry than to fork the chain.
		}
		try {
			$sql              = $this->db->prepare( 'SELECT id, hash FROM %i ORDER BY id DESC LIMIT 1', $this->table() );
			$last             = null === $sql ? null : $this->db->get_row( $sql, ARRAY_A ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.NotPrepared -- prepared above.
			$prev             = is_array( $last ) ? (string) $last['hash'] : $this->genesis()['hash'];
			$id               = is_array( $last ) ? (int) $last['id'] + 1 : $this->genesis()['id'] + 1;
			$row              = array_merge( $entry, array( 'id' => $id ) );
			$row['prev_hash'] = $prev;
			$row['hash']      = $this->chain->hash( $prev, $row );
			$ok               = $this->db->insert( $this->table(), $row, self::formats( $row ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
			return $ok ? $id : 0;
		} finally {
			$this->db->query( (string) $this->db->prepare( 'SELECT RELEASE_LOCK(%s)', self::LOCK ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.NotPrepared
		}
	}

	/**
	 * The race-prone approach (evaluation only): read the last hash, insert, then fill in the hash.
	 *
	 * @param array<string, mixed> $entry Entry.
	 */
	private function append_naive( array $entry ): int {
		$sql  = $this->db->prepare( 'SELECT hash FROM %i ORDER BY id DESC LIMIT 1', $this->table() );
		$prev = null === $sql ? null : $this->db->get_var( $sql ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.NotPrepared
		$prev = null === $prev ? $this->genesis()['hash'] : (string) $prev;
		$data = array_merge(
			$entry,
			array(
				'prev_hash' => $prev,
				'hash'      => '',
			)
		);
		$ok   = $this->db->insert( $this->table(), $data, self::formats( $data ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		if ( ! $ok ) {
			return 0;
		}
		$id  = (int) $this->db->insert_id;
		$row = array_merge( $entry, array( 'id' => $id ) );
		$this->db->update( $this->table(), array( 'hash' => $this->chain->hash( $prev, $row ) ), array( 'id' => $id ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		return $id;
	}

	/**
	 * Entries in id order.
	 *
	 * @param int $after_id Only entries after this id.
	 * @param int $limit    Maximum number.
	 * @return list<array<string, mixed>>
	 */
	public function rows( int $after_id = 0, int $limit = 1000000 ): array {
		$sql  = $this->db->prepare( 'SELECT * FROM %i WHERE id > %d ORDER BY id ASC LIMIT %d', $this->table(), $after_id, $limit );
		$rows = null === $sql ? null : $this->db->get_results( $sql, ARRAY_A ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.NotPrepared
		return is_array( $rows ) ? $rows : array();
	}

	/**
	 * Latest entries, newest first, optionally for one event type.
	 *
	 * @param int    $limit Maximum number.
	 * @param string $event Event filter.
	 * @return list<array<string, mixed>>
	 */
	public function latest( int $limit = 200, string $event = '' ): array {
		$sql  = '' === $event
			? $this->db->prepare( 'SELECT * FROM %i ORDER BY id DESC LIMIT %d', $this->table(), $limit )
			: $this->db->prepare( 'SELECT * FROM %i WHERE event = %s ORDER BY id DESC LIMIT %d', $this->table(), $event, $limit );
		$rows = null === $sql ? null : $this->db->get_results( $sql, ARRAY_A ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.NotPrepared
		return is_array( $rows ) ? $rows : array();
	}

	/**
	 * Where the stored chain starts: the genesis, or the last entry removed by retention.
	 *
	 * @return array{id: int, hash: string}
	 */
	public function genesis(): array {
		$g = get_option( 'tal_genesis' );
		return is_array( $g ) && isset( $g['id'], $g['hash'] ) ? array(
			'id'   => (int) $g['id'],
			'hash' => (string) $g['hash'],
		) : array(
			'id'   => 0,
			'hash' => Chain::GENESIS,
		);
	}

	/**
	 * Delete entries older than the cutoff, keeping the chain verifiable from the new first entry.
	 *
	 * @param string $cutoff UTC timestamp (Y-m-d H:i:s).
	 * @return int Entries removed.
	 */
	public function prune( string $cutoff ): int {
		$sql  = $this->db->prepare( 'SELECT id, hash FROM %i WHERE created_at < %s ORDER BY id DESC LIMIT 1', $this->table(), $cutoff );
		$last = null === $sql ? null : $this->db->get_row( $sql, ARRAY_A ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.NotPrepared
		if ( ! is_array( $last ) ) {
			return 0;
		}
		update_option(
			'tal_genesis',
			array(
				'id'   => (int) $last['id'],
				'hash' => (string) $last['hash'],
			),
			false
		);
		$del = $this->db->prepare( 'DELETE FROM %i WHERE id <= %d', $this->table(), (int) $last['id'] );
		return null === $del ? 0 : (int) $this->db->query( $del ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.NotPrepared
	}
}
