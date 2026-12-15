<?php
/**
 * The hash chain.
 *
 * @package AuditLog
 */

declare(strict_types=1);

namespace AuditLog;

/**
 * Links every audit entry to the one before it with an HMAC, so that changing, deleting, inserting or
 * reordering entries breaks the chain.
 *
 * Each hash is HMAC-SHA256(key, previous hash . "\n" . canonical(entry)).
 *
 * The key lives in wp-config.php (a constant, or derived from the salts), not in the database, so someone
 * who can write to the database cannot compute valid hashes for forged entries. Removing entries from the
 * end leaves a valid shorter chain; external anchors (signed checkpoints kept elsewhere) catch that.
 *
 * Pure PHP with no WordPress dependency: the plugin, the tests and the evaluation share it.
 */
final class Chain {

	public const GENESIS = '0000000000000000000000000000000000000000000000000000000000000000';

	/**
	 * Fields that are hashed, in this order.
	 */
	public const FIELDS = array( 'id', 'created_at', 'event', 'severity', 'user_id', 'user_login', 'ip', 'object_type', 'object_id', 'details' );

	/**
	 * Constructor.
	 *
	 * @param string $key  Secret key. Empty with $mode 'sha256' only (the weaker baseline for the evaluation).
	 * @param string $mode 'hmac' (default) or 'sha256' (an unkeyed chain, for comparison).
	 * @throws \InvalidArgumentException If the key is too short for HMAC mode.
	 */
	public function __construct( private string $key, private string $mode = 'hmac' ) {
		if ( 'hmac' === $mode && strlen( $key ) < 32 ) {
			throw new \InvalidArgumentException( 'The audit key must be at least 32 bytes.' );
		}
	}

	/**
	 * Stable serialisation of an entry: fixed field order, sorted detail keys, no whitespace variation.
	 *
	 * @param array<string, mixed> $entry Entry.
	 */
	public static function canonical( array $entry ): string {
		$details = $entry['details'] ?? array();
		if ( is_string( $details ) ) {
			$decoded = json_decode( $details, true );
			$details = is_array( $decoded ) ? $decoded : array( '_raw' => $details );
		}
		$details = self::sort_keys( (array) $details );
		$values  = array();
		foreach ( self::FIELDS as $f ) {
			$v = $entry[ $f ] ?? null;
			if ( 'details' === $f ) {
				$values[] = $details;
			} elseif ( 'id' === $f || 'user_id' === $f ) {
				$values[] = (int) $v; // Database drivers return numbers as strings: keep the type stable.
			} else {
				$values[] = null === $v ? null : (string) $v;
			}
		}
		// phpcs:ignore WordPress.WP.AlternativeFunctions.json_encode_json_encode -- runs without WordPress (tests, offline verification).
		return (string) json_encode( $values, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR );
	}

	/**
	 * Recursively sort array keys.
	 *
	 * @param array<mixed> $a Array.
	 * @return array<mixed>
	 */
	private static function sort_keys( array $a ): array {
		ksort( $a );
		foreach ( $a as $k => $v ) {
			if ( is_array( $v ) ) {
				$a[ $k ] = self::sort_keys( $v );
			}
		}
		return $a;
	}

	/**
	 * Hash of an entry given the previous hash.
	 *
	 * @param string               $prev  Previous hash.
	 * @param array<string, mixed> $entry Entry.
	 */
	public function hash( string $prev, array $entry ): string {
		$data = $prev . "\n" . self::canonical( $entry );
		return 'hmac' === $this->mode ? hash_hmac( 'sha256', $data, $this->key ) : hash( 'sha256', $data );
	}

	/**
	 * Check a run of entries ordered by id.
	 *
	 * @param list<array<string, mixed>>         $rows    Entries with prev_hash and hash.
	 * @param string                             $genesis Expected prev_hash of the first entry.
	 * @param list<array{id: int, hash: string}> $anchors Checkpoints kept outside the database.
	 * @return array{ok: bool, checked: int, problems: list<string>}
	 */
	public function verify( array $rows, string $genesis = self::GENESIS, array $anchors = array() ): array {
		$problems = array();
		$prev     = $genesis;
		$last_id  = null;
		$by_id    = array();
		foreach ( $rows as $row ) {
			$id = (int) $row['id'];
			if ( null !== $last_id && $id <= $last_id ) {
				$problems[] = "entry {$id} is out of order";
			}
			if ( ! hash_equals( $prev, (string) $row['prev_hash'] ) ) {
				$problems[] = "entry {$id} does not follow the entry before it (missing, inserted or reordered entries)";
			}
			if ( ! hash_equals( $this->hash( (string) $row['prev_hash'], $row ), (string) $row['hash'] ) ) {
				$problems[] = "entry {$id} was changed after it was written";
			}
			$prev         = (string) $row['hash'];
			$last_id      = $id;
			$by_id[ $id ] = (string) $row['hash'];
		}
		foreach ( $anchors as $a ) {
			if ( ! isset( $by_id[ $a['id'] ] ) ) {
				if ( null === $last_id || $a['id'] > $last_id ) {
					$problems[] = "entries up to {$a['id']} were anchored but the log now ends at " . ( $last_id ?? 'nothing' ) . ' (entries removed from the end)';
				} else {
					$problems[] = "anchored entry {$a['id']} is missing";
				}
			} elseif ( ! hash_equals( $a['hash'], $by_id[ $a['id'] ] ) ) {
				$problems[] = "anchored entry {$a['id']} no longer matches its anchor (the chain was rewritten)";
			}
		}
		return array(
			'ok'       => array() === $problems,
			'checked'  => count( $rows ),
			'problems' => array_values( array_unique( $problems ) ),
		);
	}
}
