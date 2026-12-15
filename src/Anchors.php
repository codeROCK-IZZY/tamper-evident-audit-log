<?php
/**
 * Checkpoints of the chain, sent outside the database.
 *
 * @package AuditLog
 */

declare(strict_types=1);

namespace AuditLog;

/**
 * An anchor records "entry N had hash H". Removing entries from the end of the log leaves a valid shorter
 * chain, so only a copy of a recent anchor kept somewhere the attacker cannot reach reveals it. Anchors are
 * posted to a webhook (for example a log service or a serverless function writing to write-once storage)
 * and kept in an option for convenience. The option copy is in the same database as the log, so it
 * protects against nothing on its own; verification can be given the external copies instead.
 */
final class Anchors {

	/**
	 * Create an anchor for the latest entry and send it out.
	 *
	 * @return array{id: int, hash: string, at: string}|null
	 */
	public static function create(): ?array {
		$latest = Plugin::store()->latest( 1 );
		if ( ! $latest ) {
			return null;
		}
		$anchor = array(
			'id'   => (int) $latest[0]['id'],
			'hash' => (string) $latest[0]['hash'],
			'at'   => gmdate( 'c' ),
		);
		$list   = self::local();
		$list[] = $anchor;
		update_option( 'tal_anchors', array_slice( $list, -500 ), false );
		$url = (string) get_option( 'tal_anchor_webhook', '' );
		if ( '' !== $url && wp_http_validate_url( $url ) ) {
			wp_remote_post(
				$url,
				array(
					'timeout'  => 5,
					'blocking' => false,
					'headers'  => array( 'Content-Type' => 'application/json' ),
					'body'     => (string) wp_json_encode( array_merge( $anchor, array( 'site' => home_url( '/' ) ) ) ),
				)
			);
		}
		return $anchor;
	}

	/**
	 * Anchors kept in the database.
	 *
	 * @return list<array{id: int, hash: string}>
	 */
	public static function local(): array {
		$list = get_option( 'tal_anchors', array() );
		if ( ! is_array( $list ) ) {
			return array();
		}
		$out = array();
		foreach ( $list as $a ) {
			if ( is_array( $a ) && isset( $a['id'], $a['hash'] ) ) {
				$out[] = array(
					'id'   => (int) $a['id'],
					'hash' => (string) $a['hash'],
				);
			}
		}
		return $out;
	}
}
