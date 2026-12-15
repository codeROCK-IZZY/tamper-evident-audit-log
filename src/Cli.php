<?php
/**
 * WP-CLI commands.
 *
 * @package AuditLog
 */

declare(strict_types=1);

namespace AuditLog;

/**
 * Verify, anchor and export the audit log from the command line.
 */
final class Cli {

	/**
	 * Verify the chain. Exits non-zero if it is broken.
	 *
	 * ## OPTIONS
	 *
	 * [--anchors=<file>]
	 * : JSON list of anchors kept outside this site ([{"id": 100, "hash": "..."}]). Without it the local
	 * copies are used, which cannot reveal entries deleted from the end.
	 *
	 * @param string[]              $args       Positional arguments.
	 * @param array<string, string> $assoc_args Options.
	 */
	public function verify( array $args, array $assoc_args ): void {
		$anchors = null;
		if ( isset( $assoc_args['anchors'] ) ) {
			$raw     = file_get_contents( $assoc_args['anchors'] ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
			$anchors = json_decode( false === $raw ? '[]' : $raw, true );
			if ( ! is_array( $anchors ) ) {
				\WP_CLI::error( 'The anchors file is not a JSON list.' );
			}
		}
		$r = Plugin::verify( $anchors );
		foreach ( $r['problems'] as $p ) {
			\WP_CLI::warning( $p );
		}
		if ( $r['ok'] ) {
			\WP_CLI::success( "Chain intact: {$r['checked']} entries." );
		} else {
			\WP_CLI::error( "Chain broken ({$r['checked']} entries checked)." );
		}
	}

	/**
	 * Create an anchor now and print it.
	 */
	public function anchor(): void {
		\WP_CLI::line( (string) wp_json_encode( Anchors::create() ) );
	}

	/**
	 * Print the log as JSON lines (with hashes) for offline verification or a SIEM.
	 */
	public function export(): void {
		foreach ( Plugin::store()->rows() as $r ) {
			\WP_CLI::line( (string) wp_json_encode( $r ) );
		}
	}
}
