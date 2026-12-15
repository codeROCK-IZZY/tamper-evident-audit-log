<?php
/**
 * Evaluation: tampering attacks against four designs.
 *
 * The attacker can read and write the database and knows the plugin's code, but cannot read wp-config.php
 * (where the HMAC key lives) or the external anchor copies. "Rewrite" attacks recompute every hash after
 * the change with the algorithm the attacker can run: plain SHA-256.
 *
 *   php eval/run.php [--gate]
 *
 * Concurrency (chain forks under simultaneous writes) needs MySQL: tests/integration/run.sh writes
 * eval/reports/concurrency.json, which this report includes when present.
 *
 * @package AuditLog
 */

declare(strict_types=1);

require dirname( __DIR__ ) . '/src/Chain.php';

use AuditLog\Chain;

const KEY = 'evaluation-key-0123456789abcdef0123456789abcdef';

/**
 * Synthetic events.
 *
 * @return list<array<string, mixed>>
 */
function events( int $n ): array {
	mt_srand( 7 );
	$kinds = array( 'login', 'login_failed', 'role_changed', 'plugin_activated', 'option_changed', 'user_created' );
	$out   = array();
	for ( $i = 1; $i <= $n; $i++ ) {
		$k     = $kinds[ mt_rand( 0, count( $kinds ) - 1 ) ];
		$out[] = array(
			'id'          => $i,
			'created_at'  => gmdate( 'Y-m-d H:i:s', 1767225600 + $i * 600 ) . '.000000',
			'event'       => $k,
			'severity'    => 'role_changed' === $k ? 'critical' : 'info',
			'user_id'     => mt_rand( 1, 5 ),
			'user_login'  => 'user' . mt_rand( 1, 5 ),
			'ip'          => '203.0.113.' . mt_rand( 1, 50 ),
			'object_type' => 'user',
			'object_id'   => (string) mt_rand( 1, 30 ),
			'details'     => json_encode( 'role_changed' === $k ? array( 'from' => array( 'subscriber' ), 'to' => 'administrator' ) : array( 'n' => $i ) ),
		);
	}
	return $out;
}

/**
 * Link entries with a chain.
 *
 * @param list<array<string, mixed>> $rows  Entries.
 * @param Chain                      $chain Chain.
 * @return list<array<string, mixed>>
 */
function link_rows( array $rows, Chain $chain, string $prev = Chain::GENESIS ): array {
	foreach ( $rows as $i => $r ) {
		$r['prev_hash'] = $prev;
		$r['hash']      = $chain->hash( $prev, $r );
		$prev           = $r['hash'];
		$rows[ $i ]     = $r;
	}
	return $rows;
}

/**
 * What the attacker can do to the stored rows. Each returns the tampered rows.
 *
 * @return array<string, callable(list<array<string, mixed>>, Chain): list<array<string, mixed>>>
 */
function attacks(): array {
	$attacker = new Chain( '', 'sha256' ); // The only hash the attacker can compute.
	$rewrite  = static fn( array $rows ) => link_rows( array_values( $rows ), $attacker );
	$find     = static function ( array $rows, string $event, int $nth = 0 ): int {
		foreach ( $rows as $i => $r ) {
			if ( $r['event'] === $event && 0 === $nth-- ) {
				return $i;
			}
		}
		return 0;
	};
	return array(
		'edit one entry (hide an admin promotion)'           => static function ( array $rows ) use ( $find ) {
			$rows[ $find( $rows, 'role_changed', 3 ) ]['details'] = json_encode( array( 'from' => array( 'subscriber' ), 'to' => 'subscriber' ) );
			return $rows;
		},
		'edit one entry and rewrite the chain after it'     => static function ( array $rows ) use ( $find, $rewrite ) {
			$rows[ $find( $rows, 'role_changed', 3 ) ]['details'] = json_encode( array( 'from' => array( 'subscriber' ), 'to' => 'subscriber' ) );
			return $rewrite( $rows );
		},
		'delete one entry'                                   => static function ( array $rows ) {
			unset( $rows[300] );
			return array_values( $rows );
		},
		'delete one entry and rewrite the chain'             => static function ( array $rows ) use ( $rewrite ) {
			unset( $rows[300] );
			foreach ( $rows as $i => $r ) {
				if ( $i > 300 ) {
					$rows[ $i ]['id'] = (int) $r['id'] - 1; // renumber to hide the gap
				}
			}
			return $rewrite( $rows );
		},
		'delete every failed login from one IP and rewrite'  => static function ( array $rows ) use ( $rewrite ) {
			$rows = array_values( array_filter( $rows, static fn( $r ) => ! ( 'login_failed' === $r['event'] && '203.0.113.7' === $r['ip'] ) ) );
			foreach ( $rows as $i => $r ) {
				$rows[ $i ]['id'] = $i + 1;
			}
			return $rewrite( $rows );
		},
		'insert a forged entry'                              => static function ( array $rows ) {
			$fake = array_merge( $rows[199], array( 'event' => 'login', 'ip' => '198.51.100.9', 'hash' => str_repeat( 'a', 64 ) ) );
			array_splice( $rows, 200, 0, array( $fake ) );
			return $rows;
		},
		'insert a forged entry and rewrite the chain'        => static function ( array $rows ) use ( $rewrite ) {
			$fake = array_merge( $rows[199], array( 'event' => 'login', 'ip' => '198.51.100.9' ) );
			array_splice( $rows, 200, 0, array( $fake ) );
			foreach ( $rows as $i => $r ) {
				$rows[ $i ]['id'] = $i + 1;
			}
			return $rewrite( $rows );
		},
		'swap two entries'                                   => static function ( array $rows ) {
			[ $rows[100], $rows[101] ] = array( $rows[101], $rows[100] );
			return $rows;
		},
		'backdate an entry and rewrite the chain'            => static function ( array $rows ) use ( $rewrite ) {
			$rows[250]['created_at'] = gmdate( 'Y-m-d H:i:s', 1767225600 ) . '.000000';
			return $rewrite( $rows );
		},
		'delete the newest 5 entries'                        => static function ( array $rows ) {
			return array_slice( $rows, 0, -5 );
		},
		'replace the whole log with a consistent forgery'    => static function ( array $rows ) use ( $rewrite ) {
			foreach ( $rows as $i => $r ) {
				if ( 'role_changed' === $r['event'] ) {
					$rows[ $i ]['details'] = json_encode( array( 'note' => 'nothing to see' ) );
				}
			}
			return $rewrite( $rows );
		},
	);
}

$n       = 500;
$base    = events( $n );
$designs = array(
	'no chain (a plain log table)'           => null,
	'SHA-256 hash chain (no key)'            => new Chain( '', 'sha256' ),
	'HMAC chain (key in wp-config.php)'      => new Chain( KEY ),
	'HMAC chain + external anchors'          => new Chain( KEY ),
);
$results = array();
foreach ( $designs as $design => $chain ) {
	$stored  = $chain ? link_rows( $base, $chain ) : $base;
	$anchors = array();
	if ( str_contains( $design, 'anchors' ) ) {
		foreach ( array( 100, 200, 300, 400, 500 ) as $id ) {
			$anchors[] = array(
				'id'   => $id,
				'hash' => $stored[ $id - 1 ]['hash'],
			);
		}
	}
	foreach ( attacks() as $name => $attack ) {
		$tampered = $attack( $stored, $chain ?? new Chain( '', 'sha256' ) );
		if ( null === $chain ) {
			$detected = false; // Nothing to check against.
		} else {
			$detected = ! $chain->verify( $tampered, Chain::GENESIS, $anchors )['ok'];
		}
		$results[ $design ][ $name ] = $detected;
	}
	$results[ $design ]['_clean_passes'] = null === $chain || $chain->verify( $stored, Chain::GENESIS, $anchors )['ok'];
}

$conc_file = __DIR__ . '/reports/concurrency.json';
$conc      = is_readable( $conc_file ) ? json_decode( (string) file_get_contents( $conc_file ), true ) : null;

$names = array_keys( attacks() );
$lines = array(
	'# Evaluation report',
	'',
	"Generated by `php eval/run.php`. {$n} synthetic audit entries. The attacker can read and write the database and knows the code, but cannot read wp-config.php (the HMAC key) or the external anchor copies. \"Rewrite\" attacks recompute every hash after the change with plain SHA-256, the only hash the attacker can compute.",
	'',
	'## Tampering detected',
	'',
	'| attack | ' . implode( ' | ', array_keys( $designs ) ) . ' |',
	'|---|' . str_repeat( '---|', count( $designs ) ),
);
foreach ( $names as $a ) {
	$cells = array();
	foreach ( array_keys( $designs ) as $d ) {
		$cells[] = $results[ $d ][ $a ] ? 'detected' : '**missed**';
	}
	$lines[] = "| {$a} | " . implode( ' | ', $cells ) . ' |';
}
$tot = array();
foreach ( array_keys( $designs ) as $d ) {
	$tot[] = count( array_filter( array_intersect_key( $results[ $d ], array_flip( $names ) ) ) ) . ' / ' . count( $names );
}
$lines[] = '| **total detected** | **' . implode( '** | **', $tot ) . '** |';
$lines[] = '';
$lines[] = 'Every design verifies the untampered log without a false alarm: ' . ( array_product( array_map( static fn( $d ) => (int) $results[ $d ]['_clean_passes'], array_keys( $designs ) ) ) ? 'yes' : 'NO' ) . '.';
$lines[] = '';
$lines[] = '## Concurrent writes (WordPress + MariaDB)';
$lines[] = '';
if ( is_array( $conc ) ) {
	$lines[] = "{$conc['requests']} failed logins sent at the same moment through wp-login.php on WordPress {$conc['wp']}.";
	$lines[] = '';
	$lines[] = '| append method | entries written | chain problems found by verify |';
	$lines[] = '|---|---|---|';
	foreach ( $conc['modes'] as $mode => $r ) {
		$label   = 'locked' === $mode ? 'this plugin (MySQL named lock)' : 'naive (read last hash, insert, then hash)';
		$lines[] = "| {$label} | {$r['entries']} | **{$r['problems']}** |";
	}
} else {
	$lines[] = 'Not measured in this run: `bash tests/integration/run.sh` (Docker) produces it.';
}
$report = implode( "\n", $lines ) . "\n";
if ( ! is_dir( __DIR__ . '/reports' ) ) {
	mkdir( __DIR__ . '/reports', 0777, true );
}
file_put_contents( __DIR__ . '/reports/evaluation.md', $report );
echo $report; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped

if ( in_array( '--gate', $argv, true ) ) {
	$fail = array();
	foreach ( $names as $a ) {
		if ( ! $results['HMAC chain + external anchors'][ $a ] ) {
			$fail[] = "anchored HMAC chain missed: {$a}";
		}
	}
	foreach ( array_keys( $designs ) as $d ) {
		if ( ! $results[ $d ]['_clean_passes'] ) {
			$fail[] = "{$d} flags an untampered log";
		}
	}
	if ( is_array( $conc ) && $conc['modes']['locked']['problems'] > 0 ) {
		$fail[] = 'the locked append forked the chain';
	}
	if ( $fail ) {
		fwrite( STDERR, "GATE FAILED:\n- " . implode( "\n- ", $fail ) . "\n" );
		exit( 1 );
	}
	echo "Gate passed.\n";
}
