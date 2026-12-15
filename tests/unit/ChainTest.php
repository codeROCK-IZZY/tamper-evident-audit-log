<?php
/**
 * Hash chain.
 *
 * @package AuditLog
 */

declare(strict_types=1);

namespace AuditLog\Tests;

use AuditLog\Chain;
use InvalidArgumentException;
use PHPUnit\Framework\TestCase;

final class ChainTest extends TestCase {

	private const KEY = 'TEST-ONLY-NOT-A-SECRET-TEST-ONLY-NOT-A-SECRET';

	/**
	 * @return list<array<string, mixed>>
	 */
	private function log( Chain $c, int $n = 5 ): array {
		$prev = Chain::GENESIS;
		$rows = array();
		for ( $i = 1; $i <= $n; $i++ ) {
			$r              = array(
				'id'          => $i,
				'created_at'  => "2026-01-01 00:00:0{$i}.000000",
				'event'       => 'login',
				'severity'    => 'info',
				'user_id'     => 1,
				'user_login'  => 'admin',
				'ip'          => '203.0.113.1',
				'object_type' => 'user',
				'object_id'   => '1',
				'details'     => '{"b":2,"a":1}',
			);
			$r['prev_hash'] = $prev;
			$r['hash']      = $c->hash( $prev, $r );
			$prev           = $r['hash'];
			$rows[]         = $r;
		}
		return $rows;
	}

	public function test_untouched_log_verifies(): void {
		$c = new Chain( self::KEY );
		$this->assertSame( array( 'ok' => true, 'checked' => 5, 'problems' => array() ), $c->verify( $this->log( $c ) ) );
	}

	public function test_canonical_form_ignores_detail_key_order_and_database_types(): void {
		$a = array( 'id' => 1, 'user_id' => 2, 'details' => '{"b":2,"a":1}' );
		$b = array( 'id' => '1', 'user_id' => '2', 'details' => array( 'a' => 1, 'b' => 2 ) );
		$this->assertSame( Chain::canonical( $a ), Chain::canonical( $b ) );
	}

	public function test_edit_is_detected_and_located(): void {
		$c          = new Chain( self::KEY );
		$rows       = $this->log( $c );
		$rows[2]['ip'] = '198.51.100.1';
		$r          = $c->verify( $rows );
		$this->assertFalse( $r['ok'] );
		$this->assertStringContainsString( 'entry 3 was changed', $r['problems'][0] );
	}

	public function test_deletion_and_reordering_are_detected(): void {
		$c    = new Chain( self::KEY );
		$rows = $this->log( $c );
		$del  = $rows;
		unset( $del[2] );
		$this->assertFalse( $c->verify( array_values( $del ) )['ok'] );
		$swap = $rows;
		[ $swap[1], $swap[2] ] = array( $swap[2], $swap[1] );
		$this->assertFalse( $c->verify( $swap )['ok'] );
	}

	public function test_hmac_cannot_be_recomputed_without_the_key(): void {
		$c        = new Chain( self::KEY );
		$attacker = new Chain( 'ANOTHER-TEST-KEY-NOT-A-SECRET-ANOTHER-TEST', 'hmac' );
		$rows     = $this->log( $attacker );
		$this->assertFalse( $c->verify( $rows )['ok'] );
	}

	public function test_tail_truncation_needs_an_anchor(): void {
		$c       = new Chain( self::KEY );
		$rows    = $this->log( $c );
		$anchors = array( array( 'id' => 5, 'hash' => $rows[4]['hash'] ) );
		$short   = array_slice( $rows, 0, 3 );
		$this->assertTrue( $c->verify( $short )['ok'], 'without an anchor a shorter chain is still valid' );
		$r = $c->verify( $short, Chain::GENESIS, $anchors );
		$this->assertFalse( $r['ok'] );
		$this->assertStringContainsString( 'removed from the end', $r['problems'][0] );
	}

	public function test_verification_can_start_after_pruning(): void {
		$c    = new Chain( self::KEY );
		$rows = $this->log( $c );
		$this->assertTrue( $c->verify( array_slice( $rows, 2 ), $rows[1]['hash'] )['ok'] );
	}

	public function test_short_keys_are_refused(): void {
		$this->expectException( InvalidArgumentException::class );
		new Chain( 'short' );
	}
}
