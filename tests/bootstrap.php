<?php
/**
 * Unit test bootstrap: no WordPress; WordPress functions are stubbed per test with Brain Monkey.
 *
 * @package AuditLog
 */

declare(strict_types=1);

require dirname( __DIR__ ) . '/vendor/autoload.php';

if ( ! defined( 'ABSPATH' ) ) {
	define( 'ABSPATH', __DIR__ . '/' );
}
date_default_timezone_set( 'UTC' ); // The server clock, like most hosts.
