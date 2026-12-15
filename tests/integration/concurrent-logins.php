<?php
/**
 * Send N failed logins at the same moment. Usage: php concurrent-logins.php <base-url> <n>
 *
 * @package AuditLog
 */

[ , $base, $n ] = $argv;
$mh = curl_multi_init();
$hs = array();
for ( $i = 0; $i < (int) $n; $i++ ) {
	$ch = curl_init( rtrim( $base, '/' ) . '/wp-login.php' );
	curl_setopt_array(
		$ch,
		array(
			CURLOPT_POST           => true,
			CURLOPT_RETURNTRANSFER => true,
			CURLOPT_POSTFIELDS     => http_build_query( array( 'log' => "attacker{$i}", 'pwd' => 'wrong', 'wp-submit' => 'Log In' ) ),
			CURLOPT_TIMEOUT        => 60,
		)
	);
	curl_multi_add_handle( $mh, $ch );
	$hs[] = $ch;
}
do {
	$status = curl_multi_exec( $mh, $running );
	if ( $running ) {
		curl_multi_select( $mh );
	}
} while ( $running && CURLM_OK === $status );
echo count( $hs );
