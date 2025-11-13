<?php
/**
 * Hussainas Login Security Component
 *
 * Provides transient-based rate limiting for WordPress login attempts to
 * protect against brute-force attacks.
 *
 * @package     HussainasLoginSecurity
 * @version     1.0.0
 * @author      Hussain Ahmed Shrabon
 * @license     GPLv2 or later
 * @link        https://github.com/iamhussaina
 * @textdomain  hussainas
 */

// Exit if accessed directly.
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Defines the maximum number of failed login attempts allowed before locking out.
 *
 * @default 5
 */
if ( ! defined( 'HUSSAINAS_LOGIN_MAX_ATTEMPTS' ) ) {
	define( 'HUSSAINAS_LOGIN_MAX_ATTEMPTS', 5 );
}

/**
 * Defines the duration (in seconds) for which an IP is locked out.
 *
 * Default: 900 seconds (15 minutes).
 *
 * @default 900
 */
if ( ! defined( 'HUSSAINAS_LOGIN_LOCKOUT_DURATION' ) ) {
	define( 'HUSSAINAS_LOGIN_LOCKOUT_DURATION', 15 * 60 );
}

/**
 * Prefix for the transient key used to track failed attempts.
 *
 * @default 'hussainas_login_fail_'
 */
if ( ! defined( 'HUSSAINAS_TRANSIENT_PREFIX' ) ) {
	define( 'HUSSAINAS_TRANSIENT_PREFIX', 'hussainas_login_fail_' );
}

/**
 * Retrieves the user's real IP address, considering proxies and load balancers.
 *
 * @return string The sanitized user IP address.
 */
function hussainas_get_ip_address() {
	$ip = '0.0.0.0'; // Default IP

	if ( ! empty( $_SERVER['HTTP_X_FORWARDED_FOR'] ) ) {
		// Check for comma-separated list, take the first IP
		$ips = explode( ',', $_SERVER['HTTP_X_FORWARDED_FOR'] );
		$ip  = trim( $ips[0] );
	} elseif ( ! empty( $_SERVER['HTTP_X_REAL_IP'] ) ) {
		$ip = $_SERVER['HTTP_X_REAL_IP'];
	} elseif ( ! empty( $_SERVER['REMOTE_ADDR'] ) ) {
		$ip = $_SERVER['REMOTE_ADDR'];
	}

	// Validate and sanitize the IP address
	return filter_var( $ip, FILTER_VALIDATE_IP ) ? $ip : '0.0.0.0';
}

/**
 * Generates a unique transient key for a given IP address.
 * Replaces IP special characters to create a valid key.
 *
 * @param string $ip The user's IP address.
 * @return string The formatted transient key.
 */
function hussainas_get_transient_key( $ip ) {
	// Replace characters that are not valid in transient keys (like ':')
	$sanitized_ip = str_replace( [ '.', ':' ], '_', $ip );
	return HUSSAINAS_TRANSIENT_PREFIX . $sanitized_ip;
}

/**
 * Hooks into the 'authenticate' filter to check if an IP is currently locked out.
 *
 * This function runs *before* WordPress attempts to validate credentials.
 * If the attempt count exceeds the max, it returns a WP_Error,
 * preventing the login and showing an error message.
 *
 * @param WP_User|WP_Error|null $user     The user object or error object.
 * @param string                  $username The username submitted.
 * @param string                  $password The password submitted.
 * @return WP_User|WP_Error|null
 */
function hussainas_check_login_lockout( $user, $username, $password ) {
	// If authentication is already handled (e.g., by another filter) or failed,
	// bypass our check.
	if ( $user instanceof WP_User || $user instanceof WP_Error ) {
		return $user;
	}

	$ip            = hussainas_get_ip_address();
	$transient_key = hussainas_get_transient_key( $ip );
	$fail_count    = (int) get_transient( $transient_key );

	// Check if the lockout threshold has been reached.
	if ( $fail_count >= HUSSAINAS_LOGIN_MAX_ATTEMPTS ) {
		// User is locked out. Return an error.
		return new WP_Error(
			'hussainas_too_many_attempts',
			__( '<strong>ERROR:</strong> Too many failed login attempts. Please try again later.', 'hussainas' )
		);
	}

	// No lockout, proceed with default authentication.
	return $user; // $user is null at this point
}
add_filter( 'authenticate', 'hussainas_check_login_lockout', 10, 3 );


/**
 * Hooks into 'wp_login_failed' to increment the failure count for an IP.
 *
 * This function runs *after* a login attempt has failed.
 * It increments the transient count for the user's IP.
 *
 * @param string $username The username that failed to log in.
 */
function hussainas_handle_failed_login( $username ) {
	$ip            = hussainas_get_ip_address();
	$transient_key = hussainas_get_transient_key( $ip );
	$fail_count    = (int) get_transient( $transient_key );

	// Increment the failure count.
	$fail_count++;

	// Set the transient with the new count and lockout duration.
	set_transient( $transient_key, $fail_count, HUSSAINAS_LOGIN_LOCKOUT_DURATION );
}
add_action( 'wp_login_failed', 'hussainas_handle_failed_login' );
