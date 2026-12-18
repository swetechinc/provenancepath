<?php
/**
 * Plugin Name: ProvenancePath test variants
 * Description: Lets the ProvenancePath WordPress example try one media setting per
 * upload, chosen by the X-ProvenancePath-Variant request header. For a throwaway
 * test install only: it changes how images are processed for any user who can upload.
 *
 *   keep-meta         image_strip_meta => false (Imagick keeps profiles in sub-sizes)
 *   no-big-threshold  big_image_size_threshold => false (no "-scaled" copy)
 *   gd                use the GD editor instead of Imagick
 *   webp              save sub-sizes of JPEG, PNG and AVIF uploads as WebP
 *   avif              save sub-sizes of JPEG, PNG and WebP uploads as AVIF
 */

if (!defined('ABSPATH')) {
	exit;
}

function provenancepath_variant(): string {
	$v = isset($_SERVER['HTTP_X_PROVENANCEPATH_VARIANT']) ? (string) $_SERVER['HTTP_X_PROVENANCEPATH_VARIANT'] : '';
	if ($v === '' || !function_exists('current_user_can') || !current_user_can('upload_files')) {
		return '';
	}
	return preg_match('/^[a-z-]{1,32}$/', $v) ? $v : '';
}

add_filter('image_strip_meta', function ($strip) {
	return provenancepath_variant() === 'keep-meta' ? false : $strip;
});

add_filter('big_image_size_threshold', function ($threshold) {
	return provenancepath_variant() === 'no-big-threshold' ? false : $threshold;
});

add_filter('wp_image_editors', function ($editors) {
	return provenancepath_variant() === 'gd' ? ['WP_Image_Editor_GD'] : $editors;
});

add_filter('image_editor_output_format', function ($formats) {
	switch (provenancepath_variant()) {
		case 'webp':
			return array_merge($formats, ['image/jpeg' => 'image/webp', 'image/png' => 'image/webp', 'image/avif' => 'image/webp']);
		case 'avif':
			return array_merge($formats, ['image/jpeg' => 'image/avif', 'image/png' => 'image/avif', 'image/webp' => 'image/avif']);
	}
	return $formats;
});

/** Tells the client which editor processed the upload, so results can be attributed. */
add_filter('rest_prepare_attachment', function ($response) {
	if (function_exists('_wp_image_editor_choose')) {
		$response->header('X-ProvenancePath-Editor', (string) _wp_image_editor_choose(['mime_type' => 'image/jpeg']));
	}
	$response->header('X-ProvenancePath-Variant', provenancepath_variant() ?: 'default');
	return $response;
});
