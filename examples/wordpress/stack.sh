#!/usr/bin/env bash
# Starts or stops a throwaway WordPress for the ProvenancePath example.
#
#   ./stack.sh up     MariaDB on 127.0.0.1:3307, WordPress on http://127.0.0.1:8081,
#                     installed with wp-cli, and an application password written to
#                     .wp-app-password (read by upload.mjs)
#   ./stack.sh down   removes the containers, the volume and .wp-app-password
#
# Local-only test credentials; every service listens on 127.0.0.1. Set DOCKER to
# override the docker command (e.g. DOCKER="sudo docker").
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
docker=${DOCKER:-docker}
WP_IMAGE=${WP_IMAGE:-wordpress:latest}
WP_CLI_IMAGE=${WP_CLI_IMAGE:-wordpress:cli}
DB_IMAGE=${DB_IMAGE:-mariadb:11}
DB_ENV=(-e WORDPRESS_DB_HOST=127.0.0.1:3307 -e WORDPRESS_DB_USER=wp -e WORDPRESS_DB_PASSWORD=pp-wp -e WORDPRESS_DB_NAME=wordpress)

wp() {
  $docker run --rm --network host --user 33:33 -e HOME=/tmp -v pp-wp-html:/var/www/html "${DB_ENV[@]}" "$WP_CLI_IMAGE" wp "$@"
}

up() {
  $docker run -d --name pp-wp-db --network host \
    -e MARIADB_ROOT_PASSWORD=pp-root -e MARIADB_DATABASE=wordpress -e MARIADB_USER=wp -e MARIADB_PASSWORD=pp-wp \
    "$DB_IMAGE" --port=3307 --bind-address=127.0.0.1 >/dev/null
  # The image's Apache listens on port 80; move it to 127.0.0.1:8081 for --network host.
  # WP_ENVIRONMENT_TYPE=local allows application passwords over plain HTTP.
  $docker run -d --name pp-wp --network host "${DB_ENV[@]}" -e WP_ENVIRONMENT_TYPE=local \
    -v pp-wp-html:/var/www/html \
    -v "$here/mu-plugins/provenancepath-variants.php:/var/www/html/wp-content/mu-plugins/provenancepath-variants.php:ro" \
    --entrypoint bash "$WP_IMAGE" -c \
    "sed -i 's/^Listen 80\$/Listen 127.0.0.1:8081/' /etc/apache2/ports.conf && sed -i 's/<VirtualHost \*:80>/<VirtualHost *:8081>/' /etc/apache2/sites-enabled/000-default.conf && exec docker-entrypoint.sh apache2-foreground" >/dev/null
  for _ in $(seq 1 60); do
    [ "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8081/wp-login.php || true)" != "000" ] && wp db check >/dev/null 2>&1 && break
    sleep 1
  done
  wp core install --url=http://127.0.0.1:8081 --title=ProvenancePath --admin_user=pp-admin \
    --admin_password=pp-admin-local-only --admin_email=admin@example.invalid --skip-email >/dev/null
  wp user application-password create pp-admin provenancepath --porcelain >"$here/.wp-app-password"
  chmod 600 "$here/.wp-app-password"
  $docker exec -u www-data pp-wp php -r 'require "/var/www/html/wp-load.php"; echo "WordPress ", get_bloginfo("version"), ", PHP ", PHP_VERSION, ", editor ", _wp_image_editor_choose(["mime_type" => "image/jpeg"]), (class_exists("Imagick") ? ", " . Imagick::getVersion()["versionString"] . ", imagick " . phpversion("imagick") : ""), "\n";'
}

down() {
  $docker rm -f -v pp-wp pp-wp-db >/dev/null 2>&1 || true
  $docker volume rm pp-wp-html >/dev/null 2>&1 || true
  rm -f "$here/.wp-app-password"
}

case "${1:-}" in
  up) up ;;
  down) down ;;
  *) echo "usage: $0 up|down" >&2; exit 2 ;;
esac
