#!/bin/sh
# AiSOC HTTPS front door entrypoint (infra/compose/docker-compose.https.yml).
#
# AISOC_PUBLIC_URL is comma-separated with no spaces, the form every service
# reads. Caddy needs a space after each comma between site addresses and
# otherwise reads the whole list as one invalid address, so the list is
# rewritten here into AISOC_SITE_ADDRESSES, which the Caddyfile uses.
#
# With no arguments it runs Caddy; with arguments it passes them to caddy,
# which is how CI validates the Caddyfile through this same path.
set -eu

addresses=""
old_ifs=$IFS
IFS=','
for entry in ${AISOC_PUBLIC_URL:-}; do
	entry=$(printf '%s' "$entry" | tr -d ' \t')
	entry=${entry%/}
	[ -n "$entry" ] || continue
	if [ -z "$addresses" ]; then addresses=$entry; else addresses="$addresses, $entry"; fi
done
IFS=$old_ifs

if [ -z "$addresses" ]; then
	echo "AISOC_PUBLIC_URL names no address; set it to the https:// address people open the console at" >&2
	exit 1
fi
export AISOC_SITE_ADDRESSES="$addresses"

if [ "$#" -eq 0 ]; then
	exec caddy run --config /etc/caddy/Caddyfile --adapter caddyfile
fi
exec caddy "$@"
