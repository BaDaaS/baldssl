#!/usr/bin/env bash
#
# Renders the website's raster icons from their SVG sources, into
# website/public/. They are committed: this runs by hand, only when a source
# changes, never as part of the build.
#
#   - favicon.ico, 16, 32 and 48 pixels, from favicon.svg;
#   - apple-touch-icon.png, 180 by 180, from res/baldssl-bouncer-square.svg
#     on the site's light background (Apple fills transparency with black);
#   - social.png, 1200 by 630, the link-preview image, from
#     res/baldssl-social.svg.
#
# Needs rsvg-convert (librsvg) and ImageMagick 7 (`magick`).
#
# Usage:
#   scripts/gen-website-icons.sh
#

set -euo pipefail

cd "$(dirname "$0")/../website"

# The background of the light theme, --color-background in src/app.css.
BACKGROUND='#fafaf9'

rsvg-convert -w 1200 -h 630 res/baldssl-social.svg -o public/social.png
rsvg-convert -w 180 -h 180 -b "$BACKGROUND" \
    res/baldssl-bouncer-square.svg -o public/apple-touch-icon.png

SIZES=$(mktemp -d "${TMPDIR:-/tmp}/baldssl-icons.XXXXXX")
trap 'rm -rf "$SIZES"' EXIT
for size in 16 32 48; do
    rsvg-convert -w "$size" -h "$size" public/favicon.svg \
        -o "$SIZES/$size.png"
done
magick "$SIZES/16.png" "$SIZES/32.png" "$SIZES/48.png" public/favicon.ico
