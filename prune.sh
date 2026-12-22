#!/bin/bash
# Prune this checkout's kept images by deploy.sh's retention rule, as
# deploy.sh does after a run (ap-image.sh's prune_images: the stamps, the
# newest KEEP_IMAGES of each AP). Run as root:
#   ./prune.sh --dry-run    (list what the rule would remove)
#   ./prune.sh              (remove it, under the lock deploy.sh takes)
set -euo pipefail
cd "$(dirname "$0")"
. ./site.conf
. ./ap-image.sh
case $* in
'') ;;
--dry-run) DRY_RUN=1 prune_images; exit ;;
*) echo "usage: $0 [--dry-run]" >&2; exit 2 ;;
esac
exec {lock}< images
flock -n "$lock" || { echo "images/ is locked: a deploy is under way" >&2; exit 1; }
prune_images
