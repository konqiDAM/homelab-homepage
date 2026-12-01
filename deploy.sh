#!/usr/bin/env bash
#
# deploy.sh — publish the static homelab landing pages to CT 104's nginx docroot.
#
# What it does for every file in site/:
#   1. refuses to run at all if any file looks like it carries credentials
#   2. copies the current live file to a timestamped backup outside the docroot
#   3. uploads the file into the docroot
#   4. verifies the remote sha256 matches the local sha256
#   5. verifies the served URL answers HTTP 200
#
# Static files only: nginx is never reloaded or restarted.
#
# Usage:
#   ./deploy.sh            # deploy
#   ./deploy.sh --dry-run  # report only, no remote writes
#
# Optional environment overrides (no flags needed):
#   REMOTE_HOST  REMOTE_USER  SSH_KEY  DOCROOT  BACKUP_DIR  SITE_URL

set -euo pipefail

DOCROOT_DEFAULT=/var/www/homelab
BACKUP_DEFAULT=/root/landing-backups
SITE_URL_DEFAULT="https://homelab.konqi.fyi"

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
SITE_DIR="$SCRIPT_DIR/site"

REMOTE_USER=${REMOTE_USER:-root}
REMOTE_HOST=${REMOTE_HOST:-192.168.1.15}
SSH_KEY=${SSH_KEY:-$HOME/.ssh/proxmox_ed25519}
DOCROOT=${DOCROOT:-$DOCROOT_DEFAULT}
BACKUP_DIR=${BACKUP_DIR:-$BACKUP_DEFAULT}
SITE_URL=${SITE_URL:-$SITE_URL_DEFAULT}

DRY_RUN=0
usage() {
  sed -n '2,26p' "$0" | sed 's/^# \{0,1\}//'
}

for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY_RUN=1 ;;
    -h|--help) usage; exit 0 ;;
    *)
      echo "error: unknown argument: $arg" >&2
      echo "usage: $0 [--dry-run]" >&2
      exit 2
      ;;
  esac
done

SSH_OPTS=(-i "$SSH_KEY" -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new)
REMOTE="$REMOTE_USER@$REMOTE_HOST"

remote() { ssh "${SSH_OPTS[@]}" "$REMOTE" "$@"; }
remote_quiet() { ssh "${SSH_OPTS[@]}" "$REMOTE" "$@" 2>/dev/null; }

log()  { printf '%s\n' "$*"; }
warn() { printf 'warning: %s\n' "$*" >&2; }
die()  { printf 'error: %s\n' "$*" >&2; exit 1; }

[ -d "$SITE_DIR" ] || die "missing site directory: $SITE_DIR"
[ -r "$SSH_KEY" ] || die "cannot read SSH key (set SSH_KEY to override)"

shopt -s nullglob
FILES=()
for path in "$SITE_DIR"/*.html; do
  FILES+=("$(basename -- "$path")")
done
shopt -u nullglob

[ "${#FILES[@]}" -gt 0 ] || die "no .html files found in $SITE_DIR"

# --- credential guard (checked before anything touches the server) -----------
# Bearer tokens, JWT payloads, and token-file references must never be published:
# the docroot is served to every host on the LAN.
SECRET_PATTERN='Bearer|eyJ|/root/\.menux-token'
leak=0
for name in "${FILES[@]}"; do
  hits=$(grep -nE "$SECRET_PATTERN" "$SITE_DIR/$name" || true)
  if [ -n "$hits" ]; then
    leak=1
    printf 'refusing to deploy %s — credential-like content found:\n%s\n' "$name" "$hits" >&2
  fi
done
[ "$leak" -eq 0 ] || die "aborting: local files look like they contain credentials"

TS=$(date -u +%Y%m%dT%H%M%SZ)

if [ "$DRY_RUN" -eq 1 ]; then
  log "DRY RUN — no remote writes will be made"
fi
log "target    : $REMOTE:$DOCROOT"
log "backups   : $BACKUP_DIR/<name>.bak-$TS (outside the docroot)"
log "published : $SITE_URL/"
log "files     : ${#FILES[@]}"
log ""

deployed=0
failed=0
declare -a SUMMARY=()

check_http() {
  local name="$1" url code
  if [ "$name" = "index.html" ]; then
    url="$SITE_URL/"
  else
    url="$SITE_URL/$name"
  fi
  code=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 15 "$url" 2>/dev/null || echo "000")
  HTTP_URL="$url"
  HTTP_CODE="$code"
  [ "$code" = "200" ]
}

for name in "${FILES[@]}"; do
  local_file="$SITE_DIR/$name"
  local_hash=$(sha256sum "$local_file" | awk '{print $1}')
  remote_file="$DOCROOT/$name"
  backup_file="$BACKUP_DIR/$name.bak-$TS"

  log "== $name"
  log "   local sha256: $local_hash"

  if [ "$DRY_RUN" -eq 1 ]; then
    if remote_quiet "test -f '$remote_file'"; then
      current=$(remote_quiet "sha256sum '$remote_file'" | awk '{print $1}')
      log "   live sha256 : ${current:-unknown}"
      [ "$current" = "$local_hash" ] && log "   note       : already identical (would be a no-op)"
      log "   [dry-run] would back up to $backup_file and verify it"
    else
      log "   [dry-run] no live file yet — would skip backup"
    fi
    log "   [dry-run] would scp to $remote_file and verify sha256"
    log "   [dry-run] would expect HTTP 200 from $SITE_URL/"
    SUMMARY+=("$name  DRY-RUN  $local_hash")
    continue
  fi

  # 1. backup the live file, outside the docroot, and prove it is intact
  if remote_quiet "test -f '$remote_file'"; then
    remote "set -e
      mkdir -p '$BACKUP_DIR'
      cp -p '$remote_file' '$backup_file'
      test -f '$backup_file'" >/dev/null \
      || { warn "backup failed for $name"; failed=$((failed + 1)); continue; }

    backup_hash=$(remote_quiet "sha256sum '$backup_file'" | awk '{print $1}')
    remote_hash_before=$(remote_quiet "sha256sum '$remote_file'" | awk '{print $1}')
    if [ "$backup_hash" != "$remote_hash_before" ]; then
      warn "backup verification failed for $name (backup $backup_hash != live $remote_hash_before)"
      failed=$((failed + 1)); continue
    fi
    log "   backup      : $backup_file (verified)"
  else
    log "   backup      : none (no live file yet)"
  fi

  # 2. upload
  if ! scp -q "${SSH_OPTS[@]}" "$local_file" "$REMOTE:$remote_file"; then
    warn "upload failed for $name"
    failed=$((failed + 1)); continue
  fi
  remote_quiet "chmod 644 '$remote_file'" || true

  # 3. verify the bytes that actually landed
  remote_hash=$(remote_quiet "sha256sum '$remote_file'" | awk '{print $1}')
  if [ "$remote_hash" != "$local_hash" ]; then
    warn "hash mismatch after upload for $name (remote $remote_hash)"
    failed=$((failed + 1)); continue
  fi
  log "   uploaded    : sha256 verified"

  # 4. verify the page is actually served
  if check_http "$name"; then
    log "   http        : 200 $HTTP_URL"
  else
    warn "http check failed for $name ($HTTP_CODE $HTTP_URL)"
    failed=$((failed + 1)); continue
  fi

  deployed=$((deployed + 1))
  SUMMARY+=("$name  OK  $local_hash")
  log ""
done

log ""
log "================ summary ================"
printf '%-32s %-8s %s\n' "FILE" "RESULT" "SHA256"
for row in "${SUMMARY[@]}"; do
  # shellcheck disable=SC2086
  set -- $row
  printf '%-32s %-8s %s\n' "$1" "$2" "$3"
done
if [ "$DRY_RUN" -eq 1 ]; then
  log ""
  log "dry run only: nothing was written. Re-run without --dry-run to deploy."
  exit 0
fi

log ""
log "deployed: $deployed   failed: $failed"
log "nginx was not reloaded (static files only)."

if [ "$failed" -gt 0 ]; then
  die "$failed file(s) failed — see warnings above"
fi
