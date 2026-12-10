#!/usr/bin/env bash
set -euo pipefail

# Encrypted PostgreSQL backup and restore helper for Glassgate.
# Requires: pg_dump, psql, openssl (AES-256-CBC + PBKDF2)
# Never store BACKUP_PASSPHRASE in Git or object storage alongside backups.

MODE="${1:-}"
BACKUP_FILE="${2:-}"

if [[ -z "${DATABASE_URL:-}" || -z "${BACKUP_PASSPHRASE:-}" ]]; then
  echo "Usage: DATABASE_URL=... BACKUP_PASSPHRASE=... $0 <backup|restore> <file.sql.enc>" >&2
  exit 1
fi

case "$MODE" in
  backup)
    OUT="${BACKUP_FILE:-glassgate-backup-$(date -u +%Y%m%dT%H%M%SZ).sql.enc}"
    pg_dump --clean --if-exists --no-owner "$DATABASE_URL" | \
      openssl enc -aes-256-cbc -salt -pbkdf2 -iter 200000 -pass env:BACKUP_PASSPHRASE -out "$OUT"
    chmod 600 "$OUT"
    echo "Encrypted backup written to $OUT"
    ;;
  restore)
    if [[ ! -f "$BACKUP_FILE" ]]; then
      echo "Backup file not found: $BACKUP_FILE" >&2
      exit 1
    fi
    openssl enc -d -aes-256-cbc -pbkdf2 -iter 200000 -pass env:BACKUP_PASSPHRASE -in "$BACKUP_FILE" | \
      psql -v ON_ERROR_STOP=1 "$DATABASE_URL"
    echo "Database restored from $BACKUP_FILE"
    ;;
  *)
    echo "Invalid mode: $MODE (expected backup|restore)" >&2
    exit 1
    ;;
esac
