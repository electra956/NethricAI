#!/usr/bin/env bash
# End-to-end lifecycle test for nethric-ai on a real Docker host (Phase 10).
#
#   deploy/e2e/lifecycle.sh <path-to-wheel> <old-version> <new-version>
#
# Expects images ${REGISTRY}/nethric-{backend,edge}:{old,new} to be present locally
# (built by deploy/e2e/build-images.sh). Uses a throwaway NETHRIC_HOME and non-default
# ports. It deletes only what it created (its own compose projects, volumes and home).
set -euo pipefail

WHEEL=$1; OLD=$2; NEW=$3
REGISTRY=${REGISTRY:-ghcr.io/electra956}
WORK=$(mktemp -d /tmp/nethric-e2e.XXXXXX)
export NETHRIC_HOME=$WORK/home
export NETHRIC_ADMIN_PASSWORD='E2E-Admin-Password-42'
HTTPS=18443; HTTP=18080
PASS=0; FAIL=0
log() { printf '\n=== %s\n' "$*"; }
ok() { PASS=$((PASS+1)); printf 'PASS %s\n' "$*"; }
bad() { FAIL=$((FAIL+1)); printf 'FAIL %s\n' "$*"; }
expect_rc() { local want=$1; shift; set +e; "$@" >"$WORK/out" 2>&1; local rc=$?; set -e
  if [ "$rc" = "$want" ]; then ok "$* -> rc $rc"; else bad "$* -> rc $rc (want $want)"; cat "$WORK/out"; fi; }
# Critical steps: everything after them depends on success, so stop at the first failure.
must() { local before=$FAIL; expect_rc "$@"; if [ "$FAIL" != "$before" ]; then
  printf '\nRESULT: aborted at a critical step; %d passed, %d failed\n' "$PASS" "$FAIL"; exit 1; fi; }

python3 -m venv "$WORK/venv"
"$WORK/venv/bin/pip" install -q "$WHEEL"
N="$WORK/venv/bin/nethric-ai"
CA="$NETHRIC_HOME/tls/fullchain.pem"
API="https://127.0.0.1:$HTTPS"

api_login() { curl -s --cacert "$CA" -H 'Content-Type: application/json' \
  -d "{\"email\":\"admin@e2e.example\",\"password\":\"$NETHRIC_ADMIN_PASSWORD\"}" \
  "$API/api/v1/auth/login" | python3 -c 'import sys,json
try: print(json.load(sys.stdin)["access_token"])
except Exception: print("NO-TOKEN")'; }
project_names() { curl -s --cacert "$CA" -H "Authorization: Bearer $(api_login)" "$API/api/v1/projects" \
  | python3 -c 'import sys,json
try: print(",".join(sorted(p["name"] for p in json.load(sys.stdin))))
except Exception: print("ERR")'; }
create_project() { curl -s -o /dev/null -w '%{http_code}' --cacert "$CA" -H "Authorization: Bearer $(api_login)" \
  -H 'Content-Type: application/json' -d "{\"name\":\"$1\"}" "$API/api/v1/projects"; }
revision() { docker exec nethric-e2e-postgres-1 psql -U secassess -d secassess -tAc \
  'SELECT version_num FROM alembic_version' 2>/dev/null | tr -d '[:space:]' || echo ERR; }

log "fresh install: doctor before setup, setup, doctor after"
expect_rc 0 "$N" doctor                      # no config yet: warnings only
printf '{"version":"%s","project_name":"nethric-e2e","network":{"https_port":%s,"http_port":%s}}' \
  "$OLD" "$HTTPS" "$HTTP" > "$WORK/answers.json"
expect_rc 0 "$N" setup --non-interactive --admin-email admin@e2e.example --answers "$WORK/answers.json"
[ "$(stat -c %a "$NETHRIC_HOME/secrets/secrets.env")" = 600 ] && ok "secrets 0600" || bad "secrets mode"
expect_rc 0 "$N" doctor

log "port conflict is refused before anything starts"
python3 -c "import socket,time; s=socket.socket(); s.bind(('127.0.0.1',$HTTPS)); s.listen(1); time.sleep(20)" &
BLOCK=$!; sleep 1
expect_rc 2 "$N" start --yes
grep -q "already in use" "$WORK/out" && ok "port-conflict message" || bad "port-conflict message"
kill $BLOCK; wait $BLOCK 2>/dev/null || true

log "start $OLD: downloads need consent (third-party postgres image), then start"
if ! docker image inspect pgvector/pgvector:0.8.0-pg16 >/dev/null 2>&1; then
  expect_rc 3 "$N" start                     # no terminal, no --yes: refused, nothing pulled
  docker image inspect pgvector/pgvector:0.8.0-pg16 >/dev/null 2>&1 \
    && bad "image pulled without consent" || ok "nothing downloaded without consent"
fi
must 0 "$N" start --yes
LOC=$(curl -s -o /dev/null -w '%{redirect_url}' "http://127.0.0.1:$HTTP/projects?x=1")
[ "$LOC" = "https://127.0.0.1:$HTTPS/projects?x=1" ] && ok "HTTP->HTTPS redirect keeps port" || bad "redirect went to $LOC"
expect_rc 0 "$N" status
[ "$(create_project alpha)" = 201 ] && ok "create project alpha" || bad "create project alpha"
REV_OLD=$(revision); echo "schema revision: $REV_OLD"

log "backup, change data, restore"
must 0 "$N" backup
BK=$(ls -t "$NETHRIC_HOME"/backups/*.dump | head -1)
[ "$(create_project beta)" = 201 ] && ok "create project beta" || bad "create project beta"
[ "$(project_names)" = "alpha,beta" ] && ok "projects alpha,beta" || bad "projects before restore: $(project_names)"
expect_rc 3 "$N" restore "$BK"               # no terminal, no --yes: refused
must 0 "$N" restore "$BK" --yes
grep -q '"audit_chain_ok": true' "$WORK/out" && ok "audit chain verified after restore" || bad "chain after restore"
[ "$(project_names)" = "alpha" ] && ok "restore returned to alpha only" || bad "after restore: $(project_names)"

log "tampered backup is refused"
cp "$BK" "$WORK/tampered.dump"; cp "$BK.json" "$WORK/tampered.dump.json"; printf 'x' >> "$WORK/tampered.dump"
expect_rc 1 "$N" restore "$WORK/tampered.dump" --yes

log "upgrade $OLD -> $NEW (backup, migrate, restart)"
expect_rc 3 "$N" update --to "$NEW"           # consent required
must 0 "$N" update --to "$NEW" --yes
REV_NEW=$(revision); echo "schema revision: $REV_NEW"
[ "$(project_names)" = "alpha" ] && ok "data preserved across upgrade" || bad "after upgrade: $(project_names)"
[ "$REV_OLD" != "$REV_NEW" ] && ok "migration ran ($REV_OLD -> $REV_NEW)" || echo "note: same schema revision"
expect_rc 0 "$N" status

log "rollback to $OLD restores the pre-upgrade database"
[ "$(create_project gamma)" = 201 ] && ok "create project gamma on $NEW" || bad "gamma"
must 0 "$N" update --rollback --yes
[ "$(revision)" = "$REV_OLD" ] && ok "schema back at $REV_OLD" || bad "revision after rollback: $(revision)"
[ "$(project_names)" = "alpha" ] && ok "rollback returned to pre-upgrade data" || bad "after rollback: $(project_names)"

log "re-upgrade, restart, persistence"
expect_rc 0 "$N" update --to "$NEW" --yes
expect_rc 0 "$N" restart
expect_rc 0 "$N" stop
expect_rc 0 "$N" start
[ "$(project_names)" = "alpha" ] && ok "data persists across stop/start" || bad "after restart: $(project_names)"

log "logs, support bundle (local, redacted)"
expect_rc 0 "$N" logs backend --tail 20
expect_rc 0 "$N" support-bundle --include-logs
ZIP=$(ls -t "$NETHRIC_HOME"/support-bundles/*.zip | head -1)
KEY=$(grep '^SECASSESS_AUDIT_KEY=' "$NETHRIC_HOME/secrets/secrets.env" | cut -d= -f2)
if unzip -p "$ZIP" | grep -q "$KEY"; then bad "bundle leaks audit key"; else ok "bundle redacted"; fi

log "uninstall keeps data; purge removes it"
expect_rc 0 "$N" uninstall --yes
docker volume ls --format '{{.Name}}' | grep -q '^nethric-e2e_pgdata$' && ok "volume kept" || bad "volume removed"
expect_rc 0 "$N" start --yes
[ "$(project_names)" = "alpha" ] && ok "data intact after reinstall" || bad "after reinstall: $(project_names)"
expect_rc 0 "$N" uninstall --purge-data --purge-backups --yes
docker volume ls --format '{{.Name}}' | grep -q '^nethric-e2e_pgdata$' && bad "volume left" || ok "volume purged"

printf '\nRESULT: %d passed, %d failed (work dir %s)\n' "$PASS" "$FAIL" "$WORK"
[ "$FAIL" = 0 ]
