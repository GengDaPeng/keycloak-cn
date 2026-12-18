#!/usr/bin/env bash
set -euo pipefail
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
artifacts=$(mktemp -d /tmp/keycloak-cn-e2e.XXXXXX)
prefix="keycloak-cn-e2e-${artifacts##*.}"
shots=${E2E_SCREENSHOT_DIR:-/tmp/keycloak-cn-e2e-shots}
image=${KEYCLOAK_CN_IMAGE:-keycloak-cn:test}
work="$artifacts/work"
runner="$work/tests/e2e"
network="$prefix"
db="$prefix-db"
keycloak="$prefix-keycloak"
mock="$prefix-mock"
wire="$prefix-wire"
gateway="$prefix-gateway"
secvol="$prefix-sec"
secvol_bad="$prefix-sec-bad"
mkdir -p "$artifacts/screenshots"
printf 'E2E evidence: %s\n' "$artifacts"

cleanup() {
  local result=$?
  trap - EXIT INT TERM
  set +e
  if [[ "$result" -ne 0 ]]; then
    docker logs "$keycloak" > "$artifacts/keycloak.log" 2>&1
    docker logs "$mock" > "$artifacts/mock.log" 2>&1
    docker logs "$wire" > "$artifacts/capture.log" 2>&1
    tail -n 35 "$artifacts/keycloak.log" >&2
    printf 'E2E failed with status %s. Logs at %s\n' "$result" "$artifacts" >&2
  fi
  for container in "$keycloak" "$gateway" "$mock" "$db" "$wire"; do
    if docker container inspect "$container" >/dev/null 2>&1; then
      docker rm -fv "$container" >/dev/null || result=1
    fi
  done
  for vol in "$secvol" "$secvol_bad"; do
    if docker volume inspect "$vol" >/dev/null 2>&1; then
      docker volume rm -f "$vol" >/dev/null || result=1
    fi
  done
  if docker network inspect "$network" >/dev/null 2>&1; then
    docker network rm "$network" >/dev/null || result=1
  fi
  # Remove transient credentials and dependencies on both success and failure.
  if ! python3 - "$artifacts" <<'PYTHON'
from pathlib import Path
from shutil import rmtree
import sys
root = Path(sys.argv[1])
(root / "cn-example-realm.json").unlink(missing_ok=True)
(root / "security-event-signing-key.json").unlink(missing_ok=True)
(root / "security-event-targets.json").unlink(missing_ok=True)
(root / "secevent-priv.pem").unlink(missing_ok=True)
(root / "secevent-pub.pem").unlink(missing_ok=True)
for directory in ("work", "chromium", "npm-cache"):
    path = root / directory
    if path.is_dir():
        rmtree(path)
PYTHON
  then
    result=1
  fi
  if [[ "$result" -eq 0 ]]; then printf 'PASS sandbox containers, volumes and network removed\n'; fi
  exit "$result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

for dep in docker node npm python3 curl openssl; do command -v "$dep" >/dev/null; done
docker image inspect "$image" >/dev/null
for dep_image in postgres:17-alpine python:3.12-slim nicolaka/netshoot:v0.15; do
  docker image inspect "$dep_image" >/dev/null 2>&1 || docker pull "$dep_image"
done
mkdir -p "$runner" "$work/providers" "$work/tmp"
export TMPDIR="$work/tmp"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=127.0.0.1 \
  -keyout "$TMPDIR/brand.key" -out "$TMPDIR/brand.crt" 2>/dev/null
cp "$here"/{package.json,package-lock.json,browser.mjs,admin-client.mjs} "$runner/"
ln -s "$here/../../examples" "$work/examples"
export E2E_THEME_VERSION E2E_KEYCLOAKIFY_VERSION
E2E_THEME_VERSION=$(node -p 'require(process.argv[1]).version' "$here/../../theme/package.json")
E2E_KEYCLOAKIFY_VERSION=$(node -p 'require(process.argv[1]).packages["node_modules/keycloakify"].version' "$here/../../theme/package-lock.json")
node --test "$here/admin-client.test.mjs"

for module in spi theme; do
  jar="keycloak-cn-$module.jar"
  docker run --rm --network none --entrypoint /bin/cat "$image" "/opt/keycloak/providers/$jar" > "$work/providers/$jar"
  if [[ -n "${E2E_VERIFIED_DIR:-}" ]]; then cmp "$work/providers/$jar" "$E2E_VERIFIED_DIR/$jar"; fi
done
docker run --rm --network none --entrypoint sh "$image" -ec \
  'cat /opt/keycloak/lib/lib/main/org.keycloak.keycloak-themes-[0-9]*.jar' > "$work/keycloak-themes.jar"
python3 "$here/verify-providers.py" "$work/providers" "$here/../../LICENSE" "$work/keycloak-themes.jar"
docker run --rm --network none --user "$(id -u):$(id -g)" \
  -v "$here/captcha-provider:/source:ro" -v "$work:/work" -w /work --entrypoint sh maven:3.9-eclipse-temurin-21 -ec '
    mkdir classes
    javac --release 21 -cp providers/keycloak-cn-spi.jar -d classes /source/FixtureCaptchaGenerator.java
    jar --create --file captcha-fixture.jar -C classes . -C /source META-INF
  '

(cd "$runner" && npm_config_update_notifier=false npm ci --workspaces=false --ignore-scripts --no-audit --no-fund --cache "$artifacts/npm-cache")
if [[ -z "${E2E_BROWSER_EXECUTABLE:-}" && -x '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome' ]]; then
  export E2E_BROWSER_EXECUTABLE='/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'
fi
if [[ -z "${E2E_BROWSER_EXECUTABLE:-}" ]]; then
  export PLAYWRIGHT_BROWSERS_PATH="$artifacts/chromium"
  "$runner/node_modules/.bin/playwright" install chromium
fi

new_secret() { python3 -c 'import secrets; print(secrets.token_urlsafe(24))'; }
export KC_CN_TEST_CAPTCHA_HMAC_KEY
KC_CN_TEST_CAPTCHA_HMAC_KEY=$(new_secret)
E2E_FIXTURE=$(new_secret)
E2E_IDP_SECRET=$(new_secret)
E2E_ALIYUN_SECRET=$(new_secret)
E2E_WEBHOOK_SECRET=$(new_secret)
E2E_CONSENT_SECRET=$(new_secret)
E2E_USER_PASSWORD=$(new_secret)
E2E_ADMIN_PASSWORD=$(new_secret)
export E2E_FIXTURE E2E_IDP_SECRET E2E_ALIYUN_SECRET E2E_WEBHOOK_SECRET E2E_CONSENT_SECRET E2E_USER_PASSWORD E2E_ADMIN_PASSWORD
db_password=$(new_secret)
docker network create --internal "$network" >/dev/null
docker run -d --name "$gateway" --network bridge -p 127.0.0.1::8000 \
  -v "$here:/e2e:ro" python:3.12-slim python /e2e/gateway.py >/dev/null
docker network connect "$network" "$gateway"
gateway_addr=$(docker port "$gateway" 8000/tcp)
export E2E_ORIGIN="http://$gateway_addr"
docker run -d --name "$mock" --network "$network" --network-alias mock \
  -e E2E_FIXTURE -e E2E_IDP_SECRET -e E2E_ALIYUN_SECRET -e E2E_WEBHOOK_SECRET -e E2E_CONSENT_SECRET -e E2E_ORIGIN \
  -v "$here:/e2e:ro" python:3.12-slim python /e2e/mock.py >/dev/null
docker run -d --name "$db" --network "$network" --network-alias postgres \
  -e POSTGRES_DB=keycloak -e POSTGRES_USER=keycloak -e POSTGRES_PASSWORD="$db_password" \
  postgres:17-alpine >/dev/null
# Docker translates the embedded resolver's destination port before capture.
# Watch the resolver address as well as port 53 so unanswered queries remain visible.
docker run -d --name "$wire" --network "$network" --network-alias keycloak --cap-add NET_ADMIN \
  nicolaka/netshoot:v0.15 tcpdump -i any -U -s 0 -w /tmp/keycloak-cn-dns.pcap '(udp or tcp) and (host 127.0.0.11 or port 53)' >/dev/null

wait_until() {
  local seconds=$1
  shift
  for ((i = 0; i < seconds; i++)); do
    if "$@" >/dev/null 2>&1; then return; fi
    sleep 1
  done
  printf 'Timed out waiting for %s\n' "$1" >&2
  return 1
}
capture_ready() { docker logs "$wire" 2>&1 | grep -q 'listening on any'; }
db_ready() { docker exec "$db" pg_isready -h 127.0.0.1 -U keycloak -d keycloak; }
wait_until 20 capture_ready
wait_until 60 db_ready
wait_until 30 curl -fsS --max-time 4 "$E2E_ORIGIN/mock/ready"

python3 "$here/fixture.py" "$artifacts/cn-example-realm.json"
chmod a+r "$artifacts/cn-example-realm.json"

# Stage protected owner-only (0400, uid 1000) signing key and targets files inside an isolated Docker volume
# so no world-readable secret file is ever created on host or inside Keycloak container (RR-011).
openssl genpkey -algorithm ED25519 -out "$artifacts/secevent-priv.pem" 2>/dev/null
chmod 0600 "$artifacts/secevent-priv.pem"
openssl pkey -in "$artifacts/secevent-priv.pem" -pubout -out "$artifacts/secevent-pub.pem" 2>/dev/null
chmod a+r "$artifacts/secevent-pub.pem"
export E2E_SECEVENT_PUBKEY_PATH="$artifacts/secevent-pub.pem"

docker volume create "$secvol" >/dev/null
docker run --rm --network none -i -v "$secvol:/sec" python:3.12-slim python -c '
import json, os, sys
from pathlib import Path
priv_pem = sys.stdin.read()
sec = Path("/sec")
key_file = sec / "signing-key.json"
targets_file = sec / "targets.json"
key_file.write_text(json.dumps({
    "version": 1,
    "kid": "e2e-secevent-1",
    "alg": "EdDSA",
    "privateKeyPem": priv_pem,
}), encoding="utf-8")
targets_file.write_text(json.dumps({
    "version": 1,
    "realms": [{
        "realm": "cn-example",
        "sourceRef": "kc-e2e-main",
        "issuer": "https://idp.e2e.test/realms/cn-example",
        "targets": [
            {
                "targetId": "PLATFORM",
                "endpointUrl": "http://mock:9000/mock/security-events/platform",
                "audienceOrigin": "https://platform.e2e.test",
            },
            {
                "targetId": "org_000000000000000000000001",
                "endpointUrl": "http://mock:9000/mock/security-events/school-a",
                "audienceOrigin": "https://school-a.e2e.test",
            },
        ],
    }],
}), encoding="utf-8")
for path in (key_file, targets_file):
    os.chown(path, 1000, 1000)
    os.chmod(path, 0o400)
os.chown(sec, 1000, 1000)
os.chmod(sec, 0o500)
' < "$artifacts/secevent-priv.pem"
rm -f "$artifacts/secevent-priv.pem"

docker volume create "$secvol_bad" >/dev/null
docker run --rm --network none -v "$secvol_bad:/sec" python:3.12-slim python -c '
import os
from pathlib import Path
p = Path("/sec/targets-bad.json")
p.write_text("{not valid json", encoding="utf-8")
os.chown(p, 1000, 1000)
os.chmod(p, 0o400)
os.chown("/sec", 1000, 1000)
os.chmod("/sec", 0o500)
'
start_server() {
  docker run -d --name "$keycloak" --network "container:$wire" \
    -e KC_DB_URL=jdbc:postgresql://postgres:5432/keycloak -e KC_DB_USERNAME=keycloak \
    -e KC_DB_PASSWORD="$db_password" -e KC_HTTP_ENABLED=true -e KC_HOSTNAME="$E2E_ORIGIN" \
    -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD="$E2E_ADMIN_PASSWORD" \
    -e KC_CN_SMS_ACCESS_KEY_ID=e2e-aliyun -e KC_CN_SMS_ALIYUN_ACCESS_KEY_SECRET="$E2E_ALIYUN_SECRET" \
    -e KC_CN_ALLOW_INSECURE_HTTP=true -e KC_CN_TEST_CAPTCHA_HMAC_KEY \
    -e KC_CN_SMS_WEBHOOK_SECRET="$E2E_WEBHOOK_SECRET" \
    -e KC_CN_SMS_CONSENT_SECRET="$E2E_CONSENT_SECRET" \
    -v "$artifacts/cn-example-realm.json:/opt/keycloak/data/import/cn-example-realm.json:ro" \
    "$@" >/dev/null
  wait_until 150 curl -fsS --max-time 4 "$E2E_ORIGIN/realms/cn-example/.well-known/openid-configuration"
}

# First boot the unchanged release image, deliberately passing the key but no fixture provider.
start_server "$image" start --optimized --import-realm
health=$(docker exec "$wire" curl -fsS --max-time 4 http://127.0.0.1:9000/health/ready)
grep -q '"UP"' <<<"$health"
echo "PASS --optimized management :9000/health/ready returned UP" | tee "$artifacts/health.log"
node "$runner/browser.mjs" --production-captcha | tee "$artifacts/production-captcha.log"
docker stop "$keycloak" >/dev/null
docker rm -v "$keycloak" >/dev/null
# Keycloak augments this disposable container to discover the newly mounted service implementation.
start_server -e KC_DB_POOL_INITIAL_SIZE=4 -e KC_DB_POOL_MIN_SIZE=4 -e KC_DB_POOL_MAX_SIZE=4 \
  -e KC_CN_SECURITY_EVENT_TARGETS_FILE=/run/cn-sec/targets.json \
  -e KC_CN_SECURITY_EVENT_SIGNING_KEY_FILE=/run/cn-sec/signing-key.json \
  -e KC_CN_SECURITY_EVENT_POLL_INTERVAL_MS=1000 \
  -v "$secvol:/run/cn-sec:ro" \
  -v "$work/captcha-fixture.jar:/opt/keycloak/providers/captcha-fixture.jar:ro" \
  "$image" start --db=postgres --import-realm
if [[ "$(docker exec "$keycloak" printenv LIQUIBASE_ANALYTICS_ENABLED)" != false ]]; then
  printf 'Liquibase analytics must be disabled in the image\n' >&2
  exit 1
fi
if [[ -n "$(docker exec "$wire" ip -4 route show default)" || -n "$(docker exec "$wire" ip -6 route show default)" ]]; then
  printf 'Unexpected default route in Keycloak network namespace\n' >&2
  exit 1
fi
# Inject one database failure after the phone and verification flag have been written.
# Only the disposable rollback-test account is affected.
docker exec -i "$db" psql -Xq -v ON_ERROR_STOP=1 -U keycloak -d keycloak <<'SQL'
SELECT id AS test_subject FROM user_entity WHERE username='unverified' AND realm_id=(SELECT id FROM realm WHERE name='cn-example') \gset
ALTER TABLE user_attribute ADD CONSTRAINT e2e_reject_revision CHECK (user_id <> :'test_subject' OR name <> 'cn_phone_rev');
SQL
E2E_SCREENSHOT_DIR="$artifacts/screenshots" node "$runner/browser.mjs" | tee "$artifacts/browser.log"

# Verify real wall-clock >300s offline delivery reached DELIVERED in PostgreSQL with exact mock auditRef (zero DB tampering; RR-018 bounded wait).
offline_subject=$(docker exec "$db" psql -XAt -U keycloak -d keycloak -c "
  SELECT id FROM user_entity WHERE username = 'sec-outbox-offline' AND realm_id = (SELECT id FROM realm WHERE name = 'cn-example')
")
[[ -n "$offline_subject" ]]
offline_expected=$(curl -fsS --max-time 5 -H "X-E2E-Fixture: $E2E_FIXTURE" "$E2E_ORIGIN/mock/security-events-log" | python3 -c '
import json, sys
subject = sys.argv[1]
entries = json.load(sys.stdin)
matches = [e for e in entries if e.get("target") == "school-a" and e.get("status") == 200 and e.get("claims", {}).get("subject") == subject]
assert len(matches) == 1, f"expected 1 200 school-a delivery for {subject}, got {len(matches)}"
ev_id = matches[0]["claims"]["eventId"]
audit_ref = matches[0]["auditRef"]
assert ev_id and audit_ref
print(f"{ev_id}|{audit_ref}")
' "$offline_subject")
offline_event_id="${offline_expected%%|*}"
offline_audit_ref="${offline_expected#*|}"
offline_delivered=0
for ((i = 0; i < 15; i++)); do
  offline_delivered=$(docker exec -i "$db" psql -XAt -v ON_ERROR_STOP=1 -U keycloak -d keycloak -v eid="$offline_event_id" -v aref="$offline_audit_ref" <<'SQL'
SELECT count(*) FROM cn_security_event_delivery
WHERE event_id = :'eid' AND target_id = 'org_000000000000000000000001'
  AND status = 'DELIVERED' AND receiver_audit_ref = :'aref';
SQL
  )
  [[ "$offline_delivered" == 1 ]] && break
  sleep 1
done
[[ "$offline_delivered" == 1 ]]

# Verify QUARANTINED delivery inspection & manual replay on sec-outbox-quarantine (QUARANTINED never auto-retries).
quarantine_dlv=""
for ((i = 0; i < 15; i++)); do
  quarantine_dlv=$(docker exec "$db" psql -XAt -U keycloak -d keycloak -c "
    SELECT d.delivery_id FROM cn_security_event_delivery d
    JOIN cn_security_event_outbox o ON o.event_id = d.event_id
    JOIN user_entity u ON u.id = o.subject
    WHERE u.username = 'sec-outbox-quarantine' AND d.target_id = 'org_000000000000000000000001' AND d.status = 'QUARANTINED'
    LIMIT 1
  ")
  [[ -n "$quarantine_dlv" ]] && break
  sleep 1
done
[[ -n "$quarantine_dlv" ]]
node "$runner/browser.mjs" --replay-delivery "$quarantine_dlv" | tee -a "$artifacts/browser.log"

# Verify RR-002 (passwordHistory(2) real pruning early flush + same-backend PG GUC reuse across >4 pool commits & rollback)
# and RR-020 (3-way concurrent Admin PUT + logout + DELETE with deadlocks=0) live on PostgreSQL 17.
stale_sub=$(node "$runner/browser.mjs" --setup-stale-pwdhist | tail -n 1)
[[ -n "$stale_sub" ]]
hist_before=$(docker exec -i "$db" psql -XAt -v ON_ERROR_STOP=1 -U keycloak -d keycloak -v sid="$stale_sub" <<'SQL'
SELECT id FROM credential WHERE user_id = :'sid' AND type = 'password-history' ORDER BY created_date ASC LIMIT 1;
SQL
)
[[ -n "$hist_before" ]]
# Run 5 consecutive stale-snapshot + passwordHistory(2) early-flush cycles (> KC_DB_POOL_MAX_SIZE=4) on the SAME subject
# to guarantee physical PostgreSQL backend reuse across commits, including 1 rolled-back flip before cycle 5!
for cycle in 1 2 3 4 5; do
  docker exec -i "$db" psql -Xq -v ON_ERROR_STOP=1 -U keycloak -d keycloak -v sid="$stale_sub" <<'SQL'
UPDATE user_entity SET enabled = false WHERE id = :'sid';
SQL
  if [[ "$cycle" == 5 ]]; then
    # Also inject a rolled-back flip on the same subject right before cycle 5 to prove rollback GUC reset safety
    docker exec -i "$db" psql -Xq -v ON_ERROR_STOP=1 -U keycloak -d keycloak -v sid="$stale_sub" <<'SQL'
ALTER TABLE cn_security_event_outbox ADD CONSTRAINT e2e_reject_stale_rb CHECK (subject <> :'sid') NOT VALID;
SQL
    node "$runner/browser.mjs" --verify-stale-rollback "$stale_sub" | tee -a "$artifacts/browser.log"
    docker exec -i "$db" psql -Xq -v ON_ERROR_STOP=1 -U keycloak -d keycloak -c "ALTER TABLE cn_security_event_outbox DROP CONSTRAINT e2e_reject_stale_rb"
  fi
  node "$runner/browser.mjs" --verify-stale-cycle "$stale_sub" "$cycle" | tee -a "$artifacts/browser.log"
done
hist_after=$(docker exec -i "$db" psql -XAt -v ON_ERROR_STOP=1 -U keycloak -d keycloak -v sid="$stale_sub" <<'SQL'
SELECT count(*) || ',' || min(id) FROM credential WHERE user_id = :'sid' AND type = 'password-history';
SQL
)
[[ "${hist_after%%,*}" == "1" && "${hist_after#*,}" != "$hist_before" ]]
# Control check proving passwordHistory(3)->(2) prunes credential password-history 2->1 and (3)->(1) prunes 2->0 in PostgreSQL!
ctrl2=$(node "$runner/browser.mjs" --setup-prune-ctrl h2 | tail -n 1)
[[ "$(docker exec -i "$db" psql -XAt -v ON_ERROR_STOP=1 -U keycloak -d keycloak -v sid="$ctrl2" <<< "SELECT count(*) FROM credential WHERE user_id = :'sid' AND type = 'password-history';")" == "2" ]]
node "$runner/browser.mjs" --exec-prune-ctrl "$ctrl2" "passwordHistory(2)"
[[ "$(docker exec -i "$db" psql -XAt -v ON_ERROR_STOP=1 -U keycloak -d keycloak -v sid="$ctrl2" <<< "SELECT count(*) FROM credential WHERE user_id = :'sid' AND type = 'password-history';")" == "1" ]]

ctrl1=$(node "$runner/browser.mjs" --setup-prune-ctrl h1 | tail -n 1)
[[ "$(docker exec -i "$db" psql -XAt -v ON_ERROR_STOP=1 -U keycloak -d keycloak -v sid="$ctrl1" <<< "SELECT count(*) FROM credential WHERE user_id = :'sid' AND type = 'password-history';")" == "2" ]]
node "$runner/browser.mjs" --exec-prune-ctrl "$ctrl1" "passwordHistory(1)"
[[ "$(docker exec -i "$db" psql -XAt -v ON_ERROR_STOP=1 -U keycloak -d keycloak -v sid="$ctrl1" <<< "SELECT count(*) FROM credential WHERE user_id = :'sid' AND type = 'password-history';")" == "0" ]]

# Run 18-user live concurrency suite (RR-020 3-way, RR-023 early-pruning reset/DELETE, RR-025 deferred reset/DELETE)
node "$runner/browser.mjs" --verify-concurrency-suite "$artifacts/race-subjects.json" | tee -a "$artifacts/browser.log"

# Authoritative PostgreSQL state, contiguous outbox version, tombstone, delivery & competing-reset assertions (D-1313 Rev. 2)
race_sql_ok=0
for ((i = 0; i < 15; i++)); do
  if python3 - "$db" "$artifacts/race-subjects.json" <<'PY'
import json, subprocess, sys
db, manifest_path = sys.argv[1], sys.argv[2]
manifest = json.load(open(manifest_path, encoding="utf-8"))
all_subs = manifest["threeWay"] + manifest["resetPrune"] + manifest["resetDefer"]
assert len(all_subs) == 18
in_list = ",".join("'" + s + "'" for s in all_subs)

def psql_rows(sql):
    out = subprocess.check_output(
        ["docker", "exec", db, "psql", "-XAt", "-v", "ON_ERROR_STOP=1", "-U", "keycloak", "-d", "keycloak", "-c", sql],
        text=True,
    ).strip()
    return [line.split("|") for line in out.splitlines() if line]

# 1. All 18 users removed from user_entity
assert psql_rows(f"SELECT count(*) FROM user_entity WHERE id IN ({in_list})") == [["0"]]

# 2. All 18 subjects have terminal DELETED state + contiguous state_version & revocation_version + highest row = ACCOUNT_DELETED
rows = psql_rows(f"""
  SELECT s.subject, s.account_status, s.state_version, s.revocation_version,
         count(o.event_id), count(DISTINCT o.state_version), max(o.state_version), min(o.state_version),
         count(DISTINCT o.revocation_version), max(o.revocation_version),
         count(*) FILTER (WHERE o.event_type = 'ACCOUNT_DELETED'),
         count(*) FILTER (WHERE o.event_type = 'SESSIONS_REVOKED'),
         (SELECT o2.event_type FROM cn_security_event_outbox o2
          WHERE o2.subject = s.subject ORDER BY o2.state_version DESC, o2.revocation_version DESC LIMIT 1)
  FROM cn_subject_security_state s
  JOIN cn_security_event_outbox o ON o.subject = s.subject
  WHERE s.subject IN ({in_list})
  GROUP BY s.subject, s.account_status, s.state_version, s.revocation_version
""")
assert len(rows) == 18, f"expected 18 state rows, got {len(rows)}"
by_sub = {}
for r in rows:
    sub, status, sv, rv, ev_cnt, dist_sv, max_sv, min_sv, dist_rv, max_rv, del_cnt, sr_cnt, top_type = r
    sv, rv, ev_cnt, dist_sv, max_sv, min_sv, dist_rv, max_rv, del_cnt, sr_cnt = map(int, (sv, rv, ev_cnt, dist_sv, max_sv, min_sv, dist_rv, max_rv, del_cnt, sr_cnt))
    assert status == "DELETED", f"{sub}: status={status}"
    assert min_sv == 1 and max_sv == sv and dist_sv == sv, f"{sub}: non-contiguous state_version ({min_sv}..{max_sv}, dist={dist_sv}, state={sv})"
    assert max_rv == rv and dist_rv == rv and ev_cnt == rv, f"{sub}: non-contiguous revocation_version (max={max_rv}, dist={dist_rv}, ev={ev_cnt}, state={rv})"
    assert del_cnt == 1 and top_type == "ACCOUNT_DELETED", f"{sub}: del_cnt={del_cnt}, top={top_type}"
    by_sub[sub] = (sv, rv, sr_cnt)

# 3. Every outbox row of all 18 subjects has exactly 2 DELIVERED deliveries with non-null auditRef
undelivered = psql_rows(f"""
  SELECT count(*) FROM cn_security_event_outbox o
  WHERE o.subject IN ({in_list})
    AND (SELECT count(*) FROM cn_security_event_delivery d
         WHERE d.event_id = o.event_id AND d.status = 'DELIVERED' AND d.receiver_audit_ref IS NOT NULL) <> 2
""")
if undelivered != [["0"]]:
    sys.exit(2)

# 4. At least 1 early-pruning subject committed competing reset-password (4 SESSIONS_REVOKED -> sv=2, rv=5)
assert any(by_sub[s][0] == 2 and by_sub[s][1] == 5 and by_sub[s][2] == 4 for s in manifest["resetPrune"]), \
    f"no resetPrune subject showed competing SESSIONS_REVOKED before ACCOUNT_DELETED: {[by_sub[s] for s in manifest['resetPrune']]}"
# 5. At least 1 deferred-update subject committed competing reset-password (2 SESSIONS_REVOKED -> sv=2, rv=3)
assert any(by_sub[s][0] == 2 and by_sub[s][1] == 3 and by_sub[s][2] == 2 for s in manifest["resetDefer"]), \
    f"no resetDefer subject showed competing SESSIONS_REVOKED before ACCOUNT_DELETED: {[by_sub[s] for s in manifest['resetDefer']]}"
print("PASS PostgreSQL authoritative check: 18/18 race users DELETED, contiguous state/revocation versions, 2/2 DELIVERED per event, competing prune & defer SESSIONS_REVOKED observed before ACCOUNT_DELETED")
PY
  then
    race_sql_ok=1
    break
  fi
  sleep 1
done
[[ "$race_sql_ok" == 1 ]]

# Verify transactional rollback on outbox failure emits zero state/outbox/delivery rows and keeps user enabled.
docker exec -i "$db" psql -Xq -v ON_ERROR_STOP=1 -U keycloak -d keycloak <<'SQL'
SELECT id AS rb_subject FROM user_entity WHERE username='sec-outbox-rollback' AND realm_id=(SELECT id FROM realm WHERE name='cn-example') \gset
ALTER TABLE cn_security_event_outbox ADD CONSTRAINT e2e_reject_sec_rollback CHECK (subject <> :'rb_subject');
SQL
node "$runner/browser.mjs" --verify-rollback | tee -a "$artifacts/browser.log"
rb_counts=$(docker exec "$db" psql -XAt -U keycloak -d keycloak -c "
  WITH u AS (SELECT id FROM user_entity WHERE username='sec-outbox-rollback' AND realm_id=(SELECT id FROM realm WHERE name='cn-example'))
  SELECT (SELECT count(*) FROM cn_subject_security_state WHERE subject IN (SELECT id FROM u))
      || ',' || (SELECT count(*) FROM cn_security_event_outbox WHERE subject IN (SELECT id FROM u))
")
[[ "$rb_counts" == "0,0" ]]
docker logs "$db" 2>&1 | grep -F 'violates check constraint "e2e_reject_sec_rollback"' >/dev/null
docker exec "$db" psql -Xq -v ON_ERROR_STOP=1 -U keycloak -d keycloak -c "ALTER TABLE cn_security_event_outbox DROP CONSTRAINT e2e_reject_sec_rollback"

# Verify RR-001 live: cold-start invalid KC_CN_SECURITY_EVENT_TARGETS_FILE aborts Admin user disable cleanly (pure app exception, no DB constraint).
docker stop "$keycloak" >/dev/null
docker rm -v "$keycloak" >/dev/null
start_server -e KC_CN_SECURITY_EVENT_TARGETS_FILE=/run/cn-sec/targets-bad.json \
  -v "$secvol_bad:/run/cn-sec:ro" \
  "$image" start --optimized
node "$runner/browser.mjs" --verify-broken-config-abort | tee -a "$artifacts/browser.log"
badcfg_state=$(docker exec "$db" psql -XAt -U keycloak -d keycloak -c "
  SELECT CASE WHEN u.enabled THEN 'true' ELSE 'false' END || ',' ||
         (SELECT count(*) FROM cn_subject_security_state WHERE subject = u.id) || ',' ||
         (SELECT count(*) FROM cn_security_event_outbox WHERE subject = u.id)
  FROM user_entity u
  WHERE u.username='sec-outbox-rollback' AND u.realm_id=(SELECT id FROM realm WHERE name='cn-example')
")
[[ "$badcfg_state" == "true,0,0" ]]

# PostgreSQL accumulates deadlocks per database. The sandbox starts with an empty dedicated database.
deadlocks=$(docker exec "$db" psql -XAt -U keycloak -d keycloak -c "SELECT deadlocks FROM pg_stat_database WHERE datname=current_database()")
[[ "$deadlocks" == 0 ]]
if docker logs "$db" 2>&1 | grep -qi 'deadlock detected'; then
  echo "FAIL: PostgreSQL deadlock detected in logs" >&2
  exit 1
fi
shared_owners=$(docker exec "$db" psql -XAt -U keycloak -d keycloak -c "SELECT count(DISTINCT a.user_id) FROM user_attribute a JOIN user_entity u ON u.id=a.user_id JOIN realm r ON r.id=u.realm_id WHERE r.name='cn-example' AND a.name='phone_number' AND a.value='13900001300'")
[[ "$shared_owners" == 1 ]]
docker logs "$db" 2>&1 | grep -F 'violates check constraint "e2e_reject_revision"' >/dev/null
rollback_state=$(docker exec -i "$db" psql -XAt -v ON_ERROR_STOP=1 -U keycloak -d keycloak <<'SQL'
SELECT string_agg(a.name || '=' || a.value, ',' ORDER BY a.name)
FROM user_attribute a JOIN user_entity u ON u.id=a.user_id JOIN realm r ON r.id=u.realm_id
WHERE r.name='cn-example' AND u.username='unverified' AND a.name IN ('phone_number','phone_number_verified','cn_phone_rev');
SQL
)
[[ "$rollback_state" == "phone_number=13900001011,phone_number_verified=false" ]]
echo "PASS PostgreSQL pg_stat_database.deadlocks=0, 1 committed owner for contested phone, observed revision CHECK violation, Keycloak pool max=4" | tee "$artifacts/database.log"

docker kill --signal INT "$wire" >/dev/null
docker wait "$wire" >/dev/null
docker logs "$wire" > "$artifacts/capture.log" 2>&1
grep -q '^0 packets dropped by kernel' "$artifacts/capture.log"
docker cp "$wire:/tmp/keycloak-cn-dns.pcap" "$artifacts/dns.pcap"
docker run --rm --network none -v "$artifacts:/evidence:ro" nicolaka/netshoot:v0.15 \
  tcpdump -nn -vv -T domain -r /evidence/dns.pcap > "$artifacts/dns.txt" 2>/dev/null
python3 "$here/verify-dns.py" "$artifacts/dns.txt" | tee "$artifacts/network.log"

screenshots=("$artifacts/screenshots/"*.png)
[[ ${#screenshots[@]} -eq 7 ]]
mkdir -p "$shots"
cp "${screenshots[@]}" "$shots/"
printf 'PASS 7 current screenshots published to %s\n' "$shots"
