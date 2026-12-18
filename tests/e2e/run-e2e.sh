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
sec_vol="$prefix-sec"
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
  if docker network inspect "$network" >/dev/null 2>&1; then
    docker network rm "$network" >/dev/null || result=1
  fi
  if docker volume inspect "$sec_vol" >/dev/null 2>&1; then
    docker volume rm -f "$sec_vol" >/dev/null || result=1
  fi
  # Remove transient credentials and dependencies on both success and failure.
  if ! python3 - "$artifacts" <<'PYTHON'
from pathlib import Path
from shutil import rmtree
import sys
root = Path(sys.argv[1])
(root / "cn-example-realm.json").unlink(missing_ok=True)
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
openssl genpkey -algorithm ED25519 -out "$TMPDIR/secevent.key" 2>/dev/null
openssl pkey -in "$TMPDIR/secevent.key" -pubout -out "$TMPDIR/secevent.pub" 2>/dev/null
export E2E_SECEVENT_PUBKEY_PEM
E2E_SECEVENT_PUBKEY_PEM=$(cat "$TMPDIR/secevent.pub")
docker volume create "$sec_vol" >/dev/null
docker run --rm -i --network none -v "$sec_vol:/run/cn-sec" -v "$TMPDIR:/tmpin:ro" python:3.12-slim python3 - <<'PY'
import json, os
from pathlib import Path
priv = Path("/tmpin/secevent.key").read_text(encoding="utf-8")
key_doc = {"version": 1, "kid": "e2e-secevent-ed25519", "alg": "EdDSA", "privateKeyPem": priv}
targets_doc = {
    "version": 1,
    "realms": {
        "cn-example": {
            "sourceRef": "kc-e2e-main",
            "issuer": "https://idp.e2e.test/realms/cn-example",
            "targets": [
                {
                    "targetId": "PLATFORM",
                    "audienceOrigin": "https://platform.e2e.test",
                    "endpointUrl": "http://mock:9000/mock/security-events/platform",
                },
                {
                    "targetId": "org_0123456789abcdef01234567",
                    "audienceOrigin": "https://school-a.e2e.test",
                    "endpointUrl": "http://mock:9000/mock/security-events/school-a",
                },
            ],
        }
    },
}
for name, doc in [("signing-key.json", key_doc), ("targets.json", targets_doc)]:
    p = Path("/run/cn-sec") / name
    p.write_text(json.dumps(doc), encoding="utf-8")
    os.chown(p, 1000, 0)
    os.chmod(p, 0o600)
assert (Path("/run/cn-sec/signing-key.json")).stat().st_size > 0
assert (Path("/run/cn-sec/targets.json")).stat().st_size > 0
PY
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
  -e KC_CN_SECURITY_EVENT_POLL_INTERVAL_MS=500 \
  -v "$sec_vol:/run/cn-sec:ro" \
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
# Inject one database failure after the phone and verification flag have been written,
# plus one security-event outbox failure for the disposable rollback-test account.
docker exec -i "$db" psql -Xq -v ON_ERROR_STOP=1 -U keycloak -d keycloak <<'SQL'
SELECT id AS test_subject FROM user_entity WHERE username='unverified' AND realm_id=(SELECT id FROM realm WHERE name='cn-example') \gset
ALTER TABLE user_attribute ADD CONSTRAINT e2e_reject_revision CHECK (user_id <> :'test_subject' OR name <> 'cn_phone_rev');
SELECT id AS secevt_rollback_subject FROM user_entity WHERE username='secevt-rollback' AND realm_id=(SELECT id FROM realm WHERE name='cn-example') \gset
ALTER TABLE cn_security_event_outbox ADD CONSTRAINT e2e_reject_secevt_rollback CHECK (subject <> :'secevt_rollback_subject');
SQL
E2E_SCREENSHOT_DIR="$artifacts/screenshots" node "$runner/browser.mjs" | tee "$artifacts/browser.log"
# Simulate >300s offline outage for secevt-offline delivery to school-a and verify fresh re-signing on recovery.
docker exec -i "$db" psql -Xq -v ON_ERROR_STOP=1 -U keycloak -d keycloak <<'SQL'
SELECT id AS secevt_offline_subject FROM user_entity WHERE username='secevt-offline' AND realm_id=(SELECT id FROM realm WHERE name='cn-example') \gset
UPDATE cn_security_event_outbox
SET occurred_at_sec = occurred_at_sec - 360, created_at = created_at - 360000
WHERE subject = :'secevt_offline_subject';
UPDATE cn_security_event_delivery
SET next_attempt_at = 0, locked_until = NULL
WHERE target_id = 'org_0123456789abcdef01234567' AND status <> 'DELIVERED'
  AND event_id IN (SELECT event_id FROM cn_security_event_outbox WHERE subject = :'secevt_offline_subject');
SQL
node "$runner/browser.mjs" --verify-offline-recovery | tee -a "$artifacts/browser.log"

# PostgreSQL accumulates deadlocks per database. The sandbox starts with an empty dedicated database.
deadlocks=$(docker exec "$db" psql -XAt -U keycloak -d keycloak -c "SELECT deadlocks FROM pg_stat_database WHERE datname=current_database()")
[[ "$deadlocks" == 0 ]]
native_triggers=$(docker exec "$db" psql -XAt -U keycloak -d keycloak -c "SELECT count(*) FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid WHERE NOT t.tgisinternal AND c.relname IN ('user_entity','credential')")
[[ "$native_triggers" == 0 ]]
secevt_rb_rows=$(docker exec "$db" psql -XAt -U keycloak -d keycloak -c "SELECT count(*) FROM cn_subject_security_state s JOIN user_entity u ON u.id=s.subject WHERE u.username='secevt-rollback'")
[[ "$secevt_rb_rows" == 0 ]]
docker logs "$db" 2>&1 | grep -F 'violates check constraint "e2e_reject_secevt_rollback"' >/dev/null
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
