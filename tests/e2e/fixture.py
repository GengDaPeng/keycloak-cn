import hmac
import json
import os
import sys
from pathlib import Path

root = Path(__file__).resolve().parents[2]
realm = json.loads((root / "examples/realm-cn-example.json").read_text(encoding="utf-8"))
origin = os.environ["E2E_ORIGIN"]
password = os.environ["E2E_USER_PASSWORD"]
realm["adminEventsEnabled"] = False
realm["adminEventsDetailsEnabled"] = False
realm["sslRequired"] = "none"
realm["resetPasswordAllowed"] = True
realm["users"][0]["credentials"][0]["value"] = password
for username, phone, temporary in [
    *((f"pool-{i}", f"1390000110{i}", False) for i in range(6)),
    ("sms-only", "13900001981", False),
    ("second", "13900001002", False),
    ("locked", "13900001003", False),
    ("first-login", "13900001004", True),
    ("unverified", "13900001011", False),
    ("inactive", "13900001012", False),
    ("revoked", "13900001013", False),
    ("quota-a", "13900001021", False),
    ("quota-b", "13900001022", False),
    ("quota-c", "13900001023", False),
    ("app-member", "13900001701", False),
    ("app-inactive", "13900001702", False),
    ("app-unverified", "13900001703", False),
    ("sms-nopass", "13900001888", False),
    ("sms-nopass-sso", "13900001889", False),
    ("sms-nopass-race", "13900001892", False),
    ("sec-member", "13900001890", False),
    ("sec-existing", "13900001891", False),
    ("sec-outbox-user", "13900001893", False),
    ("sec-outbox-offline", "13900001894", False),
    ("sec-outbox-quarantine", "13900001895", False),
    ("sec-outbox-rollback", "13900001896", False),
    ("viewer", "13900001014", False),
    ("duplicate-one", "13900001006", False),
    ("duplicate-two", "13900001006", False),
]:
    realm["users"].append({
        "username": username, "enabled": username not in {"inactive", "app-inactive"}, "firstName": "Test", "lastName": username,
        "requiredActions": ["UPDATE_PASSWORD"] if temporary else [],
        "email": f"{username}@example.test",
        "attributes": {"phone_number": [phone], "phone_number_verified": ["false" if username in {"unverified", "app-unverified"} else "true"]},
        "credentials": [] if username.startswith("sms-nopass") else [{"type": "password", "value": password, "temporary": temporary}],
    })

viewer = next(user for user in realm["users"] if user["username"] == "viewer")
viewer["clientRoles"] = {"realm-management": ["view-realm"]}
sec_member = next(user for user in realm["users"] if user["username"] == "sec-member")
sec_member["realmRoles"] = ["offline_access"]
realm["accessTokenLifespan"] = 900
realm["smtpServer"] = {"host": "mock", "port": "1025", "from": "identity@example.test"}
realm["webAuthnPolicyPasswordlessPasskeysEnabled"] = False

realm["attributes"] = {
    "cn_sms_max_sends_per_ip": "50",
    "cn_sms_provider": "aliyun",
    "cn_sms_endpoint": "http://mock:9000/mock/aliyun",
    "cn_sms_sign_name": "本地 E2E + 品牌",
    "cn_sms_template_code": "SMS_E2E",
    "cn_app_auth_clients": "app-bff, app-bff-peer, app-no-aud",
    "cn_account_security_clients": "app-bff",
    "cn_account_security_target_clients": "jwxt-browser",
    "cn_own_phone_clients": "cn-e2e",
    "cn_own_phone_audience": "cn-own-phone",
}

realm["authenticationFlows"] += [
    {
        "alias": "cn-e2e-first-broker", "providerId": "basic-flow", "topLevel": True,
        "authenticationExecutions": [
            {"authenticator": "idp-create-user-if-unique", "requirement": "REQUIRED", "priority": 10},
        ],
    },
    {
        "alias": "cn-e2e-link", "providerId": "basic-flow", "topLevel": True,
        "authenticationExecutions": [
            {"authenticator": "idp-create-user-if-unique", "requirement": "ALTERNATIVE", "priority": 10},
            {"flowAlias": "cn-e2e-link-existing", "authenticatorFlow": True, "requirement": "ALTERNATIVE", "priority": 20},
        ],
    },
    {
        "alias": "cn-e2e-link-existing", "providerId": "basic-flow", "topLevel": False,
        "authenticationExecutions": [
            {"authenticator": "idp-confirm-link", "requirement": "REQUIRED", "priority": 10},
            {"authenticator": "idp-email-verification", "requirement": "DISABLED", "priority": 15},
            {"authenticator": "idp-username-password-form", "requirement": "REQUIRED", "priority": 20},
        ],
    },
    {
        "id": "77dd5091-e8bd-48a6-9b04-422aa3a2bb98", "alias": "cn-e2e-captcha", "providerId": "basic-flow", "topLevel": True,
        "authenticationExecutions": [
            {"authenticator": "cn-local-captcha", "requirement": "REQUIRED", "priority": 10},
            {"authenticator": "auth-username-password-form", "requirement": "REQUIRED", "priority": 20},
        ],
    },
]

for alias, providers in [
    ("cn-e2e-sms-only", ["cn-phone-otp"]),
    ("cn-e2e-legacy", ["auth-username-password-form", "cn-phone-otp"]),
]:
    realm["authenticationFlows"].append({
        "id": alias, "alias": alias, "providerId": "basic-flow", "topLevel": True,
        "authenticationExecutions": [
            {"authenticator": provider, "requirement": "REQUIRED" if len(providers) == 1 else "ALTERNATIVE",
             "priority": 10 * (i + 1)} for i, provider in enumerate(providers)
        ],
    })
client_flows = {f["alias"]: f["id"] for f in realm["authenticationFlows"] if "id" in f}

realm["clients"] = []
for client, audience in [("cn-e2e", True), ("cn-e2e-forbidden", True), ("cn-e2e-no-aud", False), *((alias, False) for alias in client_flows)]:
    item = {
        "clientId": client, "enabled": True, "publicClient": True, "protocol": "openid-connect",
        "standardFlowEnabled": True, "directAccessGrantsEnabled": False,
        "redirectUris": [origin + "/app"], "baseUrl": origin + "/app",
        "attributes": {"pkce.code.challenge.method": "S256", "id.token.signed.response.alg": "RS256"},
    }
    if client in client_flows:
        item["authenticationFlowBindingOverrides"] = {"browser": client_flows[client]}
    if audience:
        item["protocolMappers"] = [{
            "name": "Own phone audience", "protocol": "openid-connect", "protocolMapper": "oidc-audience-mapper",
            "config": {"included.custom.audience": "cn-own-phone", "access.token.claim": "true", "id.token.claim": "false"},
        }]
    realm["clients"].append(item)

# A human and the service account can both obtain the same audience from app-bff in this fixture.
for client in ("app-bff", "app-bff-peer", "app-forbidden", "app-no-aud"):
    item = {
        "clientId": client, "enabled": True, "publicClient": False, "protocol": "openid-connect",
        "clientAuthenticatorType": "client-secret", "serviceAccountsEnabled": True,
        "secret": hmac.digest(os.environ["E2E_FIXTURE"].encode(), client.encode(), "sha256").hex(),
        "standardFlowEnabled": False, "directAccessGrantsEnabled": client == "app-bff",
    }
    if client != "app-no-aud":
        item["protocolMappers"] = [
            {
                "name": "App auth audience", "protocol": "openid-connect", "protocolMapper": "oidc-audience-mapper",
                "config": {"included.custom.audience": "cn-app-auth", "access.token.claim": "true", "id.token.claim": "false"},
            },
            {
                "name": "Account security audience", "protocol": "openid-connect", "protocolMapper": "oidc-audience-mapper",
                "config": {"included.custom.audience": "cn-account-security", "access.token.claim": "true", "id.token.claim": "false"},
            },
        ]
    realm["clients"].append(item)
    realm["users"].append({"username": "service-account-" + client, "enabled": True, "serviceAccountClientId": client})

# Confidential authorization-code browser client for ticketed platform security actions (design §3.4).
realm["clients"].append({
    "clientId": "jwxt-browser", "enabled": True, "publicClient": False, "protocol": "openid-connect",
    "clientAuthenticatorType": "client-secret",
    "secret": hmac.digest(os.environ["E2E_FIXTURE"].encode(), b"jwxt-browser", "sha256").hex(),
    "standardFlowEnabled": True, "directAccessGrantsEnabled": False, "serviceAccountsEnabled": False,
    "redirectUris": [origin + "/app"], "baseUrl": origin + "/app",
    "attributes": {"pkce.code.challenge.method": "S256", "id.token.signed.response.alg": "RS256"},
})

Path(sys.argv[1]).write_text(json.dumps(realm, ensure_ascii=False), encoding="utf-8")
