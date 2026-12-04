"""Check the actual distribution archives, including constant pools in compressed .class files."""
from hashlib import sha256
from pathlib import Path
import json
import sys
from xml.etree import ElementTree
from zipfile import ZipFile

folder, license_file = map(Path, sys.argv[1:3])
upstream = Path(sys.argv[3]) if len(sys.argv) > 3 else None
license_text = license_file.read_bytes()
root = Path(__file__).resolve().parents[2]
version = ElementTree.parse(root / "pom.xml").getroot().findtext("{*}version")
main_sources = root / "spi/src/main/java"
production_classes = {p.relative_to(main_sources).with_suffix("").as_posix() for p in main_sources.rglob("*.java")}
for module in ("spi", "theme"):
    archive = folder / f"keycloak-cn-{module}.jar"
    with ZipFile(archive) as jar:
        if jar.read("META-INF/LICENSE") != license_text:
            raise SystemExit(f"{archive.name}: LICENSE mismatch")
        if module == "theme":
            expected = {"themes": [{"name": "keycloak-cn", "types": ["login"]}]}
            if json.loads(jar.read("META-INF/keycloak-themes.json")) != expected:
                raise SystemExit("Unexpected Keycloak theme registration")
            login = "theme/keycloak-cn/login/"
            pages = {p[len(login):] for p in jar.namelist() if p.startswith(login) and p.endswith(".ftl")}
            required = {"cn-phone-login.ftl", "cn-phone-consent.ftl", "cn-local-captcha.ftl", "login.ftl", "login-reset-password.ftl",
                        "terms.ftl", "login-verify-email.ftl", "login-otp.ftl", "login-oid4vp.ftl", "oid4vc-credential-offer.ftl"}
            if len(pages) < 40 or not required <= pages:
                raise SystemExit("Missing login pages: " + str(required - pages))
            if upstream:
                with ZipFile(upstream) as native:
                    native_pages = {Path(n).name for n in native.namelist()
                                    if n.startswith(("theme/base/login/", "theme/keycloak.v2/login/")) and n.endswith(".ftl")
                                    and (b"@layout.registrationLayout" in native.read(n)
                                         or Path(n).name in {"saml-post-form.ftl", "frontchannel-logout.ftl"})}
                if not native_pages:
                    raise SystemExit("No native Keycloak login pages found in " + str(upstream))
                if not native_pages <= pages:
                    raise SystemExit("Keycloak distribution has uncovered pages: " + str(native_pages - pages))
                print(f"PASS all {len(native_pages)} login pages in the running Keycloak distribution covered")
            for page in ("login-idp-link-confirm.ftl", "login-idp-link-email.ftl"):
                template = jar.read(login + page)
                guard = b'(path?size == 0 && key == "identityProviderBrokerCtx") || (areSamePath(path, ["brokerContext"]) && key != "username")>'
                if guard + b"\n    <#continue>" not in template:
                    raise SystemExit(f"{page}: missing broker context exclusion")
            print("PASS both packaged broker link templates exclude the raw context and expose only the username")
            for page in pages:
                template = jar.read(login + page)
                if ('"themeVersion": "' + version + '"').encode() not in template:
                    raise SystemExit(f"{page}: theme version differs from release POM")
                if b"window.kcContext = kcContext" not in template:
                    raise SystemExit(f"{page}: missing Keycloakify entry point")
            print(f"PASS keycloak-cn registered with {len(pages)} Keycloakify login templates")
        for name in jar.namelist():
            if name.endswith(".class"):
                top_level = name.removesuffix(".class").split("$", 1)[0]
                if module != "spi" or top_level not in production_classes:
                    raise SystemExit(f"{archive.name}: class outside production sources: {name}")
            if (name.endswith(".jar") or name.startswith(("org/junit/", "META-INF/maven-surefire/"))
                    or "/fixture/" in name or "FixtureCaptchaGenerator" in name or
                    name == "META-INF/services/io.github.gengdapeng.keycloakcn.CaptchaCodeGenerator" or
                    b"KC_CN_TEST_CAPTCHA_HMAC_KEY" in jar.read(name)):
                raise SystemExit(f"{archive.name}: sandbox code or configuration in {name}")
    print(f"PASS {archive.name} bytes={archive.stat().st_size} sha256={sha256(archive.read_bytes()).hexdigest()}")
print(f"PASS production classes only, CAPTCHA fixture isolated, both licenses sha256={sha256(license_text).hexdigest()}")
