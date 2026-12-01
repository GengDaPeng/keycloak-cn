"""Check the actual distribution archives, including constant pools in compressed .class files."""
from hashlib import sha256
from pathlib import Path
import sys
from zipfile import ZipFile

folder, license_file = map(Path, sys.argv[1:])
license_text = license_file.read_bytes()
main_sources = Path(__file__).resolve().parents[2] / "spi/src/main/java"
production_classes = {p.relative_to(main_sources).with_suffix("").as_posix() for p in main_sources.rglob("*.java")}
for module in ("spi", "theme"):
    archive = folder / f"keycloak-cn-{module}.jar"
    with ZipFile(archive) as jar:
        if jar.read("META-INF/LICENSE") != license_text:
            raise SystemExit(f"{archive.name}: LICENSE mismatch")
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
