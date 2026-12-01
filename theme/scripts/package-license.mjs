// Keycloakify creates META-INF itself. Add notices after its final Maven packaging step.
import { execFileSync } from "node:child_process";
import { copyFileSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
const meta = "dist_keycloak/license/META-INF";
mkdirSync(meta, { recursive: true });
copyFileSync("../LICENSE", join(meta, "LICENSE"));
const packages = JSON.parse(readFileSync("package-lock.json")).packages;
const notices = [
    readFileSync("licenses/shadcn-ui.txt", "utf8"),
    readFileSync("node_modules/tw-animate-css/LICENSE", "utf8"),
];
for (const [folder, info] of Object.entries(packages)) {
    if (!folder || info.dev || info.optional) continue;
    const files = readdirSync(folder).filter((name) => /^(license|licence|notice)([.-]|$)/i.test(name));
    for (const file of files) notices.push(folder + "\n" + readFileSync(join(folder, file), "utf8"));
}
writeFileSync(join(meta, "THIRD-PARTY-NOTICES"), notices.join("\n\n"));
execFileSync("jar", [
    "--update",
    "--file",
    "dist_keycloak/keycloak-cn-theme.jar",
    "-C",
    "dist_keycloak/license",
    "META-INF",
]);
