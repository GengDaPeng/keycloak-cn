import { copyFile, rm } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwind from "@tailwindcss/vite";
import { keycloakify } from "keycloakify/vite-plugin";

export default defineConfig({
    resolve: { alias: { "@": fileURLToPath(new URL("./src", import.meta.url)) } },
    plugins: [
        react(),
        tailwind(),
        keycloakify({
            themeName: "keycloak-cn",
            groupId: "io.github.gengdapeng",
            artifactId: "keycloak-cn-theme",
            accountThemeImplementation: "none",
            keycloakVersionTargets: { "22-to-25": false, "all-other-versions": "keycloak-cn-theme.jar" },
            kcContextExclusionsFtl: "./context-exclusions.ftl",
            async postBuild({ projectDirPath }) {
                // Keycloakify ships legacy PatternFly assets even with doUseDefaultCss=false.
                const resources = "theme/keycloak-cn/login/resources";
                for (const asset of ["css", "img", "resources-common"]) {
                    await rm(resources + "/" + asset, { recursive: true });
                }
                // Vendored verbatim from org.keycloak:keycloak-themes:26.8.2
                // (theme/base/login/resources/js/authChecker.js), including wallet polling.
                await copyFile(
                    projectDirPath + "/src/login/upstream/authChecker.js",
                    resources + "/js/authChecker.js",
                );
            },
        }),
    ],
});
