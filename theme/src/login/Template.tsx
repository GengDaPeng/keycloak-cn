import { useEffect, type ReactNode } from "react";
import { Globe, RotateCcw } from "lucide-react";
import type { TemplateProps } from "keycloakify/login/TemplateProps";
import { useInitialize } from "keycloakify/login/Template.useInitialize";
import { useSetClassName } from "keycloakify/tools/useSetClassName";
import { Button } from "@/components/ui/button";
import { BrandPanel } from "./Brand";
import { Notice } from "./Fields";
import { methodsFor } from "./Methods";
import type { KcContext } from "./KcContext";
import type { I18n } from "./i18n";

export default function Template({
    kcContext: ctx,
    i18n,
    children,
    headerNode,
    description,
    documentTitle,
    bodyClassName,
    displayRequiredFields,
    displayMessage = true,
    displayInfo,
    infoNode,
    socialProvidersNode,
}: TemplateProps<KcContext, I18n> & { description?: ReactNode }) {
    const { url, auth, message } = ctx;
    const { msg, msgStr, currentLanguage, enabledLanguages } = i18n;
    useEffect(() => {
        document.title = documentTitle ?? msgStr("loginTitle", ctx.realm.displayName || ctx.realm.name);
        document.documentElement.lang = currentLanguage.languageTag;
        document.documentElement.dir = ctx.locale?.rtl ? "rtl" : "ltr";
        const media = matchMedia("(prefers-color-scheme: dark)");
        const sync = () => document.documentElement.classList.toggle("dark", media.matches);
        sync();
        media.addEventListener("change", sync);
        return () => media.removeEventListener("change", sync);
    }, [documentTitle, msgStr, ctx.realm, currentLanguage.languageTag, ctx.locale?.rtl]);
    useSetClassName({ qualifiedName: "body", className: bodyClassName ?? "" });
    const { isReadyToRender } = useInitialize({
        kcContext: ctx,
        doUseDefaultCss: false,
    });
    if (!isReadyToRender) return null;
    return (
        <div className="shell">
            <BrandPanel loginUrl={url.loginUrl} resourcesPath={url.resourcesPath} i18n={i18n} />
            <main className="work relative">
                {enabledLanguages.length > 1 && (
                    <label className="locale inline-flex items-center gap-1.5 text-xs text-muted-foreground">
                        <Globe size={14} />
                        <select
                            aria-label={msgStr("languages")}
                            value={currentLanguage.languageTag}
                            onChange={(event) => {
                                const lang = enabledLanguages.find(
                                    (item) => item.languageTag === event.target.value,
                                );
                                if (lang) location.assign(lang.href);
                            }}
                        >
                            {enabledLanguages.map((lang) => (
                                <option value={lang.languageTag} key={lang.languageTag}>
                                    {lang.label}
                                </option>
                            ))}
                        </select>
                    </label>
                )}
                <article className="panel grid w-full max-w-xs gap-6">
                    <header className="grid gap-2 text-center">
                        <h1 id="kc-page-title" className="text-2xl leading-tight font-bold tracking-tight">
                            {headerNode}
                        </h1>
                        {description && <p className="text-sm text-muted-foreground">{description}</p>}
                        {displayRequiredFields && (
                            <span className="text-xs text-muted-foreground">* {msg("requiredFields")}</span>
                        )}
                        {auth?.showUsername && !auth.showResetCredentials && (
                            <div className="flex items-center justify-center gap-2" id="kc-username">
                                <span id="kc-attempted-username">{auth.attemptedUsername}</span>
                                <Button asChild variant="ghost" size="icon-sm">
                                    <a
                                        id="reset-login"
                                        href={url.loginRestartFlowUrl}
                                        aria-label={msgStr("restartLoginTooltip")}
                                    >
                                        <RotateCcw />
                                    </a>
                                </Button>
                            </div>
                        )}
                    </header>
                    {displayMessage && message && (message.type !== "warning" || !ctx.isAppInitiatedAction) && (
                        <Notice {...message} />
                    )}
                    {children}
                    {auth?.showTryAnotherWayLink && (methodsFor(ctx)?.more ?? true) && (
                        <form action={url.loginAction} method="post" className="text-center">
                            <Button variant="link" name="tryAnotherWay" value="on">
                                {msg("doTryAnotherWay")}
                            </Button>
                        </form>
                    )}
                    {socialProvidersNode}
                    {displayInfo && (
                        <div id="kc-info" className="text-center text-sm text-muted-foreground">
                            {infoNode}
                        </div>
                    )}
                </article>
            </main>
        </div>
    );
}
