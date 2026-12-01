import { useEffect, type ReactNode } from "react";
import { Globe, RotateCcw } from "lucide-react";
import type { TemplateProps } from "keycloakify/login/TemplateProps";
import { useInitialize } from "keycloakify/login/Template.useInitialize";
import { useSetClassName } from "keycloakify/tools/useSetClassName";
import { Button } from "@/components/ui/button";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { BrandPanel } from "./Brand";
import { Notice } from "./Fields";
import { methodsFor } from "./Methods";
import type { KcContext } from "./KcContext";
import type { I18n } from "./i18n";

export function FormHeading({ title, description }: { title: ReactNode; description?: ReactNode }) {
    return (
        <header className="flex flex-col items-center gap-1 text-center">
            <h1 id="kc-page-title" className="text-2xl font-bold">{title}</h1>
            {description && <p className="text-sm text-balance text-muted-foreground">{description}</p>}
        </header>
    );
}

export default function Template({
    kcContext: ctx,
    i18n,
    children,
    headerNode,
    loginAction,
    documentTitle,
    bodyClassName,
    displayRequiredFields,
    displayMessage = true,
    displayInfo,
    infoNode,
    socialProvidersNode,
}: TemplateProps<KcContext, I18n> & { loginAction?: string }) {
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
    const methods = methodsFor(ctx);
    return (
        <div className="grid min-h-svh max-lg:grid-rows-[auto_1fr] lg:grid-cols-2">
            <BrandPanel loginUrl={url.loginUrl} resourcesPath={url.resourcesPath} i18n={i18n} />
            <main className="work relative flex flex-col gap-4 p-6 md:p-10">
                {enabledLanguages.length > 1 && (
                    <div className="flex justify-end">
                        <Select value={currentLanguage.languageTag} onValueChange={(tag) => {
                            const lang = enabledLanguages.find((item) => item.languageTag === tag);
                            if (lang) location.assign(lang.href);
                        }}>
                            <SelectTrigger size="sm" aria-label={msgStr("languages")}>
                                <Globe />
                                <SelectValue />
                            </SelectTrigger>
                            <SelectContent position="popper" align="end">
                                <SelectGroup>
                                    {enabledLanguages.map((lang) => (
                                        <SelectItem key={lang.languageTag} value={lang.languageTag}>
                                            {lang.languageTag === "zh-CN" ? "中文 (简体)" : lang.label}
                                        </SelectItem>
                                    ))}
                                </SelectGroup>
                            </SelectContent>
                        </Select>
                    </div>
                )}
                <div className="flex flex-1 items-start justify-center pt-6 lg:pt-[clamp(3.5rem,14vh,9rem)]">
                    <div className="panel flex w-full max-w-xs flex-col gap-6 wrap-anywhere">
                        {headerNode && <FormHeading title={headerNode} />}
                        {displayRequiredFields && (
                            <span className="text-center text-xs text-muted-foreground">* {msg("requiredFields")}</span>
                        )}
                        {auth?.showUsername && !auth.showResetCredentials && (
                            <div className="flex items-center justify-center gap-2" id="kc-username">
                                <span id="kc-attempted-username">{auth.attemptedUsername}</span>
                                <Button asChild variant="ghost" size="icon-sm">
                                    <a id="reset-login" href={url.loginRestartFlowUrl} aria-label={msgStr("restartLoginTooltip")}>
                                        <RotateCcw />
                                    </a>
                                </Button>
                            </div>
                        )}
                        {displayMessage && message && (message.type !== "warning" || !ctx.isAppInitiatedAction) && (
                            <Notice {...message} />
                        )}
                        {methods && <form id="cn-switch-method" hidden method="post" action={loginAction ?? url.loginAction} />}
                        {children}
                        {auth?.showTryAnotherWayLink && (methods?.more ?? true) && (
                            <form action={loginAction ?? url.loginAction} method="post" className="text-center">
                                <Button variant="link" name="tryAnotherWay" value="on">{msg("doTryAnotherWay")}</Button>
                            </form>
                        )}
                        {socialProvidersNode}
                        {displayInfo && <div id="kc-info" className="text-center text-sm text-muted-foreground">{infoNode}</div>}
                    </div>
                </div>
            </main>
        </div>
    );
}
