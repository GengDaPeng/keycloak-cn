import { useRef } from "react";
import type { KcContext as Base } from "keycloakify/login/KcContext";
import { Button } from "@/components/ui/button";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { FieldSeparator } from "@/components/ui/field";
import type { KcContext } from "./KcContext";
import type { I18n } from "./i18n";

export function methodsFor(ctx: KcContext) {
    if (ctx.pageId !== "login.ftl" && ctx.pageId !== "cn-phone-login.ftl") return;
    const choices = ctx.auth?.authenticationSelections ?? [];
    const find = (id: string) => choices.find((item) => item.providerId === id)?.authExecId;
    const password = find("auth-username-password-form"),
        sms = find("cn-phone-otp");
    if (password && sms) return { password, sms, more: choices.length > 2 };
}
export function MethodTabs({ ctx, i18n, busy }: { ctx: KcContext; i18n: I18n; busy?: boolean }) {
    const field = useRef<HTMLInputElement>(null);
    const methods = methodsFor(ctx);
    if (!methods) return null;
    return (
        <>
            <input form="cn-switch-method" ref={field} type="hidden" name="authenticationExecution" />
            <Tabs
                id="cn-methods"
                activationMode="manual"
                value={ctx.pageId === "login.ftl" ? methods.password : methods.sms}
                onValueChange={(id) => {
                    if (busy || !field.current) return;
                    field.current.value = id;
                    field.current.form?.requestSubmit();
                }}
            >
                <TabsList className="w-full" aria-label={i18n.msgStr("cnLoginMethods")}>
                    <TabsTrigger value={methods.password} disabled={busy}>{i18n.msg("cnPasswordTab")}</TabsTrigger>
                    <TabsTrigger value={methods.sms} disabled={busy}>{i18n.msg("cnSmsTab")}</TabsTrigger>
                </TabsList>
            </Tabs>
        </>
    );
}
const providers = {
    wechat: "cnIdp_wechat",
    dingtalk: "cnIdp_dingtalk",
    wecom: "cnIdp_wecom",
    feishu: "cnIdp_feishu",
} as const;
function known(value: string): value is keyof typeof providers {
    return Object.hasOwn(providers, value);
}

export function Social({
    social,
    sessionLink,
    busy,
    resourcesPath,
    i18n,
}: {
    social?: Base.Login["social"];
    sessionLink?: (href: string) => string;
    busy?: boolean;
    resourcesPath: string;
    i18n: I18n;
}) {
    if (!social?.providers?.length) return null;
    return (
        <>
            <FieldSeparator>{i18n.msg("cnOtherSignIn")}</FieldSeparator>
            <ul aria-label={i18n.msgStr("cnOtherSignIn")} className="social grid grid-cols-2 gap-2">
                {social.providers.map((p) => {
                    const brand = known(p.alias) ? p.alias : known(p.providerId) ? p.providerId : undefined;
                    const label =
                        (!p.displayName || p.displayName === p.alias) && brand
                            ? i18n.msgStr(providers[brand])
                            : p.displayName || p.alias;
                    return (
                        <li key={p.alias}>
                            <Button asChild variant="outline" className="w-full">
                                <a inert={busy} href={sessionLink ? sessionLink(p.loginUrl) : p.loginUrl} id={"social-" + p.alias}>
                                    <svg aria-hidden="true">
                                        <use href={resourcesPath + "/dist/symbols.svg#" + (brand ?? "link")} />
                                    </svg>
                                    {label}
                                </a>
                            </Button>
                        </li>
                    );
                })}
            </ul>
        </>
    );
}
