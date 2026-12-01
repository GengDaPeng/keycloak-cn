import { useRef } from "react";
import type { KcContext as Base } from "keycloakify/login/KcContext";
import { Button } from "@/components/ui/button";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Separator } from "@/components/ui/separator";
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
export function MethodTabs({ ctx, i18n }: { ctx: KcContext; i18n: I18n }) {
    const field = useRef<HTMLInputElement>(null);
    const methods = methodsFor(ctx);
    if (!methods) return null;
    return (
        <form id="cn-methods" method="post" action={ctx.url.loginAction}>
            <input ref={field} type="hidden" name="authenticationExecution" />
            <Tabs
                activationMode="manual"
                value={ctx.pageId === "login.ftl" ? methods.password : methods.sms}
                onValueChange={(id) => {
                    if (!field.current) return;
                    field.current.value = id;
                    field.current.form?.requestSubmit();
                }}
            >
                <TabsList className="w-full" aria-label={i18n.msgStr("cnLoginMethods")}>
                    <TabsTrigger value={methods.password}>{i18n.msg("cnPasswordTab")}</TabsTrigger>
                    <TabsTrigger value={methods.sms}>{i18n.msg("cnSmsTab")}</TabsTrigger>
                </TabsList>
            </Tabs>
        </form>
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
    resourcesPath,
    i18n,
}: {
    social?: Base.Login["social"];
    resourcesPath: string;
    i18n: I18n;
}) {
    if (!social?.providers?.length) return null;
    return (
        <section className="social space-y-3" aria-label={i18n.msgStr("cnOtherSignIn")}>
            <div className="flex items-center gap-3 text-xs text-muted-foreground">
                <Separator className="flex-1" />
                {i18n.msg("cnOtherSignIn")}
                <Separator className="flex-1" />
            </div>
            <ul className="grid grid-cols-2 gap-2">
                {social.providers.map((p) => {
                    const brand = known(p.alias) ? p.alias : known(p.providerId) ? p.providerId : undefined;
                    const label =
                        (!p.displayName || p.displayName === p.alias) && brand
                            ? i18n.msgStr(providers[brand])
                            : p.displayName || p.alias;
                    return (
                        <li key={p.alias}>
                            <Button asChild variant="outline" className="w-full">
                                <a href={p.loginUrl} id={"social-" + p.alias}>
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
        </section>
    );
}
