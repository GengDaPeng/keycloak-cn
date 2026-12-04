import { useState } from "react";
import { flushSync } from "react-dom";
import { kcSanitize } from "keycloakify/lib/kcSanitize";
import { useScript } from "keycloakify/login/pages/Login.useScript";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Field, FieldDescription, FieldError, FieldGroup, FieldLabel } from "@/components/ui/field";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { cn } from "@/lib/utils";
import { useCaptchaAction } from "../useCaptchaAction";
import { PhoneOtpFields } from "../PhoneOtpFields";
import Template, { FormHeading } from "../Template";
import { CheckField, Notice, PasswordInput } from "../Fields";
import { MethodTabs, Social } from "../Methods";
import type { Page } from "../KcContext";

export default function Login({ kcContext, i18n }: Page<"login.ftl">) {
    const {
        social,
        realm,
        url,
        usernameHidden,
        login,
        auth,
        registrationDisabled,
        messagesPerField,
        enableWebAuthnConditionalUI,
        authenticators,
    } = kcContext;
    const { msg, msgStr } = i18n;
    const action = useCaptchaAction(kcContext, i18n);
    const initialTab = kcContext.cnActiveTab ?? "password";
    const [activeTab, setActiveTab] = useState<string>(initialTab);
    const mismatch = kcContext.cnAccountMismatch === true;
    const passwordDisabled = kcContext.cnPasswordDisabled === true;
    const fixedSms = !mismatch && passwordDisabled && kcContext.cnSmsTabEnabled === true;
    const combined = !mismatch && !passwordDisabled && kcContext.cnSmsTabEnabled === true && !usernameHidden;
    const phoneMode = kcContext.cnLoginIdentifierMode === "phone";
    const identifierLabel = phoneMode
        ? (realm.loginWithEmailAllowed ? "cnPhoneOrEmail" : "cnPhoneLabel")
        : (!realm.loginWithEmailAllowed ? "username" : realm.registrationEmailAsUsername ? "email" : "usernameOrEmail");
    const [submitted, setSubmitted] = useState(false);
    const webAuthnButtonId = "authenticateWebAuthnButton";
    useScript({ webAuthnButtonId, kcContext, i18n });
    const invalid = initialTab === "password" && messagesPerField.existsError("username", "password");
    const socialProviders = <Social social={social} resourcesPath={url.resourcesPath} i18n={i18n} sessionLink={action.sessionLink} busy={action.busy} />;
    const passwordPanel = (
        <>
            <form
                id="kc-form-login"
                className="flex flex-col gap-6"
                method="post"
                action={action.loginAction}
                onSubmit={() => setSubmitted(true)}
            >
                <FieldGroup>
                    {!usernameHidden && (
                        <Field data-invalid={invalid || undefined}>
                            <FieldLabel htmlFor="username">
                                {msg(identifierLabel)}
                            </FieldLabel>
                            <Input
                                id="username"
                                name="username"
                                defaultValue={login.username ?? ""}
                                dir="ltr"
                                type={phoneMode && !realm.loginWithEmailAllowed ? "tel" : "text"}
                                placeholder={phoneMode && !realm.loginWithEmailAllowed ? msgStr("cnPhonePlaceholder") : undefined}
                                autoFocus={initialTab === "password"}
                                required
                                autoComplete={enableWebAuthnConditionalUI ? "username webauthn" : "username"}
                                aria-invalid={invalid}
                                aria-describedby={invalid ? "input-error" : undefined}
                            />
                        </Field>
                    )}
                    <Field data-invalid={invalid || undefined}>
                        <div className="flex items-center">
                            <FieldLabel htmlFor="password">{msg("password")}</FieldLabel>
                            {realm.resetPasswordAllowed && (
                                <a
                                    className="ml-auto text-sm underline-offset-4 hover:underline"
                                    inert={action.busy} href={action.sessionLink(url.loginResetCredentialsUrl)}
                                >
                                    {msg("doForgotPassword")}
                                </a>
                            )}
                        </div>
                        <PasswordInput
                            id="password"
                            name="password"
                            autoComplete="current-password"
                            autoFocus={usernameHidden}
                            required
                            aria-invalid={invalid}
                            aria-describedby={invalid ? "input-error" : undefined}
                            i18n={i18n}
                        />
                        {invalid && (
                            <FieldError id="input-error">
                                <span dangerouslySetInnerHTML={{
                                    __html: kcSanitize(messagesPerField.getFirstError("username", "password")),
                                }} />
                            </FieldError>
                        )}
                    </Field>
                    {realm.rememberMe && !usernameHidden && (
                        <CheckField name="rememberMe" defaultChecked={!!login.rememberMe}>
                            {msg("rememberMe")}
                        </CheckField>
                    )}
                    <input type="hidden" name="credentialId" value={auth.selectedCredential ?? ""} />
                    <Field>
                        <Button type="submit" name="login" id="kc-login" disabled={submitted || action.busy}>
                            {msg("doLogIn")}
                        </Button>
                    </Field>
                    {combined && kcContext.cnAllowRegistration && (
                        <FieldDescription className="text-center">
                            {msg("cnNoAccount")}{" "}
                            <button type="button" className="underline underline-offset-4 hover:text-primary"
                                onClick={() => {
                                    flushSync(() => setActiveTab("sms"));
                                    document.getElementById("phone")?.focus();
                                }}>
                                {msg("cnRegisterWithSms")}
                            </button>
                        </FieldDescription>
                    )}
                    {realm.registrationAllowed && !registrationDisabled && !(combined && kcContext.cnAllowRegistration) && (
                        <FieldDescription className="text-center">
                            {msg("noAccount")} <a href={url.registrationUrl}>{msg("doRegister")}</a>
                        </FieldDescription>
                    )}
                </FieldGroup>
            </form>
            {enableWebAuthnConditionalUI && (
                <>
                    <form id="webauth" action={action.loginAction} method="post" hidden>
                        {[
                            "clientDataJSON",
                            "authenticatorData",
                            "signature",
                            "credentialId",
                            "userHandle",
                            "error",
                        ].map((name) => (
                            <input key={name} type="hidden" id={name} name={name} />
                        ))}
                    </form>
                    {!!authenticators?.authenticators.length && (
                        <form id="authn_select" hidden>
                            {authenticators.authenticators.map((a, i) => (
                                <input
                                    key={i}
                                    type="hidden"
                                    name="authn_use_chk"
                                    value={a.credentialId}
                                    readOnly
                                />
                            ))}
                        </form>
                    )}
                    <Button id={webAuthnButtonId} type="button" variant="outline" disabled={action.busy}>
                        {msg("passkey-doAuthenticate")}
                    </Button>
                </>
            )}
        </>
    );
    const notice = kcContext.message && (kcContext.message.type !== "warning" || !kcContext.isAppInitiatedAction)
        ? <Notice {...kcContext.message} /> : null;

    if (mismatch) {
        return (
            <Template kcContext={kcContext} loginAction={action.loginAction} i18n={i18n} doUseDefaultCss={false}
                headerNode={msg("cnSignIn")} displayMessage={true}>
                {null}
            </Template>
        );
    }
    if (fixedSms) {
        return (
            <Template kcContext={kcContext} loginAction={action.loginAction} i18n={i18n} doUseDefaultCss={false}
                headerNode={null} displayMessage={false}>
                <FormHeading title={msg("cnSignIn")} description={msg("cnFixedSmsDescription")} />
                <PhoneOtpFields kcContext={kcContext} i18n={i18n} action={action} initialNotice={notice} />
            </Template>
        );
    }

    const triggerStyle = "relative z-10 data-[state=active]:bg-transparent group-data-[variant=default]/tabs-list:data-[state=active]:shadow-none dark:data-[state=active]:border-transparent dark:data-[state=active]:bg-transparent";
    return (
        <Template kcContext={kcContext} loginAction={action.loginAction} i18n={i18n} doUseDefaultCss={false}
            headerNode={realm.password || combined ? null : msg("cnSignIn")} displayMessage={!combined && !invalid}>
            {combined ? (
                <>
                    <FormHeading title={msg("cnSignIn")} description={
                        activeTab === "sms" ? msg("cnSmsDescription") : msg("cnSignInDescription")
                    } />
                    <Tabs id="cn-methods" value={activeTab} onValueChange={setActiveTab} className="gap-6">
                        <TabsList className="relative grid w-full grid-cols-2" aria-label={msgStr("cnLoginMethods")}>
                            <span aria-hidden="true" className={cn(
                                "pointer-events-none absolute inset-y-[3px] start-[3px] w-[calc(50%-3px)] rounded-md bg-background shadow-sm transition-transform duration-200 ease-out motion-reduce:transition-none dark:border dark:border-input dark:bg-input/30",
                                activeTab === "sms" && "translate-x-full rtl:-translate-x-full"
                            )} />
                            <TabsTrigger value="password" className={triggerStyle}>{msg("cnPasswordTab")}</TabsTrigger>
                            <TabsTrigger value="sms" className={triggerStyle}>{msg("cnSmsTab")}</TabsTrigger>
                        </TabsList>
                        <TabsContent value="password" forceMount className="flex flex-col gap-6 data-[state=inactive]:hidden">
                            {initialTab === "password" && !invalid && notice}
                            {passwordPanel}
                        </TabsContent>
                        <TabsContent value="sms" forceMount className="flex flex-col gap-6 data-[state=inactive]:hidden">
                            <PhoneOtpFields kcContext={kcContext} i18n={i18n} action={action} initialNotice={initialTab === "sms" && notice} />
                        </TabsContent>
                    </Tabs>
                </>
            ) : (
                <>
                    {realm.password && <FormHeading title={msg("cnSignIn")} description={msg("cnSignInDescription")} />}
                    <MethodTabs ctx={kcContext} i18n={i18n} />
                    {realm.password && passwordPanel}
                </>
            )}
            {socialProviders}
        </Template>
    );
}
