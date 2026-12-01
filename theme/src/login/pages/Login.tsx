import { useState } from "react";
import { useScript } from "keycloakify/login/pages/Login.useScript";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import Template from "../Template";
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
    const { msg } = i18n;
    const [submitted, setSubmitted] = useState(false);
    const webAuthnButtonId = "authenticateWebAuthnButton";
    useScript({ webAuthnButtonId, kcContext, i18n });
    const invalid = messagesPerField.existsError("username", "password");
    return (
        <Template
            kcContext={kcContext}
            i18n={i18n}
            doUseDefaultCss={false}
            headerNode={msg("cnSignIn")}
            description={msg("cnSignInDescription")}
            displayMessage={!invalid}
            displayInfo={realm.password && realm.registrationAllowed && !registrationDisabled}
            infoNode={
                <>
                    {msg("noAccount")} <a href={url.registrationUrl}>{msg("doRegister")}</a>
                </>
            }
            socialProvidersNode={<Social social={social} resourcesPath={url.resourcesPath} i18n={i18n} />}
        >
            <MethodTabs ctx={kcContext} i18n={i18n} />
            {realm.password && (
                <form
                    id="kc-form-login"
                    className="stack"
                    method="post"
                    action={url.loginAction}
                    onSubmit={() => setSubmitted(true)}
                >
                    {!usernameHidden && (
                        <div className="field">
                            <Label htmlFor="username">
                                {msg(
                                    !realm.loginWithEmailAllowed
                                        ? "username"
                                        : realm.registrationEmailAsUsername
                                          ? "email"
                                          : "usernameOrEmail",
                                )}
                            </Label>
                            <Input
                                id="username"
                                name="username"
                                defaultValue={login.username ?? ""}
                                dir="ltr"
                                autoFocus
                                required
                                autoComplete={enableWebAuthnConditionalUI ? "username webauthn" : "username"}
                                aria-invalid={invalid}
                            />
                        </div>
                    )}
                    <div className="field">
                        <div className="flex items-center justify-between gap-2">
                            <Label htmlFor="password">{msg("password")}</Label>
                            {realm.resetPasswordAllowed && (
                                <a
                                    className="text-sm underline-offset-4 hover:underline"
                                    href={url.loginResetCredentialsUrl}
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
                            i18n={i18n}
                        />
                    </div>
                    {invalid && <Notice summary={messagesPerField.getFirstError("username", "password")} />}
                    {realm.rememberMe && !usernameHidden && (
                        <CheckField name="rememberMe" defaultChecked={!!login.rememberMe}>
                            {msg("rememberMe")}
                        </CheckField>
                    )}
                    <input type="hidden" name="credentialId" value={auth.selectedCredential ?? ""} />
                    <Button type="submit" name="login" id="kc-login" disabled={submitted}>
                        {msg("doLogIn")}
                    </Button>
                </form>
            )}
            {enableWebAuthnConditionalUI && (
                <>
                    <form id="webauth" action={url.loginAction} method="post" hidden>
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
                    <Button id={webAuthnButtonId} type="button" variant="outline">
                        {msg("passkey-doAuthenticate")}
                    </Button>
                </>
            )}
        </Template>
    );
}
