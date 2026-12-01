import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { Input } from "@/components/ui/input";
import Template from "../Template";
import { Notice } from "../Fields";
import type { Page } from "../KcContext";

export default function LoginResetPassword({ kcContext, i18n }: Page<"login-reset-password.ftl">) {
    const { auth, realm, url, messagesPerField } = kcContext;
    const { msg } = i18n;
    return (
        <Template
            kcContext={kcContext}
            i18n={i18n}
            doUseDefaultCss={false}
            headerNode={msg("emailForgotTitle")}
            displayInfo
            infoNode={msg(realm.duplicateEmailsAllowed ? "emailInstructionUsername" : "emailInstruction")}
            displayMessage={!messagesPerField.existsError("username")}
        >
            <form id="kc-reset-password-form" className="stack" action={url.loginAction} method="post">
                {auth.showUsername ? (
                    <input type="hidden" name="username" value={auth.attemptedUsername ?? ""} />
                ) : (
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
                            defaultValue={auth.attemptedUsername ?? ""}
                            autoComplete="username"
                            dir="ltr"
                            autoFocus
                            required
                            aria-invalid={messagesPerField.existsError("username")}
                        />
                    </div>
                )}
                {messagesPerField.existsError("username") && (
                    <Notice summary={messagesPerField.get("username")} />
                )}
                <Button type="submit">{msg("doSubmit")}</Button>
                <a className="text-center text-sm underline" href={url.loginUrl}>
                    {msg("backToLogin")}
                </a>
            </form>
        </Template>
    );
}
