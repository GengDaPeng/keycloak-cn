import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import Template from "../Template";
import { CheckField, Notice, PasswordInput } from "../Fields";
import type { Page } from "../KcContext";

export default function LoginUpdatePassword({ kcContext, i18n }: Page<"login-update-password.ftl">) {
    const { url, messagesPerField, isAppInitiatedAction } = kcContext;
    const { msg } = i18n;
    return (
        <Template
            kcContext={kcContext}
            i18n={i18n}
            doUseDefaultCss={false}
            headerNode={msg("updatePasswordTitle")}
            description={msg("cnUpdatePasswordDescription")}
            displayMessage={!messagesPerField.existsError("password", "password-confirm")}
        >
            <form id="kc-passwd-update-form" className="stack" action={url.loginAction} method="post">
                {(["password-new", "password-confirm"] as const).map((id, i) => {
                    const field = i === 0 ? "password" : id;
                    return (
                        <div className="field" key={id}>
                            <Label htmlFor={id}>{msg(i === 0 ? "passwordNew" : "passwordConfirm")}</Label>
                            <PasswordInput
                                id={id}
                                name={id}
                                i18n={i18n}
                                autoFocus={i === 0}
                                required
                                autoComplete="new-password"
                                aria-invalid={messagesPerField.existsError(field)}
                            />
                            {messagesPerField.existsError(field) && (
                                <Notice summary={messagesPerField.get(field)} />
                            )}
                        </div>
                    );
                })}
                <CheckField name="logout-sessions" value="on">
                    {msg("logoutOtherSessions")}
                </CheckField>
                <Button name="login" type="submit">
                    {msg("doSubmit")}
                </Button>
                {isAppInitiatedAction && (
                    <Button variant="outline" name="cancel-aia" value="true" formNoValidate>
                        {msg("doCancel")}
                    </Button>
                )}
            </form>
        </Template>
    );
}
