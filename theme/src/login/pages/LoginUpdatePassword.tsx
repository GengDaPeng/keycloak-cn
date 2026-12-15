import { useRef, useState } from "react";
import { flushSync } from "react-dom";
import { kcSanitize } from "keycloakify/lib/kcSanitize";
import { Button } from "@/components/ui/button";
import { Field, FieldError, FieldGroup, FieldLabel } from "@/components/ui/field";
import { CheckField, PasswordInput } from "../Fields";
import Template, { FormHeading } from "../Template";
import type { Page } from "../KcContext";

export default function LoginUpdatePassword({ kcContext, i18n }: Page<"login-update-password.ftl">) {
    const { url, messagesPerField, isAppInitiatedAction, cnPasswordMode, cnLogoutOtherSessions } = kcContext;
    const { msg } = i18n;
    const isSetMode = cnPasswordMode === "set";
    const defaultLogoutOtherSessions = cnLogoutOtherSessions ?? !isSetMode;
    const [pendingAction, setPendingAction] = useState<"submit" | "cancel" | null>(null);
    const submittingRef = useRef(false);
    const clickedActionRef = useRef<"submit" | "cancel">("submit");

    const newPasswordError = messagesPerField.existsError("password")
        ? messagesPerField.getFirstError("password")
        : undefined;
    const confirmPasswordError = messagesPerField.existsError("password-confirm")
        ? messagesPerField.getFirstError("password-confirm")
        : undefined;
    const hasFieldError = Boolean(newPasswordError || confirmPasswordError);

    return (
        <Template
            kcContext={kcContext}
            i18n={i18n}
            doUseDefaultCss={false}
            displayMessage={!hasFieldError}
            headerNode={null}
        >
            <FormHeading
                title={msg(isSetMode ? "cnSetPasswordTitle" : "cnUpdatePasswordTitle")}
                description={msg(isSetMode ? "cnSetPasswordDescription" : "cnUpdatePasswordDescription")}
            />
            <form
                id="kc-passwd-update-form"
                className="flex flex-col gap-6"
                action={url.loginAction}
                method="post"
                onSubmit={(event) => {
                    if (submittingRef.current) {
                        event.preventDefault();
                        return;
                    }
                    const submitter = (event.nativeEvent as SubmitEvent).submitter as HTMLButtonElement | null;
                    const chosen: "submit" | "cancel" = submitter?.name === "cancel-aia"
                        ? "cancel"
                        : submitter
                            ? "submit"
                            : clickedActionRef.current;
                    submittingRef.current = true;
                    flushSync(() => setPendingAction(chosen));
                }}
            >
                {pendingAction === "cancel" && <input type="hidden" name="cancel-aia" value="true" />}
                <FieldGroup>
                    <Field data-invalid={!!newPasswordError || undefined}>
                        <FieldLabel htmlFor="password-new">{msg("passwordNew")}</FieldLabel>
                        <PasswordInput
                            id="password-new"
                            name="password-new"
                            autoComplete="new-password"
                            autoFocus
                            required
                            aria-invalid={!!newPasswordError}
                            aria-describedby={newPasswordError ? "input-error-password" : undefined}
                            i18n={i18n}
                        />
                        {newPasswordError && (
                            <FieldError id="input-error-password">
                                <span dangerouslySetInnerHTML={{ __html: kcSanitize(newPasswordError) }} />
                            </FieldError>
                        )}
                    </Field>
                    <Field data-invalid={!!confirmPasswordError || undefined}>
                        <FieldLabel htmlFor="password-confirm">{msg("passwordConfirm")}</FieldLabel>
                        <PasswordInput
                            id="password-confirm"
                            name="password-confirm"
                            autoComplete="new-password"
                            required
                            aria-invalid={!!confirmPasswordError}
                            aria-describedby={confirmPasswordError ? "input-error-password-confirm" : undefined}
                            i18n={i18n}
                        />
                        {confirmPasswordError && (
                            <FieldError id="input-error-password-confirm">
                                <span dangerouslySetInnerHTML={{ __html: kcSanitize(confirmPasswordError) }} />
                            </FieldError>
                        )}
                    </Field>
                    <CheckField name="logout-sessions" value="on" defaultChecked={defaultLogoutOtherSessions}>
                        {msg("logoutOtherSessions")}
                    </CheckField>
                    <Field className="flex flex-col gap-2">
                        <Button
                            type="submit"
                            disabled={pendingAction !== null}
                            onClick={() => {
                                clickedActionRef.current = "submit";
                            }}
                        >
                            {msg("doSubmit")}
                        </Button>
                        {isAppInitiatedAction && (
                            <Button
                                type="submit"
                                variant="outline"
                                name="cancel-aia"
                                value="true"
                                formNoValidate
                                disabled={pendingAction !== null}
                                onClick={() => {
                                    clickedActionRef.current = "cancel";
                                }}
                            >
                                {msg("doCancel")}
                            </Button>
                        )}
                    </Field>
                </FieldGroup>
            </form>
        </Template>
    );
}
