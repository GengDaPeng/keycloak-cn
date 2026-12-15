import { useEffect, useRef, useState, type ReactNode } from "react";
import { flushSync } from "react-dom";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Field, FieldError, FieldGroup, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { CaptchaField, CaptchaNotice } from "./Fields";
import type { CaptchaAction } from "./useCaptchaAction";
import type { Page } from "./KcContext";

export function PhoneOtpFields({ kcContext, i18n, action, initialNotice }: Page<"login.ftl" | "cn-phone-login.ftl">
    & { action: CaptchaAction; initialNotice?: ReactNode }) {
    const { cnPhone = "", cnFixedPhoneMasked = "", cnExternalConsent = false, cnCooldownSeconds = 0 } = kcContext;
    const fixedPhone = Boolean(cnFixedPhoneMasked);
    const { msg } = i18n;
    const phoneError = action.fieldError("phone");
    const captchaError = action.fieldError("captcha");
    const otpError = action.fieldError("otp");
    const consentError = action.fieldError("confirmRegistration");
    const [phone, setPhone] = useState(fixedPhone ? cnFixedPhoneMasked : cnPhone);
    const [seconds, setSeconds] = useState(cnCooldownSeconds);
    const [submitted, setSubmitted] = useState(false);
    const submittingRef = useRef(false);
    useEffect(() => {
        const duration = action.result?.cooldownSeconds ?? cnCooldownSeconds;
        setSeconds(duration);
        if (!duration) return;
        const end = Date.now() + duration * 1000;
        const timer = setInterval(() => {
            const left = Math.max(0, Math.ceil((end - Date.now()) / 1000));
            setSeconds(left);
            if (!left) clearInterval(timer);
        }, 500);
        return () => clearInterval(timer);
    }, [cnCooldownSeconds, action.result]);
    const cooling = (fixedPhone || phone.trim().replace(/^\+86/, "") === (action.result?.phone ?? cnPhone)) && seconds > 0;
    return (
        <form
            id="cn-phone-login"
            className="flex flex-col gap-6"
            action={action.loginAction}
            method="post"
            onSubmit={(event) => {
                if (submittingRef.current || action.busy) {
                    event.preventDefault();
                    return;
                }
                submittingRef.current = true;
                flushSync(() => setSubmitted(true));
            }}
        >
            <input type="hidden" name="cnAuthMethod" value="sms" />
            {submitted && <input type="hidden" name="intent" value="login" />}
            <CaptchaNotice action={action} i18n={i18n} initial={initialNotice} />
            <FieldGroup>
                <Field data-invalid={!!phoneError || undefined}>
                    <FieldLabel htmlFor="phone">{msg("cnPhoneLabel")}</FieldLabel>
                    {fixedPhone ? (
                        <Input
                            id="phone"
                            type="text"
                            value={cnFixedPhoneMasked}
                            dir="ltr"
                            readOnly
                            className="bg-muted text-muted-foreground"
                        />
                    ) : (
                        <Input
                            id="phone"
                            name="phone"
                            type="tel"
                            autoComplete="tel-national"
                            maxLength={16}
                            value={phone}
                            dir="ltr"
                            required
                            aria-invalid={!!phoneError}
                            aria-describedby={phoneError ? "input-error-phone" : undefined}
                            onChange={(event) => {
                                setPhone(event.target.value);
                                action.clearFieldError("phone");
                            }}
                            placeholder={i18n.msgStr("cnPhonePlaceholder")}
                        />
                    )}
                    <FieldError id="input-error-phone">{phoneError}</FieldError>
                </Field>
                <CaptchaField action={action} i18n={i18n} error={captchaError} />
                <Field data-invalid={!!otpError || undefined}>
                    <FieldLabel htmlFor="otp">{msg("cnOtpLabel")}</FieldLabel>
                    <div className="flex gap-2">
                        <Input
                            id="otp"
                            name="otp"
                            inputMode="numeric"
                            autoComplete="one-time-code"
                            aria-invalid={!!otpError}
                            aria-describedby={otpError ? "input-error-otp" : undefined}
                            onChange={() => action.clearFieldError("otp")}
                            pattern="[0-9]{6}"
                            maxLength={6}
                            dir="ltr"
                            required
                        />
                        <Button
                            variant="outline"
                            type="button"
                            value="send"
                            onClick={action.onSecondary}
                            disabled={action.busy || cooling}
                        >
                            {cooling ? msg("cnRetryIn", String(seconds)) : msg("cnSendOtp")}
                        </Button>
                    </div>
                    <FieldError id="input-error-otp">{otpError}</FieldError>
                </Field>
                {kcContext.cnAllowRegistration && !cnExternalConsent && !fixedPhone && (
                    <Field data-invalid={!!consentError || undefined}>
                        <div className="flex items-center gap-3">
                            <Checkbox
                                id="confirmRegistration"
                                name="confirmRegistration"
                                value="true"
                                defaultChecked={kcContext.cnConfirmRegistration}
                                aria-invalid={!!consentError}
                                aria-describedby={consentError ? "input-error-confirmRegistration" : undefined}
                                onCheckedChange={() => action.clearFieldError("confirmRegistration")}
                            />
                            <FieldLabel htmlFor="confirmRegistration">{msg("cnConfirmRegistration")}</FieldLabel>
                        </div>
                        <FieldError id="input-error-confirmRegistration">{consentError}</FieldError>
                    </Field>
                )}
                <Field>
                    <Button type="submit" name="intent" value="login" disabled={submitted || action.busy}>
                        {fixedPhone ? msg("doContinue") : msg("doLogIn")}
                    </Button>
                </Field>
            </FieldGroup>
        </form>
    );
}
