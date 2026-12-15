import { useRef, useState } from "react";
import { flushSync } from "react-dom";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Field, FieldError, FieldGroup, FieldLabel } from "@/components/ui/field";
import { Notice } from "../Fields";
import Template, { FormHeading } from "../Template";
import type { Page } from "../KcContext";

export default function CnPhoneConsent({ kcContext, i18n }: Page<"cn-phone-consent.ftl">) {
    const {
        url,
        message,
        messagesPerField,
        cnConsentPhoneMasked,
        cnRegistrationRef,
        cnTermsVersion,
        cnTermsTitle,
        cnTermsText,
        cnPrivacyVersion,
        cnPrivacyTitle,
        cnPrivacyText,
    } = kcContext;
    const { msg } = i18n;
    const [agreed, setAgreed] = useState(false);
    const [pendingIntent, setPendingIntent] = useState<string | null>(null);
    const submittingRef = useRef(false);
    const clickedIntentRef = useRef<string>("consent_accept");
    const consentError = messagesPerField.getFirstError("consentAgreed");
    const topNotice = !consentError && message ? <Notice {...message} /> : null;

    return (
        <Template
            kcContext={kcContext}
            displayMessage={false}
            i18n={i18n}
            doUseDefaultCss={false}
            headerNode={null}
        >
            <FormHeading
                title={msg("cnConsentTitle")}
                description={msg("cnConsentDescription", cnConsentPhoneMasked)}
            />
            {topNotice}
            <div className="flex flex-col gap-3">
                <section className="rounded-md border bg-muted/40 p-3">
                    <div className="mb-1.5 flex items-baseline justify-between gap-2">
                        <h2 className="text-sm font-medium">{cnTermsTitle}</h2>
                        <span className="shrink-0 text-xs text-muted-foreground">{cnTermsVersion}</span>
                    </div>
                    <div className="max-h-32 overflow-y-auto text-xs leading-relaxed whitespace-pre-wrap text-muted-foreground">
                        {cnTermsText}
                    </div>
                </section>
                <section className="rounded-md border bg-muted/40 p-3">
                    <div className="mb-1.5 flex items-baseline justify-between gap-2">
                        <h2 className="text-sm font-medium">{cnPrivacyTitle}</h2>
                        <span className="shrink-0 text-xs text-muted-foreground">{cnPrivacyVersion}</span>
                    </div>
                    <div className="max-h-32 overflow-y-auto text-xs leading-relaxed whitespace-pre-wrap text-muted-foreground">
                        {cnPrivacyText}
                    </div>
                </section>
            </div>
            <form
                id="cn-phone-consent"
                className="flex flex-col gap-5"
                action={url.loginAction}
                method="post"
                onSubmit={(event) => {
                    if (submittingRef.current) {
                        event.preventDefault();
                        return;
                    }
                    const submitter = (event.nativeEvent as SubmitEvent).submitter as HTMLButtonElement | null;
                    const chosen = submitter?.value || clickedIntentRef.current;
                    submittingRef.current = true;
                    flushSync(() => setPendingIntent(chosen));
                }}
            >
                <input type="hidden" name="cnAuthMethod" value="sms" />
                {pendingIntent !== null && <input type="hidden" name="intent" value={pendingIntent} />}
                <input type="hidden" name="registrationRef" value={cnRegistrationRef} />
                <input type="hidden" name="termsVersion" value={cnTermsVersion} />
                <input type="hidden" name="privacyVersion" value={cnPrivacyVersion} />
                <FieldGroup>
                    <Field data-invalid={!!consentError || undefined}>
                        <div className="flex items-start gap-3">
                            <Checkbox
                                id="consentAgreed"
                                name="consentAgreed"
                                value="true"
                                checked={agreed}
                                onCheckedChange={(checked) => setAgreed(checked === true)}
                                aria-invalid={!!consentError}
                                aria-describedby={consentError ? "input-error-consentAgreed" : undefined}
                            />
                            <FieldLabel htmlFor="consentAgreed" className="leading-snug">
                                {msg("cnConsentCheckbox")}
                            </FieldLabel>
                        </div>
                        <FieldError id="input-error-consentAgreed">{consentError}</FieldError>
                    </Field>
                    <Field className="flex flex-col gap-2">
                        <Button
                            id="cn-consent-accept"
                            type="submit"
                            name="intent"
                            value="consent_accept"
                            disabled={pendingIntent !== null}
                            onClick={() => {
                                clickedIntentRef.current = "consent_accept";
                            }}
                        >
                            {msg("cnConsentAccept")}
                        </Button>
                        <Button
                            id="cn-consent-decline"
                            variant="outline"
                            type="submit"
                            name="intent"
                            value="consent_decline"
                            formNoValidate
                            disabled={pendingIntent !== null}
                            onClick={() => {
                                clickedIntentRef.current = "consent_decline";
                            }}
                        >
                            {msg("cnConsentDecline")}
                        </Button>
                    </Field>
                </FieldGroup>
            </form>
        </Template>
    );
}
