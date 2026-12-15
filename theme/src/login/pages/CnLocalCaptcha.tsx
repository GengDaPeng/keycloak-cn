import { useRef, useState } from "react";
import { flushSync } from "react-dom";
import { Button } from "@/components/ui/button";
import { Field, FieldGroup } from "@/components/ui/field";
import Template, { FormHeading } from "../Template";
import { CaptchaField, CaptchaNotice, Notice } from "../Fields";
import { useCaptchaAction } from "../useCaptchaAction";
import type { Page } from "../KcContext";

export default function CnLocalCaptcha({ kcContext, i18n }: Page<"cn-local-captcha.ftl">) {
    const action = useCaptchaAction(kcContext, i18n);
    const [submitted, setSubmitted] = useState(false);
    const submittingRef = useRef(false);
    const initialNotice = kcContext.message && (kcContext.message.type !== "warning" || !kcContext.isAppInitiatedAction)
        ? <Notice {...kcContext.message} /> : null;
    return (
        <Template
            kcContext={kcContext}
            i18n={i18n}
            doUseDefaultCss={false}
            displayMessage={false}
            loginAction={action.loginAction}
            headerNode={null}
        >
            <form
                className="flex flex-col gap-6"
                method="post"
                action={action.loginAction}
                onSubmit={(event) => {
                    if (submittingRef.current || action.busy) {
                        event.preventDefault();
                        return;
                    }
                    submittingRef.current = true;
                    flushSync(() => setSubmitted(true));
                }}
            >
                {submitted && <input type="hidden" name="intent" value="verify" />}
                <FieldGroup>
                    <FormHeading title={i18n.msg("cnCaptchaTitle")} description={i18n.msg("cnCaptchaDescription")} />
                    <CaptchaNotice action={action} i18n={i18n} initial={initialNotice} />
                    <CaptchaField action={action} i18n={i18n} error={action.fieldError("captcha")} />
                    <Field>
                        <Button type="submit" name="intent" value="verify" disabled={submitted || action.busy}>{i18n.msg("doContinue")}</Button>
                    </Field>
                </FieldGroup>
            </form>
        </Template>
    );
}
