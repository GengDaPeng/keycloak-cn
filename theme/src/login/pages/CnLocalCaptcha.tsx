import { Button } from "@/components/ui/button";
import { Field, FieldGroup } from "@/components/ui/field";
import Template, { FormHeading } from "../Template";
import { CaptchaField, CaptchaNotice, Notice } from "../Fields";
import { useCaptchaAction } from "../useCaptchaAction";
import type { Page } from "../KcContext";

export default function CnLocalCaptcha({ kcContext, i18n }: Page<"cn-local-captcha.ftl">) {
    const action = useCaptchaAction(kcContext, i18n);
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
            <form className="flex flex-col gap-6" method="post" action={action.loginAction}>
                <FieldGroup>
                    <FormHeading title={i18n.msg("cnCaptchaTitle")} description={i18n.msg("cnCaptchaDescription")} />
                    <CaptchaNotice action={action} i18n={i18n} initial={initialNotice} />
                    <CaptchaField action={action} i18n={i18n} error={action.fieldError("captcha")} />
                    <Field>
                        <Button type="submit" name="intent" value="verify" disabled={action.busy}>{i18n.msg("doContinue")}</Button>
                    </Field>
                </FieldGroup>
            </form>
        </Template>
    );
}
