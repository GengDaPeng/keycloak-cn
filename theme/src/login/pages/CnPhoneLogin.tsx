import Template, { FormHeading } from "../Template";
import { MethodTabs, Social } from "../Methods";
import { Notice } from "../Fields";
import { PhoneOtpFields } from "../PhoneOtpFields";
import { useCaptchaAction } from "../useCaptchaAction";
import type { Page } from "../KcContext";

export default function CnPhoneLogin({ kcContext, i18n }: Page<"cn-phone-login.ftl">) {
    const action = useCaptchaAction(kcContext, i18n);
    const initialNotice = kcContext.message && (kcContext.message.type !== "warning" || !kcContext.isAppInitiatedAction)
        ? <Notice {...kcContext.message} /> : null;
    return (
        <Template kcContext={kcContext} loginAction={action.loginAction} displayMessage={false} i18n={i18n} doUseDefaultCss={false} headerNode={null}>
            <FormHeading title={i18n.msg("cnSignIn")} description={i18n.msg("cnSmsDescription")} />
            <MethodTabs ctx={kcContext} i18n={i18n} busy={action.busy} />
            <PhoneOtpFields action={action} initialNotice={initialNotice} kcContext={kcContext} i18n={i18n} />
            <Social sessionLink={action.sessionLink} busy={action.busy} social={kcContext.social} resourcesPath={kcContext.url.resourcesPath} i18n={i18n} />
        </Template>
    );
}
