import { Button } from "@/components/ui/button";
import Template from "../Template";
import { CaptchaField } from "../Fields";
import type { Page } from "../KcContext";

export default function CnLocalCaptcha({ kcContext, i18n }: Page<"cn-local-captcha.ftl">) {
    return (
        <Template
            kcContext={kcContext}
            i18n={i18n}
            doUseDefaultCss={false}
            headerNode={i18n.msg("cnCaptchaTitle")}
            description={i18n.msg("cnCaptchaDescription")}
        >
            <form className="stack" method="post" action={kcContext.url.loginAction}>
                <CaptchaField id={kcContext.cnChallengeId} image={kcContext.cnCaptchaImage} i18n={i18n} />
                <Button type="submit" name="intent" value="verify">
                    {i18n.msg("doContinue")}
                </Button>
            </form>
        </Template>
    );
}
