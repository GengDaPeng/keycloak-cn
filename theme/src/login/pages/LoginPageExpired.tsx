import { Button } from "@/components/ui/button";
import Template from "../Template";
import type { Page } from "../KcContext";

export default function LoginPageExpired({ kcContext, i18n }: Page<"login-page-expired.ftl">) {
    return (
        <Template
            kcContext={kcContext}
            i18n={i18n}
            doUseDefaultCss={false}
            headerNode={i18n.msg("pageExpiredTitle")}
            description={i18n.msg("cnExpiredDescription")}
        >
            <div className="stack">
                <Button asChild>
                    <a id="loginRestartLink" href={kcContext.url.loginRestartFlowUrl}>
                        {i18n.msg("cnRestartLogin")}
                    </a>
                </Button>
                <Button asChild variant="outline">
                    <a id="loginContinueLink" href={kcContext.url.loginAction}>
                        {i18n.msg("doContinue")}
                    </a>
                </Button>
            </div>
        </Template>
    );
}
