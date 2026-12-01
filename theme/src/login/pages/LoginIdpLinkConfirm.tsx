import { Button } from "@/components/ui/button";
import Template from "../Template";
import type { Page } from "../KcContext";

export default function LoginIdpLinkConfirm({ kcContext, i18n }: Page<"login-idp-link-confirm.ftl">) {
    const { msg } = i18n;
    return (
        <Template
            kcContext={kcContext}
            i18n={i18n}
            doUseDefaultCss={false}
            headerNode={msg("confirmLinkIdpTitle")}
        >
            <form id="kc-register-form" className="stack" action={kcContext.url.loginAction} method="post">
                <Button name="submitAction" id="linkAccount" value="linkAccount">
                    {msg("confirmLinkIdpContinue", kcContext.idpDisplayName || kcContext.idpAlias)}
                </Button>
                {!kcContext.hideReviewButton && (
                    <Button variant="outline" name="submitAction" id="updateProfile" value="updateProfile">
                        {msg("confirmLinkIdpReviewProfile")}
                    </Button>
                )}
            </form>
        </Template>
    );
}
