import { Button } from "@/components/ui/button";
import type { Page } from "../KcContext";
import Template from "../Template";

// 26.8.2 can ask for consent before sending a verification email during an
// application-initiated action. The generic v11 page only has the resend link.
export default function LoginVerifyEmail({ kcContext, i18n }: Page<"login-verify-email.ftl">) {
    const { verifyEmail, user, isAppInitiatedAction, url } = kcContext;
    const { msg } = i18n;
    return (
        <Template
            kcContext={kcContext}
            i18n={i18n}
            doUseDefaultCss={false}
            headerNode={msg("emailVerifyTitle")}
            displayInfo={!isAppInitiatedAction}
            infoNode={
                <p className="instruction">
                    {msg("emailVerifyInstruction2")} <a href={url.loginAction}>{msg("doClickHere")}</a>{" "}
                    {msg("emailVerifyInstruction3")}
                </p>
            }
        >
            <p className="instruction">
                {verifyEmail !== undefined
                    ? msg("emailVerifyInstruction1", verifyEmail)
                    : msg("emailVerifyInstruction4", user?.email ?? "")}
            </p>
            {isAppInitiatedAction && (
                <form id="kc-verify-email-form" className="stack" method="post" action={url.loginAction}>
                    <Button id={verifyEmail !== undefined ? "kc-resend" : "kc-send"} type="submit">
                        {msg(verifyEmail !== undefined ? "emailVerifyResend" : "emailVerifySend")}
                    </Button>
                    <Button id="kc-cancel" variant="outline" name="cancel-aia" value="true" formNoValidate>
                        {msg("doCancel")}
                    </Button>
                </form>
            )}
        </Template>
    );
}
