import { Button } from "@/components/ui/button";
import Template from "../Template";
import type { Page } from "../KcContext";

export default function Info({ kcContext, i18n }: Page<"info.ftl">) {
    const { messageHeader, requiredActions, skipLink, pageRedirectUri, actionUri, client } = kcContext;
    const href = pageRedirectUri || actionUri || client?.baseUrl;
    return (
        <Template
            kcContext={kcContext}
            i18n={i18n}
            doUseDefaultCss={false}
            headerNode={messageHeader ? i18n.advancedMsg(messageHeader) : i18n.msg("cnInfoTitle")}
        >
            {requiredActions?.length ? (
                <ul className="list-disc ps-5">
                    {requiredActions.map((action) => (
                        <li key={action}>{i18n.advancedMsg("requiredAction." + action)}</li>
                    ))}
                </ul>
            ) : null}
            {!skipLink && href && (
                <Button asChild>
                    <a href={href}>
                        {i18n.msg(!pageRedirectUri && actionUri ? "proceedWithAction" : "backToApplication")}
                    </a>
                </Button>
            )}
        </Template>
    );
}
