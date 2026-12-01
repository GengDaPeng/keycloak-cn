import { Button } from "@/components/ui/button";
import Template from "../Template";
import type { Page } from "../KcContext";

export default function ErrorPage({ kcContext, i18n }: Page<"error.ftl">) {
    const { traceId, skipLink, client } = kcContext;
    return (
        <Template kcContext={kcContext} i18n={i18n} doUseDefaultCss={false} headerNode={i18n.msg("errorTitle")}>
            {traceId && (
                <p id="traceId" className="text-sm text-muted-foreground">
                    {i18n.msg("traceIdSupportMessage", traceId)}
                </p>
            )}
            {!skipLink && client?.baseUrl && (
                <Button variant="outline" asChild>
                    <a id="backToApplication" href={client.baseUrl}>
                        {i18n.msg("backToApplication")}
                    </a>
                </Button>
            )}
        </Template>
    );
}
