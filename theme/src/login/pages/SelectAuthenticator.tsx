import { ChevronRight } from "lucide-react";
import { Button } from "@/components/ui/button";
import Template from "../Template";
import type { Page } from "../KcContext";

export default function SelectAuthenticator({ kcContext, i18n }: Page<"select-authenticator.ftl">) {
    return (
        <Template
            kcContext={kcContext}
            i18n={i18n}
            doUseDefaultCss={false}
            headerNode={i18n.msg("loginChooseAuthenticator")}
        >
            <form
                id="kc-select-credential-form"
                className="grid gap-2"
                action={kcContext.url.loginAction}
                method="post"
            >
                {kcContext.auth.authenticationSelections.map((option) => (
                    <Button
                        key={option.authExecId}
                        variant="outline"
                        className="h-auto justify-between whitespace-normal text-start"
                        type="submit"
                        name="authenticationExecution"
                        value={option.authExecId}
                    >
                        <span className="grid">
                            <strong>{i18n.advancedMsg(option.displayName)}</strong>
                            <small className="font-normal text-muted-foreground">
                                {i18n.advancedMsg(option.helpText)}
                            </small>
                        </span>
                        <ChevronRight />
                    </Button>
                ))}
            </form>
        </Template>
    );
}
