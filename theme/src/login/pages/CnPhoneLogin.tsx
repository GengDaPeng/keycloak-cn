import { useEffect, useState } from "react";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { Input } from "@/components/ui/input";
import Template from "../Template";
import { CaptchaField, CheckField, submitSecondaryIntent } from "../Fields";
import { MethodTabs, Social } from "../Methods";
import type { Page } from "../KcContext";

export default function CnPhoneLogin({ kcContext, i18n }: Page<"cn-phone-login.ftl">) {
    const { cnPhone, cnCooldownSeconds, url } = kcContext;
    const { msg } = i18n;
    const [phone, setPhone] = useState(cnPhone);
    const [seconds, setSeconds] = useState(cnCooldownSeconds);
    useEffect(() => {
        if (!cnCooldownSeconds) return;
        const end = Date.now() + cnCooldownSeconds * 1000;
        const timer = setInterval(() => {
            const left = Math.max(0, Math.ceil((end - Date.now()) / 1000));
            setSeconds(left);
            if (!left) clearInterval(timer);
        }, 500);
        return () => clearInterval(timer);
    }, [cnCooldownSeconds]);
    const cooling = phone.trim() === cnPhone && seconds > 0;
    return (
        <Template
            kcContext={kcContext}
            i18n={i18n}
            doUseDefaultCss={false}
            headerNode={msg("cnSignIn")}
            description={msg("cnSmsDescription")}
            socialProvidersNode={
                <Social social={kcContext.social} resourcesPath={url.resourcesPath} i18n={i18n} />
            }
        >
            <MethodTabs ctx={kcContext} i18n={i18n} />
            <form id="cn-phone-login" className="stack" action={url.loginAction} method="post">
                <div className="field">
                    <Label htmlFor="phone">{msg("cnPhoneLabel")}</Label>
                    <Input
                        id="phone"
                        name="phone"
                        type="tel"
                        autoComplete="tel-national"
                        maxLength={16}
                        value={phone}
                        dir="ltr"
                        required
                        onChange={(event) => setPhone(event.target.value)}
                        placeholder={i18n.msgStr("cnPhonePlaceholder")}
                    />
                </div>
                <CaptchaField id={kcContext.cnChallengeId} image={kcContext.cnCaptchaImage} i18n={i18n} />
                <div className="field">
                    <Label htmlFor="otp">{msg("cnOtpLabel")}</Label>
                    <div className="flex gap-2">
                        <Input
                            id="otp"
                            name="otp"
                            inputMode="numeric"
                            autoComplete="one-time-code"
                            pattern="[0-9]{6}"
                            maxLength={6}
                            dir="ltr"
                            required
                        />
                        <Button
                            variant="outline"
                            type="button"
                            value="send"
                            onClick={submitSecondaryIntent}
                            disabled={cooling}
                        >
                            {cooling ? msg("cnRetryIn", String(seconds)) : msg("cnSendOtp")}
                        </Button>
                    </div>
                </div>
                {kcContext.cnAllowRegistration && (
                    <CheckField
                        name="confirmRegistration"
                        value="true"
                        defaultChecked={kcContext.cnConfirmRegistration}
                    >
                        {msg("cnConfirmRegistration")}
                    </CheckField>
                )}
                <Button type="submit" name="intent" value="login">
                    {msg("doLogIn")}
                </Button>
            </form>
        </Template>
    );
}
