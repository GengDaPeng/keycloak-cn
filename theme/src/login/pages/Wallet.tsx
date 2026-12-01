import { useEffect, useState } from "react";
import { Button } from "@/components/ui/button";
import { Separator } from "@/components/ui/separator";
import Template from "../Template";
import type { Page } from "../KcContext";

export function WalletLogin({ kcContext, i18n }: Page<"login-oid4vp.ftl">) {
    const { crossDeviceQrCode, crossDeviceWalletUrl, crossDeviceStatusUrl, sameDeviceWalletUrl, url } =
        kcContext;
    const [expired, setExpired] = useState(false);
    useEffect(() => {
        if (!crossDeviceQrCode || !crossDeviceStatusUrl) return;
        // Use Keycloak 26.8.2's own polling, terminal confirmations and completion redirect.
        const moduleUrl = url.resourcesPath + "/js/authChecker.js";
        void import(/* @vite-ignore */ moduleUrl).then((module) =>
            module.startCrossDeviceStatusPolling(crossDeviceStatusUrl, () => setExpired(true)),
        );
    }, [crossDeviceQrCode, crossDeviceStatusUrl, url.resourcesPath]);
    return (
        <Template
            kcContext={kcContext}
            i18n={i18n}
            doUseDefaultCss={false}
            headerNode={i18n.msg("oid4vpLoginTitle")}
        >
            {crossDeviceQrCode &&
                (expired ? (
                    <p role="status">
                        {i18n.msg("oid4vpQrExpired")}{" "}
                        <a href={url.loginRestartFlowUrl}>{i18n.msg("doClickHere")}</a>
                    </p>
                ) : (
                    <div
                        id="oid4vp-qr-block"
                        className="flex flex-col gap-3 text-center"
                        data-oid4vp-wallet-url={crossDeviceWalletUrl}
                    >
                        <img
                            id="oid4vp-qr-code"
                            className="mx-auto"
                            src={"data:image/png;base64," + crossDeviceQrCode}
                            alt={i18n.msgStr("oid4vpQrCodeAlt")}
                        />
                        <strong>{i18n.msg("oid4vpScanQrCodeTitle")}</strong>
                        <p>{i18n.msg("oid4vpScanQrCode")}</p>
                    </div>
                ))}
            {sameDeviceWalletUrl && (
                <>
                    {crossDeviceQrCode && <Separator />}
                    <Button asChild>
                        <a id="oid4vp-open-wallet" href={sameDeviceWalletUrl}>
                            {i18n.msg("oid4vpOpenWalletApp")}
                        </a>
                    </Button>
                </>
            )}
        </Template>
    );
}

export function CredentialOffer({ kcContext, i18n }: Page<"oid4vc-credential-offer.ftl">) {
    const { credentialDisplayName: name, credentialOffer, skipCancelButton, url, messagesPerField } = kcContext;
    return (
        <Template
            kcContext={kcContext}
            i18n={i18n}
            doUseDefaultCss={false}
            headerNode={i18n.msg("credentialOfferTitle", name)}
            displayMessage={!messagesPerField.existsError("credentialOffer")}
        >
            <ol className="flex flex-col gap-6 text-sm">
                <li className="flex flex-col gap-3">
                    {i18n.msg("credentialOfferStep1", name)}
                    <img
                        className="mx-auto"
                        id="kc-credential-offer-qr-code"
                        src={"data:image/png;base64," + credentialOffer.qrCode}
                        alt={i18n.msgStr("cnQrAlt")}
                    />
                    <a id="credential-offer-uri-link" href={credentialOffer.uri}>
                        {i18n.msg("credentialOfferUri")}
                    </a>
                </li>
                <li>{i18n.msg("credentialOfferStep2", name)}</li>
            </ol>
            <form
                id="kc-cred-offer-settings-form"
                className="flex flex-col gap-6"
                method="post"
                action={url.loginAction}
                noValidate
            >
                <Button id="continue-vc-offer" type="submit">
                    {i18n.msg("doContinue")}
                </Button>
                {skipCancelButton === undefined && (
                    <Button id="cancel-vc-offer" name="cancel-aia" value="true" variant="outline">
                        {i18n.msg("doCancel")}
                    </Button>
                )}
            </form>
        </Template>
    );
}
