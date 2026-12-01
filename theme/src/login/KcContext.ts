import type { ExtendKcContext, KcContext as Base } from "keycloakify/login/KcContext";
import type { I18n } from "./i18n";

type Captcha = { cnChallengeId: string; cnCaptchaImage: string };
type Methods = { auth?: { authenticationSelections?: { authExecId: string; providerId: string }[] } };
type KcContextExtensionPerPage = {
    "login.ftl": Methods;
    "login-verify-email.ftl": { verifyEmail?: string };
    "cn-phone-login.ftl": Captcha &
        Methods & {
            cnPhone: string;
            cnCooldownSeconds: number;
            cnAllowRegistration: boolean;
            cnConfirmRegistration: boolean;
            social?: Base.Login["social"];
        };
    "cn-local-captcha.ftl": Captcha;
    "login-idp-link-confirm.ftl": { idpDisplayName?: string; hideReviewButton?: boolean };
    "error.ftl": { traceId?: string };
    "login-oid4vp.ftl": {
        crossDeviceQrCode?: string;
        crossDeviceWalletUrl?: string;
        crossDeviceStatusUrl?: string;
        sameDeviceWalletUrl?: string;
    };
    "oid4vc-credential-offer.ftl": {
        credentialDisplayName: string;
        credentialOffer: { qrCode: string; uri: string };
        skipCancelButton?: boolean;
    };
};
export type KcContext = ExtendKcContext<{ properties: {} }, KcContextExtensionPerPage>;
export type Page<Id extends KcContext["pageId"]> = {
    kcContext: Extract<KcContext, { pageId: Id }>;
    i18n: I18n;
};
