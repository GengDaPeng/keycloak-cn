import type { ExtendKcContext, KcContext as Base } from "keycloakify/login/KcContext";
import type { I18n } from "./i18n";

type Captcha = { readonly cnChallengeId: string; readonly cnCaptchaImage: string };
type Sms = Captcha & {
    readonly cnPhone: string;
    readonly cnCooldownSeconds: number;
    readonly cnAllowRegistration: boolean;
    readonly cnConfirmRegistration: boolean;
};
type Methods = { auth?: { authenticationSelections?: { authExecId: string; providerId: string }[] } };
type KcContextExtensionPerPage = {
    "login.ftl": Methods & Partial<Sms> & {
        readonly cnSmsTabEnabled?: boolean;
        readonly cnActiveTab?: "password" | "sms";
        readonly cnLoginIdentifierMode?: "phone" | "all";
    };
    "cn-phone-login.ftl": Sms & Methods & { social?: Base.Login["social"] };
    "cn-local-captcha.ftl": Captcha;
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
