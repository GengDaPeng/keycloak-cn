import type { ExtendKcContext, KcContext as Base } from "keycloakify/login/KcContext";
import type { I18n } from "./i18n";

type Captcha = { readonly cnChallengeId: string; readonly cnCaptchaImage: string };
type Sms = Captcha & {
    readonly cnPhone: string;
    readonly cnFixedPhoneMasked?: string;
    readonly cnExternalConsent?: boolean;
    readonly cnCooldownSeconds: number;
    readonly cnAllowRegistration: boolean;
    readonly cnConfirmRegistration: boolean;
};
type Methods = { auth?: { authenticationSelections?: { authExecId: string; providerId: string }[] } };
type KcContextExtensionPerPage = {
    "login.ftl": Methods & Partial<Sms> & {
        readonly cnSmsTabEnabled?: boolean;
        readonly cnPasswordDisabled?: boolean;
        readonly cnAccountMismatch?: boolean;
        readonly cnActiveTab?: "password" | "sms";
        readonly cnLoginIdentifierMode?: "phone" | "all";
    };
    "cn-phone-login.ftl": Sms & Methods & { social?: Base.Login["social"] };
    "cn-phone-consent.ftl": {
        readonly cnConsentPhoneMasked: string;
        readonly cnRegistrationRef: string;
        readonly cnTermsVersion: string;
        readonly cnTermsTitle: string;
        readonly cnTermsText: string;
        readonly cnPrivacyVersion: string;
        readonly cnPrivacyTitle: string;
        readonly cnPrivacyText: string;
    };
    "cn-local-captcha.ftl": Captcha;
    "login-update-password.ftl": {
        readonly cnPasswordMode?: "set" | "update";
        readonly cnLogoutOtherSessions?: boolean;
    };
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
