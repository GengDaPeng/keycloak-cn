import { useRef, useState, type MouseEvent } from "react";
import type { Page } from "./KcContext";
import type { I18n } from "./i18n";

type Context = Page<"login.ftl" | "cn-phone-login.ftl" | "cn-local-captcha.ftl">["kcContext"];
type FieldName = "phone" | "captcha" | "otp" | "confirmRegistration";
type Result = {
    challengeId: string;
    captchaImage: string;
    phone: string;
    cooldownSeconds: number;
} & (
    | { status: "ok"; messageKey: null; field: null }
    | { status: "sent"; messageKey: "cnOtpSent"; field: null }
    | { status: "error"; messageKey: "cnSendCooldown" | "cnSmsUnavailable"; field: null }
    | { status: "error"; messageKey: "cnCaptchaInvalid"; field: "captcha" }
    | { status: "error"; messageKey: "cnPhoneInvalid"; field: "phone" }
);

export function useCaptchaAction(ctx: Context, i18n: I18n) {
    const [loginAction, setLoginAction] = useState(ctx.url.loginAction);
    const [result, setResult] = useState<Result>();
    const [busy, setBusy] = useState(false);
    const [failed, setFailed] = useState(false);
    const pending = useRef(false);
    const [editedFields, setEditedFields] = useState<FieldName[]>([]);
    const hasInitialFieldError = ctx.messagesPerField.existsError("phone", "captcha", "otp", "confirmRegistration");

    function fieldError(field: FieldName) {
        if (editedFields.includes(field)) return undefined;
        if (result) return result.field === field ? i18n.msgStr(result.messageKey) : undefined;
        return ctx.messagesPerField.getFirstError(field);
    }

    function clearFieldError(field: FieldName) {
        if (fieldError(field)) setEditedFields(fields => [...fields, field]);
    }

    // The broker links and forms share the one-use action code issued with the page.
    function sessionLink(href: string) {
        if (loginAction === ctx.url.loginAction) return href;
        const url = new URL(href, location.href);
        const original = new URL(ctx.url.loginAction, location.href).searchParams.get("session_code");
        if (url.origin === location.origin && original && url.searchParams.get("session_code") === original) {
            url.searchParams.set("session_code", new URL(loginAction).searchParams.get("session_code")!);
            return url.href;
        }
        return href;
    }

    async function onSecondary(event: MouseEvent<HTMLButtonElement>) {
        const button = event.currentTarget;
        const form = button.form!;
        if (pending.current) return;
        const intent = button.value;
        const body = new URLSearchParams();
        const fields = new FormData(form);
        for (const key of ["cnAuthMethod", "phone", "challengeId", "captcha", "confirmRegistration"]) {
            const value = fields.get(key);
            if (typeof value === "string") body.set(key, value);
        }
        body.set("intent", intent);
        pending.current = true;
        setBusy(true);
        try {
            const response = await fetch(loginAction, {
                method: "POST", mode: "same-origin", credentials: "same-origin",
                headers: { Accept: "application/json", "X-Requested-With": "fetch",
                    "Content-Type": "application/x-www-form-urlencoded;charset=UTF-8" },
                body,
            });
            const next = response.headers.get("X-Login-Action");
            const json = response.headers.get("Content-Type")?.split(";")[0].trim().toLowerCase() === "application/json";
            // Keycloak can also negotiate an OAuth JSON error before invoking our authenticator.
            const sessionError = !next && [400, 401, 403, 410].includes(response.status);
            if (!json || sessionError) {
                form.addEventListener("formdata", e => e.formData.set("intent", intent), { once: true });
                form.submit();
                return;
            }
            if (!response.ok || !next) throw new Error("Missing login action");
            const action = new URL(next, location.href);
            if (action.origin !== location.origin || action.pathname !== new URL(form.action).pathname
                || !action.searchParams.get("session_code")) {
                throw new Error("Invalid login action");
            }
            const update: Result = await response.json();
            setLoginAction(action.href);
            setResult(update);
            setEditedFields([]);
            setFailed(false);
        } catch {
            // The server may already have processed a send. Leave retries to the user.
            setFailed(true);
        } finally {
            pending.current = false;
            setBusy(false);
        }
    }

    return { loginAction, sessionLink, result, busy, failed, onSecondary, hasInitialFieldError, fieldError, clearFieldError,
        id: result?.challengeId ?? ctx.cnChallengeId ?? "", image: result?.captchaImage ?? ctx.cnCaptchaImage ?? "" };
}

export type CaptchaAction = ReturnType<typeof useCaptchaAction>;
