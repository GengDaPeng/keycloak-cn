import { useState, type ComponentProps, type ReactNode } from "react";
import { Eye, EyeOff, CircleAlert, CircleCheck, Info, TriangleAlert } from "lucide-react";
import { kcSanitize } from "keycloakify/lib/kcSanitize";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { InputGroup, InputGroupAddon, InputGroupButton, InputGroupInput } from "@/components/ui/input-group";
import { Checkbox } from "@/components/ui/checkbox";
import { Field, FieldError, FieldLabel } from "@/components/ui/field";
import type { CaptchaAction } from "./useCaptchaAction";
import type { I18n } from "./i18n";

export function Notice({
    summary,
    children,
    type = "error",
}: {
    summary?: string;
    children?: ReactNode;
    type?: "error" | "warning" | "info" | "success";
}) {
    const Icon = { error: CircleAlert, warning: TriangleAlert, success: CircleCheck, info: Info }[type];
    const content = summary === undefined ? children : <span dangerouslySetInnerHTML={{ __html: kcSanitize(summary) }} />;
    return (
        <Alert
            role={type === "error" ? "alert" : "status"}
            variant={type === "error" ? "destructive" : "default"}
        >
            <Icon />
            {type === "error" ? (
                <AlertTitle className="line-clamp-none">{content}</AlertTitle>
            ) : (
                <AlertDescription>{content}</AlertDescription>
            )}
        </Alert>
    );
}
export function PasswordInput({ i18n, ...props }: ComponentProps<typeof Input> & { id: string; i18n: I18n }) {
    const [shown, setShown] = useState(false);
    return (
        <InputGroup>
            <InputGroupInput {...props} type={shown ? "text" : "password"} />
            <InputGroupAddon align="inline-end">
                <InputGroupButton
                    type="button"
                    size="icon-xs"
                    aria-controls={props.id}
                    aria-label={i18n.msgStr(shown ? "hidePassword" : "showPassword")}
                    onClick={() => setShown(!shown)}
                >
                    {shown ? <EyeOff /> : <Eye />}
                </InputGroupButton>
            </InputGroupAddon>
        </InputGroup>
    );
}
export function CheckField({
    name,
    children,
    ...props
}: ComponentProps<typeof Checkbox> & { name: string; children: ReactNode }) {
    return (
        <Field orientation="horizontal">
            <Checkbox id={name} name={name} {...props} />
            <FieldLabel htmlFor={name}>
                {children}
            </FieldLabel>
        </Field>
    );
}
export function CaptchaNotice({ action, i18n, initial }: { action: CaptchaAction; i18n: I18n; initial?: ReactNode }) {
    if (action.failed) return <Notice>{i18n.msg("cnActionUnavailable")}</Notice>;
    if (!action.result) return action.hasInitialFieldError ? null : initial;
    const { status, messageKey, field } = action.result;
    if (field) return null;
    return messageKey && <Notice type={status === "sent" ? "success" : "error"}>{i18n.msg(messageKey)}</Notice>;
}

export function CaptchaField({ action, i18n, error }: { action: CaptchaAction; i18n: I18n; error?: string }) {
    return (
        <Field data-invalid={!!error || undefined}>
            <FieldLabel htmlFor="captcha">{i18n.msg("cnCaptchaLabel")}</FieldLabel>
            <input type="hidden" name="challengeId" value={action.id} />
            <div className="flex items-center gap-2">
                <Input
                    key={action.id}
                    id="captcha"
                    name="captcha"
                    maxLength={8}
                    autoComplete="off"
                    autoCapitalize="characters"
                    aria-invalid={!!error}
                    aria-describedby={error ? "input-error-captcha" : undefined}
                    onChange={() => action.clearFieldError("captcha")}
                    spellCheck={false}
                    dir="ltr"
                />
                <Button type="button" variant="ghost" value="refresh" disabled={action.busy} onClick={action.onSecondary}
                    aria-label={i18n.msgStr("cnCaptchaAlt") + " · " + i18n.msgStr("cnCaptchaRefresh")}
                    className="h-auto w-28 shrink-0 p-0">
                    <img id="cn-captcha-image" className="w-full rounded border" src={action.image}
                        width="172" height="56" alt={i18n.msgStr("cnCaptchaAlt")} />
                </Button>
                <Button size="sm" variant="link" className="px-0" type="button" value="refresh"
                    disabled={action.busy} onClick={action.onSecondary}>
                    {i18n.msg("cnCaptchaRefresh")}
                </Button>
            </div>
            <FieldError id="input-error-captcha">{error}</FieldError>
        </Field>
    );
}
