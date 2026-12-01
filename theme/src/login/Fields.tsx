import { useState, type ComponentProps, type MouseEvent, type ReactNode } from "react";
import { Eye, EyeOff, CircleAlert, CircleCheck, Info, TriangleAlert } from "lucide-react";
import { kcSanitize } from "keycloakify/lib/kcSanitize";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Checkbox } from "@/components/ui/checkbox";
import { Label } from "@/components/ui/label";
import type { I18n } from "./i18n";

export function Notice({
    summary,
    type = "error",
}: {
    summary: string;
    type?: "error" | "warning" | "info" | "success";
}) {
    const Icon = { error: CircleAlert, warning: TriangleAlert, success: CircleCheck, info: Info }[type];
    return (
        <Alert role={type === "error" ? "alert" : "status"} className={"notice notice-" + type}>
            <Icon />
            <AlertDescription dangerouslySetInnerHTML={{ __html: kcSanitize(summary) }} />
        </Alert>
    );
}
export function PasswordInput({ i18n, ...props }: ComponentProps<typeof Input> & { id: string; i18n: I18n }) {
    const [shown, setShown] = useState(false);
    return (
        <div className="relative">
            <Input {...props} className="pe-11" type={shown ? "text" : "password"} />
            <Button
                type="button"
                variant="ghost"
                size="icon-sm"
                className="absolute end-1 top-1/2 -translate-y-1/2 text-muted-foreground"
                aria-controls={props.id}
                aria-label={i18n.msgStr(shown ? "hidePassword" : "showPassword")}
                onClick={() => setShown(!shown)}
            >
                {shown ? <EyeOff /> : <Eye />}
            </Button>
        </div>
    );
}
export function CheckField({
    name,
    children,
    ...props
}: ComponentProps<typeof Checkbox> & { name: string; children: ReactNode }) {
    return (
        <div className="flex items-start gap-2">
            <Checkbox id={name} name={name} {...props} />
            <Label htmlFor={name} className="leading-4 font-normal">
                {children}
            </Label>
        </div>
    );
}
// These actions post the current fields without validating the login/verification inputs.
export function submitSecondaryIntent({ currentTarget: button }: MouseEvent<HTMLButtonElement>) {
    const form = button.form!;
    form.addEventListener("formdata", (event) => event.formData.set("intent", button.value), { once: true });
    form.submit();
}

export function CaptchaField({ id, image, i18n }: { id: string; image: string; i18n: I18n }) {
    return (
        <div className="field">
            <Label htmlFor="captcha">{i18n.msg("cnCaptchaLabel")}</Label>
            <input type="hidden" name="challengeId" value={id} />
            <div className="flex items-center gap-2">
                <Input
                    id="captcha"
                    name="captcha"
                    maxLength={8}
                    autoComplete="off"
                    autoCapitalize="characters"
                    spellCheck={false}
                    dir="ltr"
                />
                <img
                    id="cn-captcha-image"
                    className="w-28 shrink-0 rounded border"
                    src={image}
                    width="172"
                    height="56"
                    alt={i18n.msgStr("cnCaptchaAlt")}
                />
                <Button
                    size="sm"
                    variant="link"
                    className="px-0"
                    type="button"
                    value="refresh"
                    onClick={submitSecondaryIntent}
                >
                    {i18n.msg("cnCaptchaRefresh")}
                </Button>
            </div>
        </div>
    );
}
