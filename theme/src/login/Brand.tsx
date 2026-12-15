import { useEffect, useState } from "react";
import { ShieldCheck } from "lucide-react";
import type { I18n } from "./i18n";

type Brand = Partial<Record<"name" | "subtitle" | "systemName" | "logoUrl" | "backgroundUrl", string>>;

function isLoopbackHost(hostname: string) {
    const lower = hostname.toLowerCase();
    return lower === "localhost" || lower === "127.0.0.1" || lower === "::1" || lower === "[::1]";
}

function imageUrl(value: unknown) {
    if (
        typeof value !== "string" ||
        value.length > 2048 ||
        /[\s\\\x00-\x1f\x7f]/u.test(value) ||
        !/^(https?:\/\/|\/(?!\/|%2f|%5c))/i.test(value)
    )
        return;
    try {
        const isRelative = value.startsWith("/");
        const url = new URL(value, location.origin);
        if (url.username || url.password) return;
        if (isRelative) {
            if (url.origin === location.origin && (url.protocol === "https:" || url.protocol === "http:")) return url.href;
            return;
        }
        if (url.protocol === "https:") return url.href;
        if (url.protocol === "http:" && location.protocol !== "https:" && isLoopbackHost(url.hostname)) {
            return url.href;
        }
    } catch {
        /* Fall back to the bundled artwork. */
    }
}

export function BrandPanel({
    loginUrl,
    resourcesPath,
    i18n,
}: {
    loginUrl?: string;
    resourcesPath: string;
    i18n: I18n;
}) {
    const [brand, setBrand] = useState<Brand>({});
    const [background, setBackground] = useState(false);
    const [logo, setLogo] = useState(false);
    useEffect(() => {
        if (!loginUrl) return;
        const endpoint = new URL(loginUrl, location.href);
        if (endpoint.origin !== location.origin || !endpoint.pathname.endsWith("/login-actions/authenticate"))
            return;
        endpoint.pathname = endpoint.pathname.replace(/\/login-actions\/authenticate$/, "/cn-branding/config");
        endpoint.search = endpoint.hash = "";
        const controller = new AbortController();
        fetch(endpoint, { credentials: "omit", redirect: "error", signal: controller.signal })
            .then((response) => (response.ok ? response.json() : null))
            .then((data) => {
                if (!data || controller.signal.aborted) return;
                const safe: Brand = {
                    logoUrl: imageUrl(data.logoUrl),
                    backgroundUrl: imageUrl(data.backgroundUrl),
                };
                for (const key of ["name", "subtitle", "systemName"] as const) {
                    if (typeof data[key] === "string" && data[key].trim() && data[key].length <= 180)
                        safe[key] = data[key];
                }
                setBrand(safe);
            })
            .catch(() => {});
        return () => controller.abort();
    }, [loginUrl]);
    return (
        <aside className={"hero relative isolate flex min-w-0 flex-col justify-between gap-4 overflow-hidden bg-muted p-6 text-white wrap-anywhere lg:p-10" + (background ? " has-background" : "")}>
            <img
                id={background ? undefined : "brand-background"}
                className="absolute inset-0 -z-20 h-full w-full object-cover grayscale"
                src={resourcesPath + "/dist/illustration.svg"}
                alt=""
                referrerPolicy="no-referrer"
            />
            {brand.backgroundUrl && (
                <img
                    id={background ? "brand-background" : undefined}
                    className="absolute inset-0 -z-20 h-full w-full object-cover"
                    hidden={!background}
                    src={brand.backgroundUrl}
                    onLoad={() => setBackground(true)}
                    onError={() => setBackground(false)}
                    alt=""
                    referrerPolicy="no-referrer"
                />
            )}
            <div className="absolute inset-0 -z-10 bg-black/65 lg:bg-transparent lg:bg-linear-to-b lg:from-black/75 lg:via-transparent lg:to-black/80" />
            <div className="relative flex items-center gap-2.5 font-medium">
                <span
                    id="brand-mark"
                    className="grid size-6 shrink-0 place-items-center overflow-hidden rounded-md bg-primary text-primary-foreground"
                >
                    {!logo && <ShieldCheck className="size-4" />}
                    {brand.logoUrl && (
                        <img
                            src={brand.logoUrl}
                            alt=""
                            referrerPolicy="no-referrer"
                            hidden={!logo}
                            className="size-full object-contain"
                            onLoad={() => setLogo(true)}
                            onError={() => setLogo(false)}
                        />
                    )}
                </span>
                <span id="brand-system">{brand.systemName ?? i18n.msgStr("cnSystem")}</span>
            </div>
            <div className="relative flex flex-col gap-1">
                <h2 id="brand-name" className="text-xl font-semibold lg:text-4xl">{brand.name ?? i18n.msgStr("cnBrandName")}</h2>
                <p id="brand-subtitle" className="text-sm">{brand.subtitle ?? i18n.msgStr("cnBrandSubtitle")}</p>
            </div>
        </aside>
    );
}
