import { useEffect, useState } from "react";
import { ShieldCheck } from "lucide-react";
import type { I18n } from "./i18n";

type Brand = Partial<Record<"name" | "subtitle" | "systemName" | "logoUrl" | "backgroundUrl", string>>;

function imageUrl(value: unknown) {
    if (
        typeof value !== "string" ||
        value.length > 2048 ||
        /[\s\\\x00-\x1f\x7f]/u.test(value) ||
        !/^(https?:\/\/|\/(?!\/|%2f|%5c))/i.test(value)
    )
        return;
    try {
        const url = new URL(value, location.origin);
        if (["http:", "https:"].includes(url.protocol) && !url.username && !url.password) return url.href;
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
        <aside className={"hero" + (background ? " has-background" : "")}>
            <img
                id={background ? undefined : "brand-background"}
                className="hero-art"
                src={resourcesPath + "/dist/illustration.svg"}
                alt=""
                referrerPolicy="no-referrer"
            />
            {brand.backgroundUrl && (
                <img
                    id={background ? "brand-background" : undefined}
                    className="hero-art"
                    hidden={!background}
                    src={brand.backgroundUrl}
                    onLoad={() => setBackground(true)}
                    onError={() => setBackground(false)}
                    alt=""
                    referrerPolicy="no-referrer"
                />
            )}
            <div className="hero-shade" />
            <div className="relative flex items-center gap-2.5 font-medium">
                <span
                    id="brand-mark"
                    className="grid size-8 place-items-center overflow-hidden rounded-lg bg-white text-stone-900"
                >
                    {!logo && <ShieldCheck size={20} />}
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
            <div className="hero-copy relative">
                <h2 id="brand-name">{brand.name ?? i18n.msgStr("cnBrandName")}</h2>
                <p id="brand-subtitle">{brand.subtitle ?? i18n.msgStr("cnBrandSubtitle")}</p>
            </div>
        </aside>
    );
}
