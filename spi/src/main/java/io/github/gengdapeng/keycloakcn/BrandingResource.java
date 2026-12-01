package io.github.gengdapeng.keycloakcn;

import jakarta.ws.rs.GET;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.ext.Provider;
import java.net.URI;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import org.keycloak.models.KeycloakSession;
import org.keycloak.services.resource.RealmResourceProvider;

@Provider
public final class BrandingResource implements RealmResourceProvider {
    private final KeycloakSession session;

    public BrandingResource(KeycloakSession session) {
        this.session = session;
    }

    @Override public Object getResource() { return this; }
    @Override public void close() {}

    @GET
    @Path("config")
    @Produces(MediaType.APPLICATION_JSON)
    public Response config() {
        var realm = session.getContext().getRealm();
        if (realm == null || !realm.isEnabled()) return Response.status(403).header("Cache-Control", "no-store").build();
        var settings = new CnSettings("branding", Map.of(), realm);
        Map<String, String> config = new LinkedHashMap<>();
        for (String name : List.of("name", "subtitle", "systemName", "logoUrl", "backgroundUrl")) {
            String value = settings.get(name, "");
            if (name.endsWith("Url")) value = sanitizeUrl(value);
            if (!value.isEmpty() && value.length() <= (name.endsWith("Url") ? 2048 : 180)) config.put(name, value);
        }
        return Response.ok(config).header("Cache-Control", "no-cache").build();
    }

    static String sanitizeUrl(String value) {
        if (value == null || value.length() > 2048 || value.indexOf('\\') >= 0
                || value.chars().anyMatch(c -> c <= 32 || c == 127)) return "";
        try {
            URI uri = URI.create(value);
            if (value.startsWith("/")) {
                String path = uri.getRawPath() == null ? "" : uri.getRawPath().toLowerCase(Locale.ROOT);
                return !value.startsWith("//") && !path.startsWith("/%2f") && !path.startsWith("/%5c")
                        && uri.getRawAuthority() == null ? value : "";
            }
            return uri.getHost() != null && uri.getRawUserInfo() == null
                    && ("http".equalsIgnoreCase(uri.getScheme()) || "https".equalsIgnoreCase(uri.getScheme())) ? value : "";
        } catch (IllegalArgumentException e) {
            return "";
        }
    }

    public static final class Factory extends CnResourceFactory {
        @Override public String getId() { return "cn-branding"; }
        @Override public RealmResourceProvider create(KeycloakSession session) { return new BrandingResource(session); }
    }
}
