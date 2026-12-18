package io.github.gengdapeng.keycloakcn;

import com.fasterxml.jackson.databind.JsonNode;
import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.regex.Pattern;
import org.jboss.logging.Logger;
import org.keycloak.models.RealmModel;
import org.keycloak.util.JsonSerialization;

/**
 * Loads and validates protected deployment-level security event broadcast configuration from
 * {@code KC_CN_SECURITY_EVENT_TARGETS_FILE}. When unset, security event capture and dispatch
 * stay cleanly disabled with zero impact on existing deployments.
 */
final class SecurityEventConfig {
    static final String ENV_TARGETS_FILE = "KC_CN_SECURITY_EVENT_TARGETS_FILE";
    static final String ENV_SIGNING_KEY_FILE = "KC_CN_SECURITY_EVENT_SIGNING_KEY_FILE";
    static final String ENV_POLL_INTERVAL_MS = "KC_CN_SECURITY_EVENT_POLL_INTERVAL_MS";
    static final String ENV_TOKEN_TTL_SECONDS = "KC_CN_SECURITY_EVENT_TOKEN_TTL_SECONDS";
    static final String ENV_ALLOW_INSECURE_HTTP = "KC_CN_ALLOW_INSECURE_HTTP";

    static final String PLATFORM_TARGET_ID = "PLATFORM";
    static final long DEFAULT_POLL_INTERVAL_MS = 5_000L;
    static final int DEFAULT_TOKEN_TTL_SECONDS = 300;
    private static final long MAX_CONFIG_BYTES = 256L * 1024L;
    private static final Pattern SCHOOL_TARGET_ID = Pattern.compile("^org_[a-f0-9]{24}$");
    private static final Set<String> ROOT_KEYS = Set.of("version", "realms");
    private static final Set<String> REALM_KEYS = Set.of("realm", "sourceRef", "issuer", "targets");
    private static final Set<String> TARGET_KEYS = Set.of("targetId", "endpointUrl", "audienceOrigin");
    private static final Logger LOG = Logger.getLogger(SecurityEventConfig.class);

    record Target(String targetId, String endpointUrl, String audienceOrigin) {
        String audience() {
            return audienceOrigin + "/api/v1/auth/security-events";
        }
    }

    record RealmConfig(String realm, String sourceRef, String issuer, List<Target> targets) {}

    record Snapshot(Map<String, RealmConfig> byRealm, Map<String, RealmConfig> bySourceRef) {
        static final Snapshot EMPTY = new Snapshot(Map.of(), Map.of());

        RealmConfig forRealm(RealmModel realm) {
            if (realm == null) return null;
            var byName = realm.getName() == null ? null : byRealm.get(realm.getName());
            if (byName != null) return byName;
            return realm.getId() == null ? null : byRealm.get(realm.getId());
        }

        RealmConfig forRealmOrSource(String realmName, String realmId, String sourceRef) {
            if (realmName != null && byRealm.containsKey(realmName)) return byRealm.get(realmName);
            if (realmId != null && byRealm.containsKey(realmId)) return byRealm.get(realmId);
            return sourceRef == null ? null : bySourceRef.get(sourceRef);
        }
    }

    private record Cached(Path path, long mtimeNanos, long size, Snapshot snapshot) {}

    private final Function<String, String> env;
    private volatile Cached cached;

    SecurityEventConfig() {
        this(System::getenv);
    }

    SecurityEventConfig(Function<String, String> env) {
        this.env = env;
    }

    boolean isTargetsConfigured() {
        return !blank(env.apply(ENV_TARGETS_FILE));
    }

    boolean isSigningKeyConfigured() {
        return !blank(env.apply(ENV_SIGNING_KEY_FILE));
    }

    long pollIntervalMs() {
        String raw = env.apply(ENV_POLL_INTERVAL_MS);
        if (blank(raw)) return DEFAULT_POLL_INTERVAL_MS;
        try {
            long value = Long.parseLong(raw.strip());
            if (value < 250L || value > 60_000L) {
                throw new IllegalArgumentException("Poll interval out of range (250..60000): " + value);
            }
            return value;
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Invalid " + ENV_POLL_INTERVAL_MS, e);
        }
    }

    int tokenTtlSeconds() {
        String raw = env.apply(ENV_TOKEN_TTL_SECONDS);
        if (blank(raw)) return DEFAULT_TOKEN_TTL_SECONDS;
        try {
            int value = Integer.parseInt(raw.strip());
            if (value < 5 || value > 300) {
                throw new IllegalArgumentException("Token TTL out of range (5..300): " + value);
            }
            return value;
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Invalid " + ENV_TOKEN_TTL_SECONDS, e);
        }
    }

    boolean allowInsecureHttp() {
        return Boolean.parseBoolean(env.apply(ENV_ALLOW_INSECURE_HTTP));
    }

    Snapshot load() {
        String file = env.apply(ENV_TARGETS_FILE);
        if (blank(file)) return Snapshot.EMPTY;
        Path path = Path.of(file.strip());
        Cached current = cached;
        try {
            BasicFileAttributes attrs = Files.readAttributes(path, BasicFileAttributes.class);
            if (!attrs.isRegularFile()) {
                throw new IllegalArgumentException("Security event targets path must be a regular file");
            }
            if (attrs.size() > MAX_CONFIG_BYTES) {
                throw new IllegalArgumentException("Security event targets file exceeds maximum size");
            }
            long mtimeNanos = attrs.lastModifiedTime().toInstant().toEpochMilli() * 1_000_000L
                    + attrs.lastModifiedTime().toInstant().getNano();
            if (current != null && current.path().equals(path)
                    && current.mtimeNanos() == mtimeNanos && current.size() == attrs.size()) {
                return current.snapshot();
            }
            String content = Files.readString(path, StandardCharsets.UTF_8);
            Snapshot parsed = parse(content, allowInsecureHttp());
            cached = new Cached(path, mtimeNanos, attrs.size(), parsed);
            return parsed;
        } catch (IOException | RuntimeException e) {
            LOG.errorf("cn_security_event_targets_load_failed error=%s", e.getMessage());
            if (current != null && current.path().equals(path)) {
                return current.snapshot();
            }
            throw new IllegalStateException("Failed to load security event targets configuration", e);
        }
    }

    RealmConfig forRealm(RealmModel realm) {
        if (!isTargetsConfigured()) return null;
        return load().forRealm(realm);
    }

    static Snapshot parse(String jsonText, boolean allowInsecureHttp) {
        JsonNode root;
        try {
            root = JsonSerialization.mapper.readTree(jsonText);
        } catch (IOException e) {
            throw new IllegalArgumentException("Malformed JSON in security event targets file", e);
        }
        if (root == null || !root.isObject()) {
            throw new IllegalArgumentException("Security event targets root must be a JSON object");
        }
        requireAllowedKeys(root, ROOT_KEYS, "root");
        if (!root.has("version") || !root.get("version").isIntegralNumber() || root.get("version").asInt() != 1) {
            throw new IllegalArgumentException("Security event targets version must be 1");
        }
        JsonNode realmsNode = root.get("realms");
        if (realmsNode == null || !realmsNode.isArray() || realmsNode.isEmpty()) {
            throw new IllegalArgumentException("Security event targets realms must be a non-empty array");
        }
        var byRealm = new HashMap<String, RealmConfig>();
        var bySourceRef = new HashMap<String, RealmConfig>();
        for (JsonNode realmNode : realmsNode) {
            if (!realmNode.isObject()) {
                throw new IllegalArgumentException("Each realm entry must be a JSON object");
            }
            requireAllowedKeys(realmNode, REALM_KEYS, "realm");
            String realm = requiredText(realmNode, "realm", 128);
            String sourceRef = requiredText(realmNode, "sourceRef", 256);
            String issuer = validateIssuer(requiredText(realmNode, "issuer", 512));
            if (byRealm.containsKey(realm)) {
                throw new IllegalArgumentException("Duplicate realm in targets file: " + realm);
            }
            if (bySourceRef.containsKey(sourceRef)) {
                throw new IllegalArgumentException("Duplicate sourceRef in targets file: " + sourceRef);
            }
            JsonNode targetsNode = realmNode.get("targets");
            if (targetsNode == null || !targetsNode.isArray() || targetsNode.isEmpty()) {
                throw new IllegalArgumentException("Realm targets must be a non-empty array");
            }
            var targets = new ArrayList<Target>(targetsNode.size());
            var seenTargetIds = new HashSet<String>();
            for (JsonNode targetNode : targetsNode) {
                if (!targetNode.isObject()) {
                    throw new IllegalArgumentException("Each target entry must be a JSON object");
                }
                requireAllowedKeys(targetNode, TARGET_KEYS, "target");
                String targetId = validateTargetId(requiredText(targetNode, "targetId", 64));
                if (!seenTargetIds.add(targetId)) {
                    throw new IllegalArgumentException("Duplicate targetId for realm " + realm + ": " + targetId);
                }
                String endpointUrl = validateEndpointUrl(requiredText(targetNode, "endpointUrl", 512), allowInsecureHttp);
                String audienceOrigin = validateAudienceOrigin(requiredText(targetNode, "audienceOrigin", 255), allowInsecureHttp);
                targets.add(new Target(targetId, endpointUrl, audienceOrigin));
            }
            var cfg = new RealmConfig(realm, sourceRef, issuer, List.copyOf(targets));
            byRealm.put(realm, cfg);
            bySourceRef.put(sourceRef, cfg);
        }
        return new Snapshot(Map.copyOf(byRealm), Map.copyOf(bySourceRef));
    }

    private static String validateTargetId(String targetId) {
        if (PLATFORM_TARGET_ID.equals(targetId) || SCHOOL_TARGET_ID.matcher(targetId).matches()) {
            return targetId;
        }
        throw new IllegalArgumentException("Invalid targetId: must be PLATFORM or org_<24hex>");
    }

    private static String validateIssuer(String raw) {
        URI uri;
        try {
            uri = URI.create(raw);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Invalid issuer URI", e);
        }
        if (!uri.isAbsolute() || uri.getHost() == null || uri.getUserInfo() != null
                || uri.getFragment() != null || !"https".equalsIgnoreCase(uri.getScheme())) {
            throw new IllegalArgumentException("Issuer must be a valid https URI");
        }
        return raw;
    }

    private static String validateEndpointUrl(String raw, boolean allowInsecureHttp) {
        URI uri;
        try {
            uri = URI.create(raw);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Invalid endpointUrl URI", e);
        }
        HttpTransport.endpoint(uri, allowInsecureHttp);
        return raw;
    }

    private static String validateAudienceOrigin(String raw, boolean allowInsecureHttp) {
        URI uri;
        try {
            uri = URI.create(raw);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Invalid audienceOrigin URI", e);
        }
        HttpTransport.endpoint(uri, allowInsecureHttp);
        if (uri.getRawQuery() != null || (uri.getRawPath() != null && !uri.getRawPath().isEmpty() && !"/".equals(uri.getRawPath()))) {
            throw new IllegalArgumentException("audienceOrigin must not contain a path or query");
        }
        String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
        String host = uri.getHost().toLowerCase(Locale.ROOT);
        int port = uri.getPort();
        return port > 0 ? scheme + "://" + host + ":" + port : scheme + "://" + host;
    }

    private static void requireAllowedKeys(JsonNode node, Set<String> allowed, String scope) {
        var names = node.fieldNames();
        while (names.hasNext()) {
            String key = names.next();
            if (!allowed.contains(key)) {
                throw new IllegalArgumentException("Unexpected field in " + scope + ": " + key);
            }
        }
    }

    private static String requiredText(JsonNode node, String field, int maxLength) {
        JsonNode child = node.get(field);
        if (child == null || !child.isTextual()) {
            throw new IllegalArgumentException("Missing string field: " + field);
        }
        String value = child.asText().strip();
        if (value.isEmpty() || value.length() > maxLength || value.indexOf('\0') >= 0) {
            throw new IllegalArgumentException("Invalid string field: " + field);
        }
        return value;
    }

    private static boolean blank(String value) {
        return value == null || value.isBlank();
    }
}
