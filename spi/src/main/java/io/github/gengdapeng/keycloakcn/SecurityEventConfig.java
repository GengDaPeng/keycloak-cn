package io.github.gengdapeng.keycloakcn;

import com.fasterxml.jackson.databind.JsonNode;
import java.io.IOException;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.EdECPrivateKey;
import java.security.interfaces.RSAPrivateKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.NamedParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.regex.Pattern;
import org.keycloak.util.JsonSerialization;

/** Loads and caches security-event target and signing-key files with fail-closed validation. */
final class SecurityEventConfig {
    static final String TARGETS_FILE_ENV = "KC_CN_SECURITY_EVENT_TARGETS_FILE";
    static final String SIGNING_KEY_FILE_ENV = "KC_CN_SECURITY_EVENT_SIGNING_KEY_FILE";
    static final String POLL_INTERVAL_ENV = "KC_CN_SECURITY_EVENT_POLL_INTERVAL_MS";
    static final long DEFAULT_POLL_INTERVAL_MS = 5_000L;
    static final int MAX_TARGETS_BYTES = 256 * 1024;
    static final int MAX_SIGNING_KEY_BYTES = 64 * 1024;

    private static final Pattern ORG_TARGET = Pattern.compile("^org_[a-f0-9]{24}$");
    private static final Set<String> SUPPORTED_ALGS = Set.of("EdDSA", "RS256", "ES256", "PS256");
    private static final Set<String> TARGET_FIELDS = Set.of("targetId", "audienceOrigin", "endpointUrl");
    private static final Set<String> REALM_FIELDS = Set.of("sourceRef", "issuer", "targets");
    private static final Set<String> KEY_FIELDS = Set.of("version", "kid", "alg", "privateKeyPem");

    record Target(String targetId, String audienceOrigin, URI endpointUrl) {}
    record RealmConfig(String sourceRef, String issuer, List<Target> targets) {
        Target findTarget(String targetId) {
            for (var target : targets) {
                if (target.targetId().equals(targetId)) return target;
            }
            return null;
        }
    }
    record TargetsConfig(Map<String, RealmConfig> realms) {}
    record SigningKeyConfig(String kid, String alg, PrivateKey privateKey) {}
    private record Cached<T>(String path, long mtimeMillis, long size, boolean insecureHttp, T value) {}

    private final Function<String, String> env;
    private volatile Cached<TargetsConfig> targetsCache;
    private volatile Cached<SigningKeyConfig> keyCache;

    SecurityEventConfig() { this(System::getenv); }
    SecurityEventConfig(Function<String, String> env) { this.env = env; }

    boolean allowInsecureHttp() { return Boolean.parseBoolean(env.apply("KC_CN_ALLOW_INSECURE_HTTP")); }

    boolean isDisabled() {
        return blankToNull(env.apply(TARGETS_FILE_ENV)) == null && blankToNull(env.apply(SIGNING_KEY_FILE_ENV)) == null;
    }

    long pollIntervalMs() {
        String raw = env.apply(POLL_INTERVAL_ENV);
        if (raw == null || raw.isBlank()) return DEFAULT_POLL_INTERVAL_MS;
        long value = Long.parseLong(raw.strip());
        if (value < 200L || value > 60_000L) throw new IllegalStateException("Invalid poll interval");
        return value;
    }

    /** Returns null when both env vars are unset (gracefully disabled). Throws on partial or invalid config. */
    TargetsConfig loadTargetsOrDisabled() {
        String targetsPath = blankToNull(env.apply(TARGETS_FILE_ENV));
        String keyPath = blankToNull(env.apply(SIGNING_KEY_FILE_ENV));
        if (targetsPath == null && keyPath == null) {
            targetsCache = null;
            keyCache = null;
            return null;
        }
        if (targetsPath == null || keyPath == null) {
            targetsCache = null;
            keyCache = null;
            throw new IllegalStateException("Both security-event targets and signing-key files must be configured");
        }
        // Validate signing key availability eagerly so capture fails closed if key file is missing or broken.
        loadSigningKey(keyPath);
        return loadTargets(targetsPath);
    }

    TargetsConfig loadTargets() {
        String targetsPath = blankToNull(env.apply(TARGETS_FILE_ENV));
        if (targetsPath == null) {
            targetsCache = null;
            throw new IllegalStateException("Missing " + TARGETS_FILE_ENV);
        }
        return loadTargets(targetsPath);
    }

    SigningKeyConfig loadSigningKey() {
        String keyPath = blankToNull(env.apply(SIGNING_KEY_FILE_ENV));
        if (keyPath == null) {
            keyCache = null;
            throw new IllegalStateException("Missing " + SIGNING_KEY_FILE_ENV);
        }
        return loadSigningKey(keyPath);
    }

    private synchronized TargetsConfig loadTargets(String rawPath) {
        boolean insecure = allowInsecureHttp();
        try {
            Path path = validatePath(rawPath);
            PosixFileAttributes attrs = validateFile(path, MAX_TARGETS_BYTES);
            long mtime = attrs.lastModifiedTime().toMillis();
            long size = attrs.size();
            var cached = targetsCache;
            if (cached != null && cached.path().equals(rawPath) && cached.mtimeMillis() == mtime
                    && cached.size() == size && cached.insecureHttp() == insecure) {
                return cached.value();
            }
            byte[] bytes = readBounded(path, MAX_TARGETS_BYTES);
            TargetsConfig parsed = parseTargets(bytes, insecure);
            targetsCache = new Cached<>(rawPath, mtime, size, insecure, parsed);
            return parsed;
        } catch (RuntimeException | IOException e) {
            targetsCache = null;
            throw e instanceof IllegalStateException ise ? ise : new IllegalStateException("Invalid security-event targets config", e);
        }
    }

    private synchronized SigningKeyConfig loadSigningKey(String rawPath) {
        try {
            Path path = validatePath(rawPath);
            PosixFileAttributes attrs = validateFile(path, MAX_SIGNING_KEY_BYTES);
            long mtime = attrs.lastModifiedTime().toMillis();
            long size = attrs.size();
            var cached = keyCache;
            if (cached != null && cached.path().equals(rawPath) && cached.mtimeMillis() == mtime && cached.size() == size) {
                return cached.value();
            }
            byte[] bytes = readBounded(path, MAX_SIGNING_KEY_BYTES);
            SigningKeyConfig parsed = parseSigningKey(bytes);
            keyCache = new Cached<>(rawPath, mtime, size, false, parsed);
            return parsed;
        } catch (RuntimeException | IOException e) {
            keyCache = null;
            throw e instanceof IllegalStateException ise ? ise : new IllegalStateException("Invalid security-event signing key config", e);
        }
    }

    private static Path validatePath(String rawPath) {
        if (rawPath == null || rawPath.isBlank() || rawPath.indexOf('\0') >= 0) {
            throw new IllegalStateException("Config path must be non-blank");
        }
        for (String seg : rawPath.split("/")) {
            if (".".equals(seg) || "..".equals(seg)) {
                throw new IllegalStateException("Config path must not contain dot segments");
            }
        }
        Path path = Path.of(rawPath);
        if (!path.isAbsolute()) throw new IllegalStateException("Config path must be absolute");
        return path;
    }

    private static PosixFileAttributes validateFile(Path path, int maxBytes) throws IOException {
        if (Files.isSymbolicLink(path)) throw new IllegalStateException("Config path must not be a symlink");
        PosixFileAttributes attrs = Files.readAttributes(path, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        if (!attrs.isRegularFile()) throw new IllegalStateException("Config path must be a regular file");
        for (PosixFilePermission p : attrs.permissions()) {
            if (p == PosixFilePermission.GROUP_READ || p == PosixFilePermission.GROUP_WRITE || p == PosixFilePermission.GROUP_EXECUTE
                    || p == PosixFilePermission.OTHERS_READ || p == PosixFilePermission.OTHERS_WRITE || p == PosixFilePermission.OTHERS_EXECUTE) {
                throw new IllegalStateException("Config file permissions must restrict group/other access (0400/0600)");
            }
        }
        if (attrs.size() <= 0 || attrs.size() > maxBytes) {
            throw new IllegalStateException("Config file size out of range");
        }
        return attrs;
    }

    private static byte[] readBounded(Path path, int maxBytes) throws IOException {
        byte[] bytes = Files.readAllBytes(path);
        if (bytes.length == 0 || bytes.length > maxBytes) throw new IllegalStateException("Config file size out of range");
        return bytes;
    }

    private static TargetsConfig parseTargets(byte[] bytes, boolean allowInsecureHttp) throws IOException {
        JsonNode root = JsonSerialization.mapper.readTree(bytes);
        if (root == null || !root.isObject()) throw new IllegalStateException("Expected JSON object");
        requireOnlyFields(root, Set.of("version", "realms"));
        if (!root.path("version").isInt() || root.path("version").asInt() != 1) {
            throw new IllegalStateException("Unsupported targets config version");
        }
        JsonNode realmsNode = root.get("realms");
        if (realmsNode == null || !realmsNode.isObject() || realmsNode.isEmpty()) {
            throw new IllegalStateException("Missing realms map");
        }
        var realms = new LinkedHashMap<String, RealmConfig>();
        var iter = realmsNode.fields();
        while (iter.hasNext()) {
            var entry = iter.next();
            String realmName = requireText(entry.getKey(), 255);
            JsonNode rc = entry.getValue();
            if (!rc.isObject()) throw new IllegalStateException("Invalid realm config");
            requireOnlyFields(rc, REALM_FIELDS);
            String sourceRef = requireText(rc.get("sourceRef"), 256);
            URI issuerUri = HttpTransport.endpoint(URI.create(requireText(rc.get("issuer"), 512)), allowInsecureHttp);
            if (issuerUri.getRawQuery() != null) throw new IllegalStateException("Issuer must not contain query");
            JsonNode targetsNode = rc.get("targets");
            if (targetsNode == null || !targetsNode.isArray() || targetsNode.isEmpty()) {
                throw new IllegalStateException("Realm targets must be a non-empty array");
            }
            var targets = new ArrayList<Target>();
            var seen = new java.util.HashSet<String>();
            for (JsonNode tn : targetsNode) {
                if (!tn.isObject()) throw new IllegalStateException("Invalid target entry");
                requireOnlyFields(tn, TARGET_FIELDS);
                String targetId = requireText(tn.get("targetId"), 64);
                if (!"PLATFORM".equals(targetId) && !ORG_TARGET.matcher(targetId).matches()) {
                    throw new IllegalStateException("Invalid targetId: " + targetId);
                }
                if (!seen.add(targetId)) throw new IllegalStateException("Duplicate targetId: " + targetId);
                String originRaw = requireText(tn.get("audienceOrigin"), 256);
                URI originUri = HttpTransport.endpoint(URI.create(originRaw), allowInsecureHttp);
                if ((originUri.getRawPath() != null && !originUri.getRawPath().isEmpty()) || originUri.getRawQuery() != null) {
                    throw new IllegalStateException("audienceOrigin must be an origin without path or query");
                }
                URI endpoint = HttpTransport.endpoint(URI.create(requireText(tn.get("endpointUrl"), 512)), allowInsecureHttp);
                targets.add(new Target(targetId, originRaw, endpoint));
            }
            realms.put(realmName, new RealmConfig(sourceRef, issuerUri.toASCIIString(), List.copyOf(targets)));
        }
        return new TargetsConfig(Map.copyOf(realms));
    }

    private static SigningKeyConfig parseSigningKey(byte[] bytes) throws IOException {
        JsonNode root = JsonSerialization.mapper.readTree(bytes);
        if (root == null || !root.isObject()) throw new IllegalStateException("Expected JSON object");
        requireOnlyFields(root, KEY_FIELDS);
        if (!root.path("version").isInt() || root.path("version").asInt() != 1) {
            throw new IllegalStateException("Unsupported signing key config version");
        }
        String kid = requireText(root.get("kid"), 128);
        String alg = requireText(root.get("alg"), 16);
        if (!SUPPORTED_ALGS.contains(alg)) throw new IllegalStateException("Unsupported alg: " + alg);
        String pem = requireText(root.get("privateKeyPem"), MAX_SIGNING_KEY_BYTES);
        return new SigningKeyConfig(kid, alg, parsePrivateKey(alg, pem));
    }

    private static PrivateKey parsePrivateKey(String alg, String pem) {
        String begin = "-----BEGIN PRIVATE KEY-----";
        String end = "-----END PRIVATE KEY-----";
        int start = pem.indexOf(begin);
        int stop = pem.indexOf(end);
        if (start < 0 || stop <= start) throw new IllegalStateException("Expected PKCS#8 PEM private key");
        String b64 = pem.substring(start + begin.length(), stop).replaceAll("\\s+", "");
        byte[] der = Base64.getDecoder().decode(b64);
        var spec = new PKCS8EncodedKeySpec(der);
        try {
            return switch (alg) {
                case "EdDSA" -> {
                    PrivateKey key = KeyFactory.getInstance("EdDSA").generatePrivate(spec);
                    if (!(key instanceof EdECPrivateKey ed) || !NamedParameterSpec.ED25519.getName().equalsIgnoreCase(ed.getParams().getName())) {
                        throw new IllegalStateException("EdDSA requires an Ed25519 private key");
                    }
                    yield key;
                }
                case "RS256", "PS256" -> {
                    PrivateKey key = KeyFactory.getInstance("RSA").generatePrivate(spec);
                    if (!(key instanceof RSAPrivateKey rsa) || rsa.getModulus().bitLength() < 2048) {
                        throw new IllegalStateException(alg + " requires an RSA key >= 2048 bits");
                    }
                    yield key;
                }
                case "ES256" -> {
                    PrivateKey key = KeyFactory.getInstance("EC").generatePrivate(spec);
                    if (!(key instanceof ECPrivateKey ec) || !isP256(ec.getParams())) {
                        throw new IllegalStateException("ES256 requires a P-256 EC private key");
                    }
                    yield key;
                }
                default -> throw new IllegalStateException("Unsupported alg: " + alg);
            };
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Private key does not match algorithm " + alg, e);
        }
    }

    private static boolean isP256(ECParameterSpec params) throws GeneralSecurityException {
        AlgorithmParameters algParams = AlgorithmParameters.getInstance("EC");
        algParams.init(new ECGenParameterSpec("secp256r1"));
        ECParameterSpec p256 = algParams.getParameterSpec(ECParameterSpec.class);
        return params.getCurve().equals(p256.getCurve())
                && params.getGenerator().equals(p256.getGenerator())
                && params.getOrder().equals(p256.getOrder())
                && params.getCofactor() == p256.getCofactor();
    }

    private static void requireOnlyFields(JsonNode obj, Set<String> allowed) {
        var names = obj.fieldNames();
        while (names.hasNext()) {
            String field = names.next();
            if (!allowed.contains(field)) throw new IllegalStateException("Unexpected field: " + field);
        }
    }

    private static String requireText(JsonNode node, int maxLen) {
        if (node == null || !node.isTextual()) throw new IllegalStateException("Expected non-blank text");
        return requireText(node.asText(), maxLen);
    }

    private static String requireText(String value, int maxLen) {
        if (value == null || value.isBlank() || value.length() > maxLen || value.indexOf('\0') >= 0) {
            throw new IllegalStateException("Invalid text field");
        }
        return value;
    }

    private static String blankToNull(String value) {
        return value == null || value.isBlank() ? null : value.strip();
    }
}
