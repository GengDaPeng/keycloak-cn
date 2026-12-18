package io.github.gengdapeng.keycloakcn;

import com.fasterxml.jackson.databind.JsonNode;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.channels.SeekableByteChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.SecureDirectoryStream;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.UserPrincipal;
import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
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
    static final String ENV_ALLOW_INSECURE_HTTP = "KC_CN_ALLOW_INSECURE_HTTP";

    static final String PLATFORM_TARGET_ID = "PLATFORM";
    static final long DEFAULT_POLL_INTERVAL_MS = 5_000L;
    private static final long MAX_CONFIG_BYTES = 256L * 1024L;
    private static final int MAX_ROTATION_RETRIES = 3;
    private static final Pattern SCHOOL_TARGET_ID = Pattern.compile("^org_[a-f0-9]{24}$");
    private static final Set<String> ROOT_KEYS = Set.of("version", "realms");
    private static final Set<String> REALM_KEYS = Set.of("realm", "sourceRef", "issuer", "targets");
    private static final Set<String> TARGET_KEYS = Set.of("targetId", "endpointUrl", "audienceOrigin");
    private static final Set<PosixFilePermission> ALLOWED_0600 =
            EnumSet.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE);
    private static final Set<PosixFilePermission> ALLOWED_0400 =
            EnumSet.of(PosixFilePermission.OWNER_READ);
    private static final Set<PosixFilePermission> ALLOWED_DIR_0700 = EnumSet.of(
            PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE, PosixFilePermission.OWNER_EXECUTE);
    private static final Set<PosixFilePermission> ALLOWED_DIR_0500 = EnumSet.of(
            PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_EXECUTE);
    private static final Logger LOG = Logger.getLogger(SecurityEventConfig.class);

    record Target(String targetId, String endpointUrl, String audienceOrigin) {
        String audience() {
            return audienceOrigin + "/api/v1/auth/security-events";
        }
    }

    record RealmConfig(String realm, String sourceRef, String issuer, List<Target> targets) {
        Target targetById(String targetId) {
            for (Target t : targets) {
                if (t.targetId().equals(targetId)) return t;
            }
            return null;
        }
    }

    record Snapshot(Map<String, RealmConfig> byRealm) {
        static final Snapshot EMPTY = new Snapshot(Map.of());

        RealmConfig forRealm(RealmModel realm) {
            if (realm == null) return null;
            return forRealmIdentity(realm.getName(), realm.getId());
        }

        /** Strict realm-scoped lookup: never matches another realm via sourceRef. */
        RealmConfig forRealmIdentity(String realmName, String realmId) {
            if (realmName != null && byRealm.containsKey(realmName)) return byRealm.get(realmName);
            return realmId == null ? null : byRealm.get(realmId);
        }
    }

    record FileStamp(Object fileKey, Instant mtime, long size, Set<PosixFilePermission> permissions, UserPrincipal owner) {}

    private record PinnedParent(SecureDirectoryStream<Path> dir, UserPrincipal owner) implements AutoCloseable {
        @Override
        public void close() throws IOException {
            dir.close();
        }
    }

    record ProtectedFileContent(FileStamp stamp, String content) {}

    private record Cached(Path path, FileStamp stamp, Snapshot snapshot) {}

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

    boolean allowInsecureHttp() {
        return Boolean.parseBoolean(env.apply(ENV_ALLOW_INSECURE_HTTP));
    }

    Snapshot load() {
        String file = env.apply(ENV_TARGETS_FILE);
        if (blank(file)) return Snapshot.EMPTY;
        Path path = Path.of(file.strip());
        Cached current = cached;
        try {
            FileStamp liveStamp = inspectProtectedStamp(path, MAX_CONFIG_BYTES);
            if (current != null && current.path().equals(path) && current.stamp().equals(liveStamp)) {
                return current.snapshot();
            }
            ProtectedFileContent loaded = readProtectedFileAtomically(path, MAX_CONFIG_BYTES);
            Snapshot parsed = parse(loaded.content(), allowInsecureHttp());
            cached = new Cached(path, loaded.stamp(), parsed);
            return parsed;
        } catch (IOException | RuntimeException e) {
            // Fail closed on read/mode/parse failure even after warm-up so withdrawn or broken manifests
            // never keep stale endpoints authorized for dispatch or replay (RR-009).
            cached = null;
            LOG.errorf("cn_security_event_targets_load_failed error=%s", e.getMessage());
            throw new IllegalStateException("Failed to load security event targets configuration", e);
        }
    }

    RealmConfig forRealm(RealmModel realm) {
        if (!isTargetsConfigured()) return null;
        return load().forRealm(realm);
    }

    /**
     * Reads a protected file anchored at the filesystem root via {@link SecureDirectoryStream}
     * ({@code openat(dirfd, segment, O_NOFOLLOW)} at every ancestor, {@code fstat(dirfd)} on every opened
     * directory handle, strict owner-only {@code 0700}/{@code 0500} on the final parent directory,
     * {@code openat(parentDirFd, fileName, O_RDONLY|O_NOFOLLOW)} + bounded read, and pre/post
     * {@code fstatat(parentDirFd, fileName, AT_SYMLINK_NOFOLLOW)} verification WHILE the file channel
     * remains open). Fails closed on filesystems that do not provide {@link SecureDirectoryStream}.
     */
    static ProtectedFileContent readProtectedFileAtomically(Path path, long maxBytes) throws IOException {
        Path absPath = validateProtectedAbsolutePath(path);
        Path fileName = absPath.getFileName();
        try (PinnedParent pinned = openSecureParentDir(absPath)) {
            for (int attempt = 0; attempt < MAX_ROTATION_RETRIES; attempt++) {
                FileStamp pre = inspectInSecureDir(pinned.dir(), fileName, pinned.owner(), maxBytes);
                try (SeekableByteChannel ch = pinned.dir().newByteChannel(
                        fileName, Set.of(StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS))) {
                    long channelSize = ch.size();
                    if (channelSize <= 0 || channelSize > maxBytes) {
                        throw new IllegalArgumentException("Protected configuration file size is out of bounds");
                    }
                    byte[] bytes = readBounded(ch, (int) maxBytes);
                    // Re-verify via the same pinned dirfd WHILE ch is still open so kernel pins the inode.
                    FileStamp post = inspectInSecureDir(pinned.dir(), fileName, pinned.owner(), maxBytes);
                    if (pre.equals(post) && bytes.length == post.size()) {
                        return new ProtectedFileContent(post, new String(bytes, StandardCharsets.UTF_8));
                    }
                }
            }
            throw new IOException("Protected configuration file changed concurrently during verification");
        }
    }

    static FileStamp inspectProtectedStamp(Path path, long maxBytes) throws IOException {
        Path absPath = validateProtectedAbsolutePath(path);
        try (PinnedParent pinned = openSecureParentDir(absPath)) {
            return inspectInSecureDir(pinned.dir(), absPath.getFileName(), pinned.owner(), maxBytes);
        }
    }

    private static Path validateProtectedAbsolutePath(Path path) {
        if (path == null || !path.isAbsolute() || path.getRoot() == null || path.getNameCount() < 2) {
            throw new IllegalArgumentException("Protected configuration path must be an absolute path inside a dedicated directory");
        }
        for (int i = 0; i < path.getNameCount(); i++) {
            String seg = path.getName(i).toString();
            if (seg.equals(".") || seg.equals("..")) {
                throw new IllegalArgumentException("Protected configuration path must not contain relative segments");
            }
        }
        return path;
    }

    private static PinnedParent openSecureParentDir(Path absPath) throws IOException {
        Path root = absPath.getRoot();
        DirectoryStream<Path> rootStream = Files.newDirectoryStream(root);
        if (!(rootStream instanceof SecureDirectoryStream<Path> cur)) {
            rootStream.close();
            throw new IllegalStateException("Filesystem does not support SecureDirectoryStream for protected configuration loading");
        }
        var ancestorOwners = new ArrayList<UserPrincipal>();
        Path curPath = root;
        try {
            PosixFileAttributes rootAttrs = readDirPosixAttrs(cur);
            verifyIntermediateDir(curPath, rootAttrs);
            ancestorOwners.add(rootAttrs.owner());

            int lastDirIdx = absPath.getNameCount() - 2;
            for (int i = 0; i <= lastDirIdx; i++) {
                Path seg = absPath.getName(i);
                SecureDirectoryStream<Path> next = cur.newDirectoryStream(seg, LinkOption.NOFOLLOW_LINKS);
                cur.close();
                cur = next;
                curPath = curPath.resolve(seg);
                PosixFileAttributes attrs = readDirPosixAttrs(cur);
                if (i < lastDirIdx) {
                    verifyIntermediateDir(curPath, attrs);
                    ancestorOwners.add(attrs.owner());
                } else {
                    Set<PosixFilePermission> perms = attrs.permissions();
                    if (!perms.equals(ALLOWED_DIR_0700) && !perms.equals(ALLOWED_DIR_0500)) {
                        throw new IllegalArgumentException("Protected configuration parent directory mode must be 0700 or 0500");
                    }
                    UserPrincipal parentOwner = attrs.owner();
                    for (UserPrincipal ancOwner : ancestorOwners) {
                        if (!Objects.equals(ancOwner, parentOwner) && !"root".equals(ancOwner.getName())) {
                            throw new IllegalArgumentException("Protected configuration ancestor directory owner is untrusted");
                        }
                    }
                    PinnedParent result = new PinnedParent(cur, parentOwner);
                    cur = null; // ownership transferred to PinnedParent
                    return result;
                }
            }
            throw new IllegalStateException("Unreachable: protected parent directory not resolved");
        } finally {
            if (cur != null) {
                cur.close();
            }
        }
    }

    private static PosixFileAttributes readDirPosixAttrs(SecureDirectoryStream<Path> dir) throws IOException {
        PosixFileAttributeView view = dir.getFileAttributeView(PosixFileAttributeView.class);
        if (view == null) {
            throw new IllegalStateException("POSIX file attributes are required for protected configuration loading");
        }
        PosixFileAttributes attrs = view.readAttributes();
        if (attrs.isSymbolicLink() || !attrs.isDirectory()) {
            throw new IllegalArgumentException("Protected configuration ancestor must be a real non-symlink directory");
        }
        return attrs;
    }

    private static void verifyIntermediateDir(Path dirPath, PosixFileAttributes attrs) throws IOException {
        Set<PosixFilePermission> perms = attrs.permissions();
        boolean groupWrite = perms.contains(PosixFilePermission.GROUP_WRITE);
        boolean othersWrite = perms.contains(PosixFilePermission.OTHERS_WRITE);
        if (!groupWrite && !othersWrite) {
            return;
        }
        // Official Keycloak/OpenShift images ship /opt/keycloak/conf as 0775 keycloak:root (group=root only).
        if (groupWrite && !othersWrite && "root".equals(attrs.group().getName())) {
            return;
        }
        // Allow root-owned sticky-bit directories (e.g. /tmp 1777) where the kernel forbids
        // non-owners from renaming or unlinking entries owned by another user.
        if (!"root".equals(attrs.owner().getName()) || !isSameInodeStickyDir(dirPath, attrs.fileKey())) {
            throw new IllegalArgumentException("Protected configuration ancestor directory must not be group/world writable");
        }
    }

    private static boolean isSameInodeStickyDir(Path dirPath, Object expectedFileKey) {
        try {
            Map<String, Object> unix = Files.readAttributes(dirPath, "unix:mode,fileKey", LinkOption.NOFOLLOW_LINKS);
            Object modeObj = unix.get("mode");
            Object keyObj = unix.get("fileKey");
            return Objects.equals(expectedFileKey, keyObj)
                    && modeObj instanceof Integer mode
                    && (mode & 01000) != 0;
        } catch (UnsupportedOperationException | IOException | IllegalArgumentException e) {
            return false;
        }
    }

    private static FileStamp inspectInSecureDir(
            SecureDirectoryStream<Path> sds,
            Path fileName,
            UserPrincipal parentOwner,
            long maxBytes) throws IOException {
        PosixFileAttributeView posix = sds.getFileAttributeView(fileName, PosixFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
        if (posix == null) {
            throw new IllegalStateException("POSIX file attributes are required for protected configuration loading");
        }
        PosixFileAttributes attrs = posix.readAttributes();
        validatePosixFileAttrs(attrs, parentOwner, maxBytes);
        return new FileStamp(
                attrs.fileKey(),
                attrs.lastModifiedTime().toInstant(),
                attrs.size(),
                Set.copyOf(attrs.permissions()),
                attrs.owner());
    }

    private static void validatePosixFileAttrs(PosixFileAttributes attrs, UserPrincipal parentOwner, long maxBytes) {
        if (attrs.isSymbolicLink() || !attrs.isRegularFile()) {
            throw new IllegalArgumentException("Protected configuration path must be a regular non-symlink file");
        }
        Set<PosixFilePermission> perms = attrs.permissions();
        if (!perms.equals(ALLOWED_0600) && !perms.equals(ALLOWED_0400)) {
            throw new IllegalArgumentException("Protected configuration file mode must be 0600 or 0400");
        }
        if (parentOwner != null && !Objects.equals(parentOwner, attrs.owner())) {
            throw new IllegalArgumentException("Protected configuration file owner must match its parent directory owner");
        }
        if (attrs.size() <= 0 || attrs.size() > maxBytes) {
            throw new IllegalArgumentException("Protected configuration file size is out of bounds");
        }
    }

    private static byte[] readBounded(SeekableByteChannel channel, int maxBytes) throws IOException {
        var out = new ByteArrayOutputStream();
        ByteBuffer buf = ByteBuffer.allocate(Math.min(8192, maxBytes + 1));
        int total = 0;
        while (true) {
            buf.clear();
            int read = channel.read(buf);
            if (read < 0) break;
            total += read;
            if (total > maxBytes) {
                throw new IllegalArgumentException("Protected configuration file size exceeds limit");
            }
            out.write(buf.array(), 0, read);
        }
        if (total <= 0) {
            throw new IllegalArgumentException("Protected configuration file is empty");
        }
        return out.toByteArray();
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
        var seenSourceRefs = new HashSet<String>();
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
            if (!seenSourceRefs.add(sourceRef)) {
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
            if (!seenTargetIds.contains(PLATFORM_TARGET_ID)) {
                throw new IllegalArgumentException("Realm targets must include required PLATFORM target: " + realm);
            }
            var cfg = new RealmConfig(realm, sourceRef, issuer, List.copyOf(targets));
            byRealm.put(realm, cfg);
        }
        return new Snapshot(Map.copyOf(byRealm));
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
