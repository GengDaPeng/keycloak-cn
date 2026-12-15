package io.github.gengdapeng.keycloakcn;

import java.awt.BasicStroke;
import java.awt.Color;
import java.awt.Graphics2D;
import java.awt.GradientPaint;
import java.awt.RenderingHints;
import java.awt.geom.CubicCurve2D;
import java.awt.geom.RoundRectangle2D;
import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.time.Clock;
import java.util.Base64;
import java.util.Locale;
import java.util.Map;
import java.util.ServiceLoader;
import java.util.regex.Pattern;
import javax.imageio.ImageIO;
import org.keycloak.models.SingleUseObjectProvider;

public final class LocalCaptchaService {
    public static final int DEFAULT_TTL = 180;
    private static final int LENGTH = 5;
    private static final String ALPHABET = "23456789ACDEFHJKMNPRTUVWXY";
    private static final Pattern ID = Pattern.compile("[0-9a-f]{32}");
    private static final CaptchaCodeGenerator GENERATOR = ServiceLoader
            .load(CaptchaCodeGenerator.class, LocalCaptchaService.class.getClassLoader())
            .findFirst().orElse(LocalCaptchaService::randomCode);
    private final SingleUseObjectProvider cache;
    private final Clock clock;

    public LocalCaptchaService(SingleUseObjectProvider cache) {
        this(cache, Clock.systemUTC());
    }

    LocalCaptchaService(SingleUseObjectProvider cache, Clock clock) {
        this.cache = cache;
        this.clock = clock;
    }

    public record Challenge(String challengeId, String image, int expiresIn) {}

    public Challenge create(String scope, int ttlSeconds) {
        String id = Crypto.randomHex(16);
        String answer = GENERATOR.generate(id, ALPHABET, LENGTH);
        if (answer == null || answer.length() != LENGTH || !answer.chars().allMatch(c -> ALPHABET.indexOf(c) >= 0)) {
            throw new IllegalStateException("CAPTCHA generator returned an invalid code");
        }
        String image = render(answer);
        cache.put(key(scope, id), ttlSeconds, Map.of(
                "hash", digest(id, answer),
                "until", Long.toString(clock.instant().getEpochSecond() + ttlSeconds)));
        return new Challenge(id, image, ttlSeconds);
    }

    private static String randomCode(String challengeId, String alphabet, int length) {
        var answer = new StringBuilder(length);
        for (int i = 0; i < length; i++) {
            answer.append(alphabet.charAt(Crypto.RANDOM.nextInt(alphabet.length())));
        }
        return answer.toString();
    }

    public boolean consume(String scope, String id, String answer) {
        if (id == null || !ID.matcher(id).matches()) return false;
        Map<String, String> entry = cache.remove(key(scope, id));
        if (entry == null || clock.instant().getEpochSecond() >= Long.parseLong(entry.get("until"))) return false;
        return answer != null && answer.length() <= 12
                && Crypto.equal(entry.get("hash"), digest(id, answer.strip().toUpperCase(Locale.ROOT)));
    }

    /**
     * Atomically publishes a single active challenge per scope so concurrent refreshes can never leave
     * orphan verifiable challenges in the cache.
     */
    Challenge createExclusive(PhoneOtp.QuotaStore store, String scope, int ttlSeconds) {
        String id = Crypto.randomHex(16);
        String answer = GENERATOR.generate(id, ALPHABET, LENGTH);
        if (answer == null || answer.length() != LENGTH || !answer.chars().allMatch(c -> ALPHABET.indexOf(c) >= 0)) {
            throw new IllegalStateException("CAPTCHA generator returned an invalid code");
        }
        String image = render(answer);
        String activeKey = exclusiveKey(scope);
        Map<String, String> next = Map.of(
                "id", id,
                "hash", digest(id, answer),
                "until", Long.toString(clock.instant().getEpochSecond() + ttlSeconds));
        for (int attempt = 0; attempt < 32; attempt++) {
            var existing = store.get(activeKey);
            if (existing == null) {
                if (store.putIfAbsent(activeKey, next, ttlSeconds)) {
                    return new Challenge(id, image, ttlSeconds);
                }
            } else if (store.replace(activeKey, existing, next, ttlSeconds)) {
                return new Challenge(id, image, ttlSeconds);
            }
        }
        throw new IllegalStateException("Could not publish exclusive CAPTCHA challenge under contention");
    }

    /** Atomically consumes the sole active challenge for the scope only when its challengeId matches. */
    boolean consumeExclusive(PhoneOtp.QuotaStore store, String scope, String id, String answer) {
        if (id == null || !ID.matcher(id).matches()) return false;
        String activeKey = exclusiveKey(scope);
        var entry = store.get(activeKey);
        if (entry == null || !id.equals(entry.get("id"))) return false;
        if (!store.remove(activeKey, entry)) return false;
        long until;
        try {
            until = Long.parseLong(entry.get("until"));
        } catch (NumberFormatException e) {
            return false;
        }
        if (clock.instant().getEpochSecond() >= until) return false;
        return answer != null && answer.length() <= 12
                && Crypto.equal(entry.get("hash"), digest(id, answer.strip().toUpperCase(Locale.ROOT)));
    }

    static String exclusiveKey(String scope) {
        return "cn:captcha:active:" + Crypto.sha256(scope);
    }

    static String key(String scope, String id) {
        return "cn:captcha:" + Crypto.sha256(scope + "\n" + id);
    }

    static String digest(String id, String answer) {
        return Crypto.sha256(id + ":" + answer);
    }

    // Small original glyphs let java.desktop render on the stock headless image without font packages.
    private static final Map<Character, String> GLYPHS = Map.ofEntries(
            Map.entry('2', "0E11110204081F"), Map.entry('3', "1E01010E01011E"),
            Map.entry('4', "02060A121F0202"), Map.entry('5', "1F10101E01011E"),
            Map.entry('6', "0608101E11110E"), Map.entry('7', "1F010204080808"),
            Map.entry('8', "0E11110E11110E"), Map.entry('9', "0E11110F01020C"),
            Map.entry('A', "0E11111F111111"), Map.entry('C', "0F10101010100F"),
            Map.entry('D', "1E11111111111E"), Map.entry('E', "1F10101E10101F"),
            Map.entry('F', "1F10101E101010"), Map.entry('H', "1111111F111111"),
            Map.entry('J', "0702020202120C"), Map.entry('K', "11121418141211"),
            Map.entry('M', "111B1515111111"), Map.entry('N', "11191915131311"),
            Map.entry('P', "1E11111E101010"), Map.entry('R', "1E11111E141211"),
            Map.entry('T', "1F040404040404"), Map.entry('U', "1111111111110E"),
            Map.entry('V', "11111111110A04"), Map.entry('W', "11111115151B11"),
            Map.entry('X', "11110A040A1111"), Map.entry('Y', "11110A04040404"));

    static String render(String answer) {
        int width = 172;
        int height = 56;
        var image = new BufferedImage(width, height, BufferedImage.TYPE_INT_RGB);
        Graphics2D graphics = image.createGraphics();
        try {
            graphics.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            graphics.setPaint(new GradientPaint(0, 0, new Color(248, 250, 246), width, height, new Color(216, 233, 245)));
            graphics.fillRect(0, 0, width, height);
            for (int x = 0; x < width; x += 5) {
                for (int y = 0; y < height; y += 5) {
                    graphics.setColor(new Color(72, 102, 130, Crypto.RANDOM.nextInt(22, 80)));
                    graphics.fillOval(x + Crypto.RANDOM.nextInt(4), y + Crypto.RANDOM.nextInt(4), 2, 2);
                }
            }
            for (int i = 0; i < answer.length(); i++) {
                drawGlyph(graphics, answer.charAt(i), 19 + 33 * i + Crypto.RANDOM.nextInt(-3, 4), 28 + Crypto.RANDOM.nextInt(-4, 5));
            }
            graphics.setStroke(new BasicStroke(1.3f));
            graphics.setColor(new Color(98, 137, 156, 120));
            for (int i = 0; i < 3; i++) {
                graphics.draw(new CubicCurve2D.Double(0, Crypto.RANDOM.nextInt(height), width * .3,
                        Crypto.RANDOM.nextInt(height), width * .7, Crypto.RANDOM.nextInt(height), width, Crypto.RANDOM.nextInt(height)));
            }
        } finally {
            graphics.dispose();
        }
        try (var bytes = new ByteArrayOutputStream()) {
            ImageIO.write(warp(image), "png", bytes);
            return "data:image/png;base64," + Base64.getEncoder().encodeToString(bytes.toByteArray());
        } catch (IOException e) {
            throw new UncheckedIOException("Could not generate captcha", e);
        }
    }

    private static BufferedImage warp(BufferedImage source) {
        int width = source.getWidth(), height = source.getHeight();
        var output = new BufferedImage(width, height, BufferedImage.TYPE_INT_RGB);
        double phaseX = Crypto.RANDOM.nextDouble(2 * Math.PI), phaseY = Crypto.RANDOM.nextDouble(2 * Math.PI);
        double period = Crypto.RANDOM.nextDouble(11, 19);
        for (int y = 0; y < height; y++) {
            int dx = (int) Math.round(2.3 * Math.sin(y / period + phaseX));
            for (int x = 0; x < width; x++) {
                int dy = (int) Math.round(2.7 * Math.sin(x / period + phaseY));
                output.setRGB(x, y, source.getRGB(Math.clamp(x + dx, 0, width - 1), Math.clamp(y + dy, 0, height - 1)));
            }
        }
        return output;
    }

    private static void drawGlyph(Graphics2D graphics, char character, int x, int y) {
        var glyph = (Graphics2D) graphics.create();
        try {
            glyph.setColor(new Color(Crypto.RANDOM.nextInt(15, 56), Crypto.RANDOM.nextInt(28, 78), 79));
            glyph.translate(x, y);
            glyph.rotate(Math.toRadians(Crypto.RANDOM.nextDouble(-22, 22)));
            double scaleX = Crypto.RANDOM.nextDouble(3.7, 4.9);
            double scaleY = Crypto.RANDOM.nextDouble(4.0, 5.1);
            double weight = Crypto.RANDOM.nextDouble(.98, 1.26);
            glyph.scale(scaleX, scaleY);
            String rows = GLYPHS.get(character);
            for (int row = 0; row < 7; row++) {
                int bits = Integer.parseInt(rows, row * 2, row * 2 + 2, 16);
                for (int column = 0; column < 5; column++) {
                    if ((bits & (16 >> column)) != 0) {
                        glyph.fill(new RoundRectangle2D.Double(column - 2.5, row - 3.5, weight, weight, .28, .28));
                    }
                }
            }
        } finally {
            glyph.dispose();
        }
    }
}
