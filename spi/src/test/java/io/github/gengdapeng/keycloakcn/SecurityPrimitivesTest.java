package io.github.gengdapeng.keycloakcn;

import static org.junit.jupiter.api.Assertions.*;
import static io.github.gengdapeng.keycloakcn.PhoneOtp.Result.*;

import java.awt.image.BufferedImage;
import java.io.ByteArrayInputStream;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.IntStream;
import javax.imageio.ImageIO;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.keycloak.connections.infinispan.InfinispanConnectionProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.SingleUseObjectProvider;
import org.keycloak.representations.userprofile.config.UPAttribute;
import org.keycloak.representations.userprofile.config.UPAttributePermissions;
import org.keycloak.representations.userprofile.config.UPConfig;
import static org.mockito.Mockito.*;

class SecurityPrimitivesTest {
    @Test
    void rendersUniquePngAndStoresOnlyTheSaltedAnswer() throws Exception {
        var cache = new TestState();
        var captcha = new LocalCaptchaService(cache);
        var first = captcha.create("browser", 180);
        var second = captcha.create("browser", 180);
        assertNotEquals(first.challengeId(), second.challengeId());
        assertNotEquals(first.image(), second.image());
        assertEquals(180, first.expiresIn());
        assertTrue(first.image().startsWith("data:image/png;base64,"));
        var data = Base64.getDecoder().decode(first.image().substring(first.image().indexOf(',') + 1));
        BufferedImage png = ImageIO.read(new ByteArrayInputStream(data));
        assertEquals(172, png.getWidth());
        assertEquals(56, png.getHeight());
        var recorded = cache.get(LocalCaptchaService.key("browser", first.challengeId()));
        assertEquals(Set.of("hash", "until"), recorded.keySet());
        assertTrue(recorded.get("hash").matches("[0-9a-f]{64}"));
    }

    @Test
    void captchaEnforcesScopeSingleUseAndExpiration() {
        var cache = new TestState();
        var time = new TestState.Time();
        var captcha = new LocalCaptchaService(cache, time);
        var challenge = captcha.create("subject-one", 45);
        seedCaptcha(cache, challenge, time, "ACDE2");
        assertFalse(captcha.consume("subject-two", challenge.challengeId(), "ACDE2"));
        assertTrue(captcha.consume("subject-one", challenge.challengeId(), "acde2"));
        assertFalse(captcha.consume("subject-one", challenge.challengeId(), "ACDE2"));
        seedCaptcha(cache, challenge, time, "ACDE2");
        assertFalse(captcha.consume("subject-one", challenge.challengeId(), "ACDE3"));
        assertFalse(captcha.consume("subject-one", challenge.challengeId(), "ACDE2"));
        seedCaptcha(cache, challenge, time, "ACDE2");
        time.advance(45);
        assertFalse(captcha.consume("subject-one", challenge.challengeId(), "ACDE2"));
    }

    @Test
    void repeatedRenderingDefeatsFixedPositionInkTemplates() throws Exception {
        // Compare foreground silhouettes of the SAME answer, ignoring background color and noise.
        var masks = new java.util.ArrayList<java.util.BitSet>();
        for (int i = 0; i < 16; i++) {
            String data = LocalCaptchaService.render("A3R7Y").split(",", 2)[1];
            var png = ImageIO.read(new ByteArrayInputStream(Base64.getDecoder().decode(data)));
            var mask = new java.util.BitSet();
            for (int y = 0; y < png.getHeight(); y++) {
                for (int x = 0; x < png.getWidth(); x++) {
                    if (((png.getRGB(x, y) >> 16) & 255) < 100) mask.set(y * png.getWidth() + x);
                }
            }
            assertTrue(mask.cardinality() > 700, "Glyphs must remain visible");
            masks.add(mask);
        }
        double meanOverlap = masks.stream().skip(1).mapToDouble(mask -> {
            var common = (java.util.BitSet) mask.clone();
            common.and(masks.getFirst());
            var union = (java.util.BitSet) mask.clone();
            union.or(masks.getFirst());
            return (double) common.cardinality() / union.cardinality();
        }).average().orElseThrow();
        assertTrue(meanOverlap < .65, "A fixed ink template still matches repeated renderings");
    }

    @Test
    void sourceQuotaSlidesIndependentlyForEachRealmAndAddress() {
        var clock = new TestState.Time();
        var otp = new PhoneOtp(new TestState(clock), clock);
        assertTrue(otp.reserveSource("a", "source1", 2, 10));
        clock.advance(6);
        assertTrue(otp.reserveSource("a", "source1", 2, 10));
        assertFalse(otp.reserveSource("a", "source1", 2, 10));
        assertTrue(otp.reserveSource("a", "source2", 2, 10));
        assertTrue(otp.reserveSource("b", "source1", 2, 10));
        clock.advance(4);
        assertTrue(otp.reserveSource("a", "source1", 2, 10));
        assertFalse(otp.reserveSource("a", "source1", 2, 10));
        clock.advance(6);
        assertTrue(otp.reserveSource("a", "source1", 2, 10));
        assertFalse(otp.reserveSource("a", null, 2, 10));
    }

    @Test
    void concurrentSourceReservationsCannotExceedTheLimit() throws Exception {
        var otp = new PhoneOtp(new TestState());
        try (var threads = Executors.newFixedThreadPool(16)) {
            var requests = IntStream.range(0, 80).<java.util.concurrent.Callable<Boolean>>mapToObj(i ->
                    () -> otp.reserveSource("realm", "source", 10, 600)).toList();
            int accepted = 0;
            for (var outcome : threads.invokeAll(requests)) if (outcome.get()) accepted++;
            assertEquals(10, accepted);
        }
    }

    @Test
    void existingAccountsRequireEnabledAndExactlyOneTrueVerificationFlag() {
        for (var flags : List.of(List.of("false"), List.<String>of(), List.of("true", "false"), List.of("TRUE"))) {
            var account = account(true, flags);
            assertFalse(PhoneAccounts.verified(account));
            assertEquals("unverified", PhoneAccounts.deliveryDenial(List.of(account), true));
        }
        var verified = account(true, List.of("true"));
        assertNull(PhoneAccounts.deliveryDenial(List.of(verified), false));
        assertEquals("disabled", PhoneAccounts.deliveryDenial(List.of(account(false, List.of("true"))), true));
        assertEquals("ambiguous", PhoneAccounts.deliveryDenial(List.of(verified, verified), true));
        assertEquals("unregistered", PhoneAccounts.deliveryDenial(List.of(), false));
        assertNull(PhoneAccounts.deliveryDenial(List.of(), true));
    }

    private static org.keycloak.models.UserModel account(boolean enabled, List<String> verification) {
        var type = org.keycloak.models.UserModel.class;
        return (org.keycloak.models.UserModel) java.lang.reflect.Proxy.newProxyInstance(type.getClassLoader(),
                new Class<?>[]{type}, (proxy, method, args) -> switch (method.getName()) {
                    case "isEnabled" -> enabled;
                    case "getAttributeStream" -> verification.stream();
                    default -> throw new AssertionError(method);
                });
    }

    @Test
    void executionSecretsAreMarkedAndNeverReadFromRealmAttributes() {
        var factory = new PhoneOtpAuthenticator();
        var variables = Map.of("accessKeySecret", "KC_CN_SMS_ALIYUN_ACCESS_KEY_SECRET",
                "aliyunAccessKeySecret", "KC_CN_SMS_ALIYUN_ACCESS_KEY_SECRET",
                "webhookSecret", "KC_CN_SMS_WEBHOOK_SECRET");
        var alternateSpelling = new CnSettings("sms", Map.of(), key -> "realm-plaintext", key -> null);
        for (String key : List.of("access_key_secret", "aliyun_access_key_secret", "webhook_secret")) {
            assertNull(alternateSpelling.get(key, null));
        }
        assertEquals("realm-plaintext", alternateSpelling.get("accessKeyId", null));
        variables.forEach((name, variable) -> {
            assertTrue(factory.getConfigProperties().stream().anyMatch(p -> p.getName().equals(name) && p.isSecret()));
            java.util.function.Function<String, String> forbidden = key -> { throw new AssertionError(key); };
            var envOnly = new CnSettings("sms", Map.of(), forbidden, Map.of(variable, "from-env")::get);
            assertEquals("from-env", envOnly.required(name));
            var execution = new CnSettings("sms", Map.of(name, "from-execution"), forbidden, forbidden);
            assertEquals("from-execution", execution.required(name));
            assertNull(new CnSettings("sms", Map.of(), forbidden, key -> null).get(name, null));
        });
    }

    private static void seedCaptcha(TestState state, LocalCaptchaService.Challenge challenge, TestState.Time time, String answer) {
        state.put(LocalCaptchaService.key("subject-one", challenge.challengeId()), 45,
                Map.of("hash", LocalCaptchaService.digest(challenge.challengeId(), answer),
                        "until", Long.toString(time.instant().getEpochSecond() + 45)));
    }

    @Test
    void oneConcurrentSubmissionConsumesCaptcha() throws Exception {
        var cache = new TestState();
        var time = new TestState.Time();
        var service = new LocalCaptchaService(cache, time);
        var challenge = service.create("subject-one", 45);
        seedCaptcha(cache, challenge, time, "ABCDE");
        try (var threads = Executors.newFixedThreadPool(8)) {
            var results = threads.invokeAll(IntStream.range(0, 32)
                    .<java.util.concurrent.Callable<Boolean>>mapToObj(i -> () ->
                            service.consume("subject-one", challenge.challengeId(), "ABCDE")).toList());
            int accepted = 0;
            for (var result : results) if (result.get()) accepted++;
            assertEquals(1, accepted);
        }
    }

    @ParameterizedTest
    @NullSource
    @ValueSource(strings = {"", "12345678901", "139-0000-1001", "１３９００００１００１", "13900001001\nabc", "8613900001001"})
    void rejectsInvalidPhoneNumbers(String value) {
        assertNull(PhoneOtp.normalize(value));
    }

    @Test
    void normalizesDomesticPhoneAndCreatesSixDigits() {
        assertEquals("13900001001", PhoneOtp.normalize(" +8613900001001 "));
        assertEquals("13900001001", PhoneOtp.normalize("13900001001"));
        assertTrue(IntStream.range(0, 50).allMatch(i -> PhoneOtp.code().matches("[0-9]{6}")));
    }

    @Test
    void otpBindsPhoneAndSaltThenLocksOrExpires() {
        var cache = new TestState();
        var clock = new TestState.Time();
        var otp = new PhoneOtp(cache, clock);
        String phone = "13900001001";
        var a = otp.create("a", phone, "102039", 300, 5);
        var b = otp.create("b", phone, "102039", 300, 5);
        assertNotEquals(a.salt(), b.salt());
        assertNotEquals(a.hash(), b.hash());
        assertTrue(a.hash().matches("[0-9a-f]{64}"));
        assertFalse(PhoneOtp.encode(a).containsValue("102039"));
        assertEquals(a, PhoneOtp.decode(PhoneOtp.encode(a)));
        assertEquals(INVALID, otp.verify(a, "13900001002", "102039"));
        for (int i = 0; i < 4; i++) assertEquals(INVALID, otp.verify(a, phone, "102038"));
        assertEquals(LOCKED, otp.verify(a, phone, "102038"));
        assertEquals(LOCKED, otp.verify(a, phone, "102039"));
        assertEquals(SUCCESS, otp.verify(b, phone, "102039"));
        assertEquals(LOCKED, otp.verify(b, phone, "102039"));
        var expiring = otp.create("c", phone, "000000", 3, 5);
        clock.advance(3);
        assertEquals(EXPIRED, otp.verify(expiring, phone, "000000"));
    }

    @Test
    void resendCooldownIsSharedByNumberAndRealm() {
        var otp = new PhoneOtp(new TestState());
        assertTrue(otp.reserveSend("realm-a", "13900001001", 60));
        assertFalse(otp.reserveSend("realm-a", "13900001001", 60));
        assertTrue(otp.reserveSend("realm-b", "13900001001", 60));
        assertTrue(otp.reserveSend("realm-a", "13900001002", 60));
    }

    @Test
    void delayedOwnerTaggedQuotaReleaseNeverDeletesSubsequentLiveSlot() {
        var clock = new TestState.Time();
        var cache = new TestState(clock);
        var otp = new PhoneOtp(cache, clock);
        var policy = new PhoneOtp.QuotaPolicy(60, 5, 10, 1, 3600, 10);

        var first = otp.reserveQuota("realm-a", "13900001001", "10.0.0.1", policy);
        assertInstanceOf(PhoneOtp.QuotaResult.Admitted.class, first);
        var firstRes = ((PhoneOtp.QuotaResult.Admitted) first).reservation();

        // Advance past first reservation's cooldown & source window, then request B acquires the same slot
        clock.advance(3601);
        var second = otp.reserveQuota("realm-a", "13900001001", "10.0.0.1", policy);
        assertInstanceOf(PhoneOtp.QuotaResult.Admitted.class, second);

        // Even with atomic CAS remove invoked directly while B's slot is live, A's owner mismatch cannot delete B!
        firstRes.release();
        var third = otp.reserveQuota("realm-a", "13900001001", "10.0.0.1", policy);
        assertInstanceOf(PhoneOtp.QuotaResult.Denied.class, third);
        assertEquals("phone_cooldown", ((PhoneOtp.QuotaResult.Denied) third).limitScope());
        var otherPhoneSameIp = otp.reserveQuota("realm-a", "13900001002", "10.0.0.1", policy);
        assertInstanceOf(PhoneOtp.QuotaResult.Denied.class, otherPhoneSameIp);
        assertEquals("source_window", ((PhoneOtp.QuotaResult.Denied) otherPhoneSameIp).limitScope());
    }

    @Test
    void largePerPhoneLimitsStayStrictlyRollingAcrossHourBoundaries() {
        var clock = new TestState.Time();
        var cache = new TestState(clock);
        var otp = new PhoneOtp(cache, clock);
        // Set per-phone hourly limit > 64 (80) to prove per-phone limits NEVER reset on fixed hour boundaries
        var policy = new PhoneOtp.QuotaPolicy(1, 80, 200, 500, 3600, 5000);
        // Advance close to the next clock hour boundary (03:58:00Z)
        clock.advance(3235);
        for (int i = 0; i < 80; i++) {
            var res = otp.reserveQuota("realm-a", "13900009999", "10.0.0.5", policy);
            assertInstanceOf(PhoneOtp.QuotaResult.Admitted.class, res);
            clock.advance(1);
        }
        // Advance past the 04:00:00Z hour boundary; all 80 sends are still within the rolling 3600s window!
        clock.advance(120);
        var denied = otp.reserveQuota("realm-a", "13900009999", "10.0.0.5", policy);
        assertInstanceOf(PhoneOtp.QuotaResult.Denied.class, denied);
        assertEquals("phone_hour", ((PhoneOtp.QuotaResult.Denied) denied).limitScope());
    }

    @Test
    void largeCampusNatQuotaUsesO1BucketCounterWithIdempotentRefunds() {
        var clock = new TestState.Time();
        var cache = new TestState(clock);
        var otp = new PhoneOtp(cache, clock);
        var policy = new PhoneOtp.QuotaPolicy(1, 5, 10, 200, 3600, 50000);
        PhoneOtp.QuotaReservation firstRes = null;
        for (int i = 0; i < 200; i++) {
            String phone = String.format("139%08d", i);
            var res = otp.reserveQuota("realm-a", phone, "203.0.113.10", policy);
            assertInstanceOf(PhoneOtp.QuotaResult.Admitted.class, res);
            if (i == 0) firstRes = ((PhoneOtp.QuotaResult.Admitted) res).reservation();
        }
        var denied = otp.reserveQuota("realm-a", "13999999999", "203.0.113.10", policy);
        assertInstanceOf(PhoneOtp.QuotaResult.Denied.class, denied);
        assertEquals("source_window", ((PhoneOtp.QuotaResult.Denied) denied).limitScope());

        // Refunding slot 0 reclaims capacity cleanly with zero holes; double refund is strictly idempotent!
        assertTrue(firstRes.release());
        assertTrue(firstRes.release());
        var reclaimed = otp.reserveQuota("realm-a", "13999999998", "203.0.113.10", policy);
        assertInstanceOf(PhoneOtp.QuotaResult.Admitted.class, reclaimed);
        var fullAgain = otp.reserveQuota("realm-a", "13999999997", "203.0.113.10", policy);
        assertInstanceOf(PhoneOtp.QuotaResult.Denied.class, fullAgain);
        assertEquals("source_window", ((PhoneOtp.QuotaResult.Denied) fullAgain).limitScope());

        // Simulate 500 gateway-outage NOT_SENT refunds on a fresh NAT IP: shared map stays strictly O(1) with 0 marker growth!
        String outageIp = "203.0.113.11";
        for (int i = 0; i < 500; i++) {
            var res = otp.reserveQuota("realm-a", String.format("131%08d", i), outageIp, policy);
            assertInstanceOf(PhoneOtp.QuotaResult.Admitted.class, res);
            assertTrue(((PhoneOtp.QuotaResult.Admitted) res).reservation().release());
        }
        String swKey = "cn:otp:sw:" + Crypto.sha256("realm-a\n" + outageIp);
        String sdKey = "cn:otp:sd:" + Crypto.sha256("realm-a\n" + outageIp);
        assertNull(cache.get(swKey));
        assertNull(cache.get(sdKey));
        // Full 200 capacity remains intact after 500 refunds
        for (int i = 0; i < 200; i++) {
            assertInstanceOf(PhoneOtp.QuotaResult.Admitted.class,
                    otp.reserveQuota("realm-a", String.format("132%08d", i), outageIp, policy));
        }
        assertEquals(1, cache.get(swKey).size());
        assertEquals(1, cache.get(sdKey).size());
    }

    @Test
    void partiallyActiveDailyBucketIsRetainedUntilEntireBucketLeavesWindow() {
        var clock = new TestState.Time();
        var cache = new TestState(clock);
        var otp = new PhoneOtp(cache, clock);
        // 03:04:05Z -> advance 355s to 03:10:00Z, send 199 times; advance 2400s to 03:50:00Z, send 200th in same [03:00..03:59] bucket
        clock.advance(355);
        var policy = new PhoneOtp.QuotaPolicy(1, 5, 10, 500, 3600, 200);
        for (int i = 0; i < 199; i++) {
            assertInstanceOf(PhoneOtp.QuotaResult.Admitted.class,
                    otp.reserveQuota("realm-a", String.format("138%08d", i), "203.0.113.20", policy));
        }
        clock.advance(2400); // 03:50:00Z
        assertInstanceOf(PhoneOtp.QuotaResult.Admitted.class,
                otp.reserveQuota("realm-a", "13800000199", "203.0.113.20", policy));
        // Advance 23h 50m (to 03:40:00Z next day, cutoff = 03:40:00Z, BEFORE 03:50:00Z send inside bucket!) -> MUST stay denied!
        clock.advance(86400 - 600);
        var stillDenied = otp.reserveQuota("realm-a", "13899999999", "203.0.113.20", policy);
        assertInstanceOf(PhoneOtp.QuotaResult.Denied.class, stillDenied);
        assertEquals("source_day", ((PhoneOtp.QuotaResult.Denied) stillDenied).limitScope());
        // Advance 11m (cutoff = 03:51:00Z, after the latest send 03:50:00Z in that bucket) -> admitted!
        clock.advance(660);
        assertInstanceOf(PhoneOtp.QuotaResult.Admitted.class, otp.reserveQuota("realm-a", "13899999998", "203.0.113.20", policy));
    }

    @Test
    void rollingAndBucketSourcePoliciesShareUsageWithoutErasingEachOther() {
        var clock = new TestState.Time();
        var cache = new TestState(clock);
        var otp = new PhoneOtp(cache, clock);
        var browserPolicy = new PhoneOtp.QuotaPolicy(1, 5, 10, 60, 3600, 500);
        var restPolicy = new PhoneOtp.QuotaPolicy(1, 5, 10, 200, 3600, 500);

        for (int i = 0; i < 40; i++) {
            assertInstanceOf(PhoneOtp.QuotaResult.Admitted.class,
                    otp.reserveQuota("realm-a", String.format("135%08d", i), "203.0.113.30", browserPolicy));
        }
        for (int i = 0; i < 20; i++) {
            assertInstanceOf(PhoneOtp.QuotaResult.Admitted.class,
                    otp.reserveQuota("realm-a", String.format("136%08d", i), "203.0.113.30", restPolicy));
        }
        // Browser policy (max 60) must see 40 rolling + 20 bucket = 60 and deny the next request!
        var browserDenied = otp.reserveQuota("realm-a", "13599999999", "203.0.113.30", browserPolicy);
        assertInstanceOf(PhoneOtp.QuotaResult.Denied.class, browserDenied);
        assertEquals("source_window", ((PhoneOtp.QuotaResult.Denied) browserDenied).limitScope());
        // REST policy (max 200) must also see the 40 rolling entries and admit only 140 more (not 180)!
        for (int i = 0; i < 140; i++) {
            assertInstanceOf(PhoneOtp.QuotaResult.Admitted.class,
                    otp.reserveQuota("realm-a", String.format("137%08d", i), "203.0.113.30", restPolicy));
        }
        var restDenied = otp.reserveQuota("realm-a", "13799999999", "203.0.113.30", restPolicy);
        assertInstanceOf(PhoneOtp.QuotaResult.Denied.class, restDenied);
        assertEquals("source_window", ((PhoneOtp.QuotaResult.Denied) restDenied).limitScope());
    }

    @Test
    void shorterWindowWriterNeverExpiresHistoryNeededByLongerPolicy() {
        var clock = new TestState.Time();
        var cache = new TestState(clock);
        var otp = new PhoneOtp(cache, clock);
        var shortPolicy = new PhoneOtp.QuotaPolicy(1, 5, 10, 5, 60, 500);
        var longPolicy = new PhoneOtp.QuotaPolicy(1, 5, 10, 1, 3600, 500);

        // Short-window caller (60s) writes first
        assertInstanceOf(PhoneOtp.QuotaResult.Admitted.class,
                otp.reserveQuota("realm-a", "13300000001", "203.0.113.35", shortPolicy));
        clock.advance(10);
        // Longer-window caller (3600s, max 1) is denied WITHOUT writing
        var deniedAt10 = otp.reserveQuota("realm-a", "13300000002", "203.0.113.35", longPolicy);
        assertInstanceOf(PhoneOtp.QuotaResult.Denied.class, deniedAt10);
        assertEquals("source_window", ((PhoneOtp.QuotaResult.Denied) deniedAt10).limitScope());

        // Advance past shortPolicy's 60s window (t = 120s): longPolicy MUST still see the t=0 send and deny!
        clock.advance(110);
        var stillDenied = otp.reserveQuota("realm-a", "13300000003", "203.0.113.35", longPolicy);
        assertInstanceOf(PhoneOtp.QuotaResult.Denied.class, stillDenied);
        assertEquals("source_window", ((PhoneOtp.QuotaResult.Denied) stillDenied).limitScope());

        // Advance past 3600s: longPolicy now admits cleanly
        clock.advance(3500);
        assertInstanceOf(PhoneOtp.QuotaResult.Admitted.class,
                otp.reserveQuota("realm-a", "13300000004", "203.0.113.35", longPolicy));
    }

    @Test
    void highVolumeOneSecondWindowExpiresWithinTwoSeconds() {
        var clock = new TestState.Time();
        var cache = new TestState(clock);
        var otp = new PhoneOtp(cache, clock);
        var policy = new PhoneOtp.QuotaPolicy(1, 5, 10, 65, 1, 500);
        for (int i = 0; i < 65; i++) {
            assertInstanceOf(PhoneOtp.QuotaResult.Admitted.class,
                    otp.reserveQuota("realm-a", String.format("130%08d", i), "203.0.113.36", policy));
        }
        assertInstanceOf(PhoneOtp.QuotaResult.Denied.class,
                otp.reserveQuota("realm-a", "13099999999", "203.0.113.36", policy));
        clock.advance(2);
        assertInstanceOf(PhoneOtp.QuotaResult.Admitted.class,
                otp.reserveQuota("realm-a", "13099999998", "203.0.113.36", policy));
    }

    @Test
    void lowVolumeMultiHourRollingWindowExpiresAtExactBoundaryAcrossWarmupAndMultipleBatches() {
        var clock = new TestState.Time();
        var cache = new TestState(clock);
        var otp = new PhoneOtp(cache, clock);
        var onePer2h = new PhoneOtp.QuotaPolicy(1, 5, 10, 1, 7200, 500);
        var warmup64 = new PhoneOtp.QuotaPolicy(1, 5, 10, 64, 1, 500);
        var batch64Per2h = new PhoneOtp.QuotaPolicy(1, 5, 10, 64, 7200, 500);

        // Fresh 1/7200s expires at exact boundary
        assertInstanceOf(PhoneOtp.QuotaResult.Admitted.class,
                otp.reserveQuota("realm-a", "13010000001", "203.0.113.37", onePer2h));
        clock.advance(7199);
        assertInstanceOf(PhoneOtp.QuotaResult.Denied.class,
                otp.reserveQuota("realm-a", "13010000002", "203.0.113.37", onePer2h));
        clock.advance(2); // total +7201s
        assertInstanceOf(PhoneOtp.QuotaResult.Admitted.class,
                otp.reserveQuota("realm-a", "13010000003", "203.0.113.37", onePer2h));

        // Mixed warmup: 64 exact sends age out of 2h window -> next 1/7200s STILL expires at +7201s!
        String mixedIp = "203.0.113.39";
        for (int i = 0; i < 64; i++) {
            assertInstanceOf(PhoneOtp.QuotaResult.Admitted.class,
                    otp.reserveQuota("realm-a", String.format("1302%07d", i), mixedIp, warmup64));
        }
        clock.advance(7201);
        assertInstanceOf(PhoneOtp.QuotaResult.Admitted.class,
                otp.reserveQuota("realm-a", "13029990001", mixedIp, onePer2h));
        clock.advance(7201);
        assertInstanceOf(PhoneOtp.QuotaResult.Admitted.class,
                otp.reserveQuota("realm-a", "13029990002", mixedIp, onePer2h));

        // 3 full batches of 64/7200s spaced 7201s apart all admit 64/64!
        String batchIp = "203.0.113.41";
        for (int b = 0; b < 3; b++) {
            for (int i = 0; i < 64; i++) {
                assertInstanceOf(PhoneOtp.QuotaResult.Admitted.class,
                        otp.reserveQuota("realm-a", String.format("130%d%07d", b + 3, i), batchIp, batch64Per2h));
            }
            clock.advance(7201);
        }

        // Staggered 64/7200s: 63 sends at t=0 + 1 send at t=1800 -> at t=7200 all 63 reopen immediately, 64th waits until t=9000!
        String staggeredIp = "203.0.113.42";
        for (int i = 0; i < 63; i++) {
            assertInstanceOf(PhoneOtp.QuotaResult.Admitted.class,
                    otp.reserveQuota("realm-a", String.format("1307%07d", i), staggeredIp, batch64Per2h));
        }
        clock.advance(1800);
        assertInstanceOf(PhoneOtp.QuotaResult.Admitted.class,
                otp.reserveQuota("realm-a", "13070000063", staggeredIp, batch64Per2h));
        clock.advance(5400); // total +7200s from first 63 sends
        for (int i = 0; i < 63; i++) {
            assertInstanceOf(PhoneOtp.QuotaResult.Admitted.class,
                    otp.reserveQuota("realm-a", String.format("1308%07d", i), staggeredIp, batch64Per2h));
        }
        assertInstanceOf(PhoneOtp.QuotaResult.Denied.class,
                otp.reserveQuota("realm-a", "13080000063", staggeredIp, batch64Per2h));
        clock.advance(1799); // +8999s -> the t=1800 send still has 1s remaining!
        assertInstanceOf(PhoneOtp.QuotaResult.Denied.class,
                otp.reserveQuota("realm-a", "13080000064", staggeredIp, batch64Per2h));
        clock.advance(1); // +9000s -> the t=1800 send expires at the exact second!
        assertInstanceOf(PhoneOtp.QuotaResult.Admitted.class,
                otp.reserveQuota("realm-a", "13080000065", staggeredIp, batch64Per2h));
    }

    @Test
    void pendingRollingReservationRemainsRefundableEvenWhenShorterWindowWriterIsActive() {
        var clock = new TestState.Time();
        var cache = new TestState(clock);
        var otp = new PhoneOtp(cache, clock);
        var rollingPolicy = new PhoneOtp.QuotaPolicy(1, 5, 10, 64, 3600, 500);
        var shortPolicy = new PhoneOtp.QuotaPolicy(1, 5, 10, 10, 1, 500);
        var hourly65 = new PhoneOtp.QuotaPolicy(1, 5, 10, 65, 3600, 500);

        PhoneOtp.QuotaReservation pending = null;
        for (int i = 0; i < 64; i++) {
            var res = otp.reserveQuota("realm-a", String.format("131%08d", i), "203.0.113.38", rollingPolicy);
            assertInstanceOf(PhoneOtp.QuotaResult.Admitted.class, res);
            if (i == 0) pending = ((PhoneOtp.QuotaResult.Admitted) res).reservation();
        }
        // Advance 60s (past a 1-minute boundary!) so a 1s-window writer runs while pending's r:<owner> is live in the 3600s window
        clock.advance(60);
        assertInstanceOf(PhoneOtp.QuotaResult.Admitted.class,
                otp.reserveQuota("realm-a", "13199990001", "203.0.113.38", shortPolicy));
        // Now total active in 3600s is 65 (64 rolling + 1 short). Refund pending -> MUST drop to 64 and admit 1 more!
        assertTrue(pending.release());
        assertInstanceOf(PhoneOtp.QuotaResult.Admitted.class,
                otp.reserveQuota("realm-a", "13199990002", "203.0.113.38", hourly65));
        assertInstanceOf(PhoneOtp.QuotaResult.Denied.class,
                otp.reserveQuota("realm-a", "13199990003", "203.0.113.38", hourly65));
    }

    @Test
    void bucketRefundExhaustedCasSchedulesAsyncRetryAndReclaimsSlot() throws Exception {
        var clock = new TestState.Time();
        var backing = new TestState(clock);
        var forcedReplaceFailures = new AtomicInteger(0);
        PhoneOtp.QuotaStore flaky = new PhoneOtp.QuotaStore() {
            @Override public Map<String, String> get(String key) { return backing.get(key); }
            @Override public boolean putIfAbsent(String key, Map<String, String> value, long ttlSeconds) {
                return backing.putIfAbsent(key, value, ttlSeconds);
            }
            @Override public boolean replace(String key, Map<String, String> expected, Map<String, String> next, long ttlSeconds) {
                if (forcedReplaceFailures.get() > 0 && forcedReplaceFailures.decrementAndGet() >= 0) return false;
                return backing.replace(key, expected, next, ttlSeconds);
            }
            @Override public boolean remove(String key, Map<String, String> expected) { return backing.remove(key, expected); }
            @Override public java.time.Clock clock() { return clock; }
        };
        var otp = new PhoneOtp(backing, flaky, clock);
        var policy = new PhoneOtp.QuotaPolicy(1, 5, 10, 70, 3600, 500);
        PhoneOtp.QuotaReservation firstRes = null;
        for (int i = 0; i < 70; i++) {
            var res = otp.reserveQuota("realm-a", String.format("134%08d", i), "203.0.113.40", policy);
            assertInstanceOf(PhoneOtp.QuotaResult.Admitted.class, res);
            if (i == 0) firstRes = ((PhoneOtp.QuotaResult.Admitted) res).reservation();
        }
        // Force synchronous CAS exhaustion during releaseWithRetry -> schedules bounded async retry without losing the refund!
        forcedReplaceFailures.set(500);
        assertFalse(PhoneOtp.releaseWithRetry(null, flaky, firstRes));
        assertFalse(firstRes.isFullyReleased());
        forcedReplaceFailures.set(0);

        long deadline = System.currentTimeMillis() + 3000L;
        while (!firstRes.isFullyReleased() && System.currentTimeMillis() < deadline) {
            Thread.sleep(20);
        }
        assertTrue(firstRes.isFullyReleased());
        // Calling release again after async completion is a guaranteed no-op
        assertTrue(firstRes.release());
        assertInstanceOf(PhoneOtp.QuotaResult.Admitted.class,
                otp.reserveQuota("realm-a", "13499999998", "203.0.113.40", policy));
        assertInstanceOf(PhoneOtp.QuotaResult.Denied.class,
                otp.reserveQuota("realm-a", "13499999997", "203.0.113.40", policy));
    }

    @Test
    void fallbackStoreSerializesAcrossSeparateWrappersAndInfinispanLookupFailsClosed() {
        var clock = new TestState.Time();
        var backing = new TestState(clock);
        // Wrap TestState in a plain SingleUseObjectProvider (not implementing QuotaStore) to exercise SingleUseFallbackStore.
        SingleUseObjectProvider plain = new SingleUseObjectProvider() {
            @Override public void put(String key, long lifespanSeconds, Map<String, String> notes) { backing.put(key, lifespanSeconds, notes); }
            @Override public Map<String, String> get(String key) { return backing.get(key); }
            @Override public Map<String, String> remove(String key) { return backing.remove(key); }
            @Override public boolean replace(String key, Map<String, String> notes) { return backing.replace(key, notes); }
            @Override public boolean putIfAbsent(String key, long lifespanSeconds) { return backing.putIfAbsent(key, lifespanSeconds); }
            @Override public boolean contains(String key) { return backing.contains(key); }
            @Override public void close() {}
        };
        var otpA = new PhoneOtp(plain, clock);
        var otpB = new PhoneOtp(plain, clock);
        var policy = new PhoneOtp.QuotaPolicy(60, 5, 10, 1, 3600, 10);

        var first = ((PhoneOtp.QuotaResult.Admitted) otpA.reserveQuota("realm-a", "13900001001", "10.0.0.1", policy)).reservation();
        clock.advance(3601);
        assertInstanceOf(PhoneOtp.QuotaResult.Admitted.class, otpB.reserveQuota("realm-a", "13900001001", "10.0.0.1", policy));
        first.release();
        assertInstanceOf(PhoneOtp.QuotaResult.Denied.class, otpB.reserveQuota("realm-a", "13900001001", "10.0.0.1", policy));

        // When InfinispanConnectionProvider is present but ACTION_TOKEN_CACHE is unavailable, fail closed (no silent fallback).
        var session = mock(KeycloakSession.class);
        var infinispan = mock(InfinispanConnectionProvider.class);
        when(session.getProvider(InfinispanConnectionProvider.class)).thenReturn(infinispan);
        when(infinispan.getCache(InfinispanConnectionProvider.ACTION_TOKEN_CACHE)).thenReturn(null);
        assertThrows(IllegalStateException.class, () -> PhoneOtp.quotaStore(session));

        // When getProvider(InfinispanConnectionProvider.class) itself throws (including ClassCastException), propagate immediately!
        var throwingSession = mock(KeycloakSession.class);
        when(throwingSession.getProvider(InfinispanConnectionProvider.class)).thenThrow(new ClassCastException("broken provider"));
        assertThrows(ClassCastException.class, () -> PhoneOtp.quotaStore(throwingSession));
    }

    @Test
    void registrationRequiresEnabledAndExplicitConsentAndNoExistingOwner() {
        assertFalse(PhoneAccounts.registrationAllowed(false, "", true));
        assertFalse(PhoneAccounts.registrationAllowed(true, "", false));
        assertFalse(PhoneAccounts.registrationAllowed(true, "existing-account", true));
        assertTrue(PhoneAccounts.registrationAllowed(true, "", true));
    }

    @Test
    void rejectsSelfEditablePhoneProfileConfiguration() {
        var profile = new UPConfig();
        assertDoesNotThrow(() -> PhoneAccounts.requireProtected(profile, "phone_number"));
        profile.setUnmanagedAttributePolicy(UPConfig.UnmanagedAttributePolicy.ENABLED);
        assertThrows(IllegalArgumentException.class, () -> PhoneAccounts.requireProtected(profile, "phone_number"));
        var phone = new UPAttribute();
        phone.setName("phone_number");
        phone.setPermissions(new UPAttributePermissions(Set.of("admin", "user"), Set.of("admin")));
        profile.setAttributes(List.of(phone));
        assertDoesNotThrow(() -> PhoneAccounts.requireProtected(profile, "phone_number"));
        phone.setPermissions(new UPAttributePermissions(Set.of("user"), Set.of("user")));
        assertThrows(IllegalArgumentException.class, () -> PhoneAccounts.requireProtected(profile, "phone_number"));
    }

    @Test
    void bindingRevisionAndReceiptAttributesMustBeReadOnlyForBothAdminAndUser() {
        for (String name : List.of(PhoneNumberStore.REVISION, PhoneNumberStore.OPERATION, PhoneNumberStore.PASSWORD_OPERATION)) {
            var profile = new UPConfig();
            profile.setUnmanagedAttributePolicy(UPConfig.UnmanagedAttributePolicy.ADMIN_VIEW);
            assertDoesNotThrow(() -> PhoneAccounts.requireProtected(profile, name));
            profile.setUnmanagedAttributePolicy(UPConfig.UnmanagedAttributePolicy.ADMIN_EDIT);
            assertThrows(IllegalArgumentException.class, () -> PhoneAccounts.requireProtected(profile, name));
            var attr = new UPAttribute();
            attr.setName(name);
            profile.setAttributes(List.of(attr));
            for (String role : List.of("admin", "user")) {
                attr.setPermissions(new UPAttributePermissions(Set.of("admin"), Set.of(role)));
                assertThrows(IllegalArgumentException.class, () -> PhoneAccounts.requireProtected(profile, name));
            }
            attr.setPermissions(new UPAttributePermissions(Set.of("admin"), Set.of()));
            assertDoesNotThrow(() -> PhoneAccounts.requireProtected(profile, name));
        }
    }

    @Test
    void configFallsBackFromExecutionToRealmToEnvironment() {
        Map<String, String> env = Map.of("KC_CN_SMS_PROVIDER", "aliyun", "KC_CN_SMS_SEND_COOLDOWN_SECONDS", "9");
        Map<String, String> realm = Map.of("cn_sms_provider", "webhook", "cn_sms_endpoint", "http://sms.test/fixture");
        var config = new CnSettings("sms", Map.of("provider", "custom", "endpoint", ""), realm::get, env::get);
        assertEquals("custom", config.get("provider", ""));
        assertEquals("http://sms.test/fixture", config.get("endpoint", ""));
        assertEquals(9, config.integer("sendCooldownSeconds", 60, 1, 600));
        assertFalse(config.flag("allowRegistration", false));
    }

    @ParameterizedTest
    @NullSource
    @ValueSource(strings = {"", "javascript:alert(1)", "data:image/svg+xml,hello", "//evil.test/a", "/\\evil.test",
            "/%2Fexternal", "/%5ca", " http://x.test", "https://user@x.test", "https:example.test", "ftp://x.test",
            "/a b", "\n/a", "http://evil.test/a.png", "http://localhost:8111/a"})
    void rejectsUnsafeBrandUrls(String value) {
        assertEquals("", BrandingResource.sanitizeUrl(value));
    }

    @ParameterizedTest
    @ValueSource(strings = {"/assets/brand.svg", "/assets/bg.svg?v=2", "https://brand.test/logo.svg"})
    void acceptsSafeBrandUrls(String value) {
        assertEquals(value, BrandingResource.sanitizeUrl(value));
    }

    @Test
    void allowInsecureHttpOnlyPermitsLoopbackHosts() {
        assertEquals("http://localhost:8111/a", BrandingResource.sanitizeUrl("http://localhost:8111/a", true));
        assertEquals("http://127.0.0.1:8080/logo.png", BrandingResource.sanitizeUrl("http://127.0.0.1:8080/logo.png", true));
        assertEquals("http://[::1]:8080/logo.png", BrandingResource.sanitizeUrl("http://[::1]:8080/logo.png", true));
        assertEquals("", BrandingResource.sanitizeUrl("http://evil.test/a.png", true));
        assertEquals("", BrandingResource.sanitizeUrl("http://10.0.0.1/a.png", true));
    }

    @Test
    void phoneOtpCooldownReleaseMatchesUntilAndComputesExactRetryAfterAndContended() {
        var clock = new TestState.Time();
        var store = new TestState(clock);
        var otp = new PhoneOtp(store, store, clock);
        var policy = new PhoneOtp.QuotaPolicy(60, 2, 5, 2, 300, 10);

        // 1. Cooldown release must match exact Map{owner, until} so refund actually unlocks immediate retry
        var first = otp.reserveQuota("realm", "13900009991", "10.0.0.1", policy);
        assertInstanceOf(PhoneOtp.QuotaResult.Admitted.class, first);
        assertTrue(((PhoneOtp.QuotaResult.Admitted) first).reservation().release());
        var immediate = otp.reserveQuota("realm", "13900009991", "10.0.0.1", policy);
        assertInstanceOf(PhoneOtp.QuotaResult.Admitted.class, immediate);

        // 2. Exact retryAfterSeconds for cooldown (60s -> advance 40s -> 20s remaining)
        clock.advance(40);
        var cooldownDenied = otp.reserveQuota("realm", "13900009991", "10.0.0.1", policy);
        var cd = assertInstanceOf(PhoneOtp.QuotaResult.Denied.class, cooldownDenied);
        assertEquals("phone_cooldown", cd.limitScope());
        assertEquals(20, cd.retryAfterSeconds());

        // 3. Exact retryAfterSeconds for phone_hour (first send at t=0, second at t=61, third at t=122 -> 3600-122=3478)
        clock.advance(21); // t=61
        assertInstanceOf(PhoneOtp.QuotaResult.Admitted.class, otp.reserveQuota("realm", "13900009991", "10.0.0.2", policy));
        clock.advance(61); // t=122
        var hourDenied = otp.reserveQuota("realm", "13900009991", "10.0.0.3", policy);
        var hd = assertInstanceOf(PhoneOtp.QuotaResult.Denied.class, hourDenied);
        assertEquals("phone_hour", hd.limitScope());
        assertEquals(3478, hd.retryAfterSeconds());

        // 4. Exact retryAfterSeconds for source_window (first send on 10.0.0.1 at t=0, second at t=150, third at t=200 -> 300-200=100)
        clock.advance(28); // t=150
        assertInstanceOf(PhoneOtp.QuotaResult.Admitted.class, otp.reserveQuota("realm", "13900009992", "10.0.0.1", policy));
        clock.advance(50); // t=200
        var srcDenied = otp.reserveQuota("realm", "13900009993", "10.0.0.1", policy);
        var sd = assertInstanceOf(PhoneOtp.QuotaResult.Denied.class, srcDenied);
        assertEquals("source_window", sd.limitScope());
        assertEquals(100, sd.retryAfterSeconds());

        // 5. Persistent CAS failure returns Contended (NOT Denied with 3600s) and releases prior cooldown slot
        PhoneOtp.QuotaStore alwaysFailReplace = new PhoneOtp.QuotaStore() {
            @Override public Map<String, String> get(String key) { return store.get(key); }
            @Override public boolean putIfAbsent(String key, Map<String, String> value, long ttlSeconds) {
                if (key.startsWith("cn:otp:ph:")) return false;
                return store.putIfAbsent(key, value, ttlSeconds);
            }
            @Override public boolean replace(String key, Map<String, String> expected, Map<String, String> next, long ttlSeconds) {
                return false;
            }
            @Override public boolean remove(String key, Map<String, String> expected) {
                return store.remove(key, expected);
            }
            @Override public java.time.Clock clock() { return clock; }
        };
        var contendedOtp = new PhoneOtp(store, alwaysFailReplace, clock);
        assertInstanceOf(PhoneOtp.QuotaResult.Contended.class,
                contendedOtp.reserveQuota("realm", "13900009994", "10.0.0.9", policy));
        // Cooldown slot for 13900009994 must have been refunded on Contended!
        assertInstanceOf(PhoneOtp.QuotaResult.Admitted.class,
                otp.reserveQuota("realm", "13900009994", "10.0.0.9", policy));

        // 6. Existing longer cooldown until is not truncated by a shorter caller policy, and transient expiry retries once
        var longPolicy = new PhoneOtp.QuotaPolicy(120, 5, 10, 10, 300, 50);
        var shortPolicy = new PhoneOtp.QuotaPolicy(30, 5, 10, 10, 300, 50);
        assertInstanceOf(PhoneOtp.QuotaResult.Admitted.class,
                otp.reserveQuota("realm", "13900009995", "10.0.0.10", longPolicy));
        clock.advance(20);
        var preserved = assertInstanceOf(PhoneOtp.QuotaResult.Denied.class,
                otp.reserveQuota("realm", "13900009995", "10.0.0.10", shortPolicy));
        assertEquals(100, preserved.retryAfterSeconds());

        var onceConflict = new java.util.concurrent.atomic.AtomicBoolean(true);
        PhoneOtp.QuotaStore transientExpired = new PhoneOtp.QuotaStore() {
            @Override public Map<String, String> get(String key) { return store.get(key); }
            @Override public boolean putIfAbsent(String key, Map<String, String> value, long ttlSeconds) {
                if (key.startsWith("cn:otp:send:") && onceConflict.compareAndSet(true, false)) return false;
                return store.putIfAbsent(key, value, ttlSeconds);
            }
            @Override public boolean replace(String key, Map<String, String> e, Map<String, String> n, long ttl) { return store.replace(key, e, n, ttl); }
            @Override public boolean remove(String key, Map<String, String> e) { return store.remove(key, e); }
            @Override public java.time.Clock clock() { return clock; }
        };
        assertInstanceOf(PhoneOtp.QuotaResult.Admitted.class,
                new PhoneOtp(store, transientExpired, clock).reserveQuota("realm", "13900009996", "10.0.0.11", shortPolicy));
    }
}
