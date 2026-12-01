package io.github.gengdapeng.keycloakcn;

import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.IntStream;
import org.junit.jupiter.api.Test;
import org.keycloak.broker.oidc.OAuth2IdentityProviderConfig;
import org.keycloak.models.KeycloakSession;
import org.keycloak.util.JsonSerialization;
import org.keycloak.vault.VaultStringSecret;
import org.keycloak.vault.VaultTranscriber;

class IdentityProviderContractTest {
    @Test
    void wechatUsesGetAndRequiresStableUnionId() throws Exception {
        var profile = new AtomicReference<>("{\"openid\":\"open\",\"unionid\":\"union\",\"nickname\":\"用户\"}");
        try (var server = new TestHttpServer(exchange -> {
            assertEquals("GET", exchange.getRequestMethod());
            String query = exchange.getRequestURI().getRawQuery();
            if (exchange.getRequestURI().getPath().equals("/token")) {
                assertEquals("appid=app&code=code&grant_type=authorization_code&secret=fixture", query);
                TestHttpServer.json(exchange, 200, "{\"access_token\":\"wechat-token\",\"openid\":\"open\"}");
            } else {
                assertEquals("access_token=wechat-token&lang=zh_CN&openid=open", query);
                TestHttpServer.json(exchange, 200, profile.get());
            }
        })) {
            var config = config("wechat", server);
            var provider = new WeChatIdentityProvider(session(), config);
            var auth = provider.authorization("https://login.test/callback", "anti-csrf");
            assertTrue(auth.getRawQuery().contains("appid=app"));
            assertTrue(auth.getRawQuery().contains("scope=snsapi_login"));
            assertEquals("wechat_redirect", auth.getFragment());
            assertEquals("union", provider.resolve("code", "callback").getId());
            profile.set("{\"openid\":\"other\",\"unionid\":\"union\"}");
            assertThrows(IOException.class, () -> provider.resolve("code", "callback"));
            profile.set("{\"openid\":\"open\",\"unionid\":\"union\",\"errcode\":40003}");
            assertThrows(IOException.class, () -> provider.resolve("code", "callback"));
            profile.set("{\"openid\":\"open\",\"unionid\":\"union\",\"errcode\":\"0\"}");
            assertThrows(IOException.class, () -> provider.resolve("code", "callback"));
            profile.set("{\"openid\":\"open\"}");
            assertThrows(IOException.class, () -> provider.resolve("code", "callback"));
            config.getConfig().put("requireUnionId", "false");
            assertEquals("openid:app:open", provider.resolve("code", "callback").getId());
        }
    }

    @Test
    void dingtalkUsesJsonTokenAndProviderSpecificHeader() throws Exception {
        var status = new AtomicInteger(200);
        var profile = new AtomicReference<>("{\"unionId\":\"union\",\"openId\":\"open\",\"nick\":\"用户\"}");
        try (var server = new TestHttpServer(exchange -> {
            if (exchange.getRequestURI().getPath().equals("/token")) {
                assertEquals("POST", exchange.getRequestMethod());
                assertEquals("application/json", exchange.getRequestHeaders().getFirst("Content-Type"));
                var data = JsonSerialization.mapper.readTree(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
                assertEquals("fixture", data.get("clientSecret").textValue());
                assertEquals("authorization_code", data.get("grantType").textValue());
                assertEquals("app", data.get("clientId").textValue());
                assertEquals("code", data.get("code").textValue());
                TestHttpServer.json(exchange, status.get(), "{\"accessToken\":\"ding-token\"}");
            } else {
                assertEquals("GET", exchange.getRequestMethod());
                assertEquals("ding-token", exchange.getRequestHeaders().getFirst("x-acs-dingtalk-access-token"));
                assertNull(exchange.getRequestHeaders().getFirst("Authorization"));
                TestHttpServer.json(exchange, 200, profile.get());
            }
        })) {
            var config = config("dingtalk", server);
            var provider = new DingTalkIdentityProvider(session(), config);
            assertEquals("union", provider.resolve("code", "callback").getId());
            config.getConfig().put("idClaim", "openId");
            assertEquals("open", provider.resolve("code", "callback").getId());
            profile.set("{\"unionId\":\"union\"}");
            assertThrows(IOException.class, () -> provider.resolve("code", "callback"));
            status.set(401);
            assertThrows(IOException.class, () -> provider.resolve("code", "callback"));
        }
    }

    @Test
    void wecomUsesTwoModesAndRejectsExternalUsersByDefault() throws Exception {
        var tokenCount = new AtomicInteger();
        var users = new AtomicInteger();
        var response = new AtomicReference<>("{\"errcode\":0,\"userid\":\"person\"}");
        var retryMode = new AtomicInteger(1);
        try (var server = new TestHttpServer(exchange -> {
            assertEquals("GET", exchange.getRequestMethod());
            var query = exchange.getRequestURI().getRawQuery();
            if (exchange.getRequestURI().getPath().equals("/token")) {
                assertEquals("corpid=app&corpsecret=fixture", query);
                int number = tokenCount.incrementAndGet();
                TestHttpServer.json(exchange, 200, "{\"errcode\":0,\"access_token\":\"token-" + number + "\",\"expires_in\":7200}");
            } else {
                users.incrementAndGet();
                assertEquals("access_token=token-" + tokenCount.get() + "&code=code", query);
                String body = switch (retryMode.getAndUpdate(mode -> mode == 1 ? 0 : mode)) {
                    case 1 -> "{\"errcode\":40014}";
                    case 2 -> "{\"errcode\":42001}";
                    default -> response.get();
                };
                TestHttpServer.json(exchange, 200, body);
            }
        })) {
            var config = config("wecom", server);
            config.getConfig().put("agentId", "1000002");
            var provider = new WeComIdentityProvider(session(), config, new WeComIdentityProvider.TokenCache(Clock.systemUTC()));
            var qr = provider.authorization("https://client.test/callback", "state");
            assertTrue(qr.getRawQuery().contains("login_type=CorpApp"));
            assertTrue(qr.getRawQuery().contains("agentid=1000002"));
            config.getConfig().put("mode", "oauth2");
            var oauth = provider.authorization("https://client.test/callback", "state");
            assertTrue(oauth.getRawQuery().contains("scope=snsapi_base"));
            assertEquals("wechat_redirect", oauth.getFragment());

            assertEquals("app:person", provider.resolve("code", "callback").getId());
            assertEquals(2, tokenCount.get());
            assertEquals("app:person", provider.resolve("code", "callback").getId());
            assertEquals(2, tokenCount.get());
            response.set("{\"errcode\":0,\"openid\":\"external\"}");
            assertThrows(IOException.class, () -> provider.resolve("code", "callback"));
            config.getConfig().put("allowExternal", "true");
            assertEquals("app:external:external", provider.resolve("code", "callback").getId());
            response.set("{\"errcode\":0,\"open_userid\":\"member\"}");
            assertEquals("app:open_userid:member", provider.resolve("code", "callback").getId());
            retryMode.set(2);
            int before = users.get();
            assertThrows(IOException.class, () -> provider.resolve("code", "callback"));
            assertEquals(before + 2, users.get());
            assertEquals(3, tokenCount.get());
        }
    }

    @Test
    void wecomRefreshesExactly120SecondsBeforeExpiryAndCoalescesConcurrentLoads() throws Exception {
        var clock = new TestState.Time();
        var cache = new WeComIdentityProvider.TokenCache(clock);
        var loads = new AtomicInteger();
        WeComIdentityProvider.Loader loader = () -> new WeComIdentityProvider.TokenResponse("token-" + loads.incrementAndGet(), 500);
        var first = cache.get("tenant-a", loader);
        clock.advance(379);
        assertSame(first, cache.get("tenant-a", loader));
        clock.advance(1);
        try (var threads = Executors.newFixedThreadPool(8)) {
            var tasks = IntStream.range(0, 30).<java.util.concurrent.Callable<WeComIdentityProvider.Token>>
                    mapToObj(i -> () -> cache.get("tenant-a", loader)).toList();
            for (var future : threads.invokeAll(tasks)) assertEquals("token-2", future.get().value());
        }
        assertEquals(2, loads.get());
        cache.invalidate("tenant-a", first);
        assertEquals("token-2", cache.get("tenant-a", loader).value());
        assertEquals("token-3", cache.get("tenant-b", loader).value());
    }

    @Test
    void factoriesForceEmailTrustOff() {
        for (var factory : new CnIdentityProviderFactory[]{
                new WeChatIdentityProvider.Factory(), new DingTalkIdentityProvider.Factory(), new WeComIdentityProvider.Factory()}) {
            var model = factory.createConfig();
            model.setTrustEmail(true);
            assertFalse(factory.create(session(), model).getConfig().isTrustEmail());
        }
    }

    private static OAuth2IdentityProviderConfig config(String alias, TestHttpServer server) {
        var config = new OAuth2IdentityProviderConfig();
        config.setAlias(alias);
        config.setEnabled(true);
        config.setConfig(new HashMap<>(Map.of("clientId", "app", "clientSecret", "fixture")));
        config.setTokenUrl(server.uri("/token").toString());
        config.setUserInfoUrl(server.uri("/user").toString());
        config.setAuthorizationUrl(server.uri("/auth").toString());
        return config;
    }

    private static KeycloakSession session() {
        VaultTranscriber vault = (VaultTranscriber) Proxy.newProxyInstance(
                VaultTranscriber.class.getClassLoader(), new Class<?>[]{VaultTranscriber.class},
                (proxy, method, args) -> new VaultStringSecret() {
                    @Override public Optional<String> get() { return Optional.empty(); }
                    @Override public void close() {}
                });
        return (KeycloakSession) Proxy.newProxyInstance(KeycloakSession.class.getClassLoader(),
                new Class<?>[]{KeycloakSession.class}, (proxy, method, args) -> {
                    if (method.getName().equals("vault")) return vault;
                    throw new UnsupportedOperationException(method.getName());
                });
    }
}
