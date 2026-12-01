import assert from "node:assert/strict";
import { createHash, createHmac, createPublicKey, randomBytes, verify } from "node:crypto";
import { readFileSync } from "node:fs";
import { createAdminRequest } from "./admin-client.mjs";
import { chromium } from "playwright";

const origin = process.env.E2E_ORIGIN;
const password = process.env.E2E_USER_PASSWORD;
const screenshotDir = process.env.E2E_SCREENSHOT_DIR;
const oidc = origin + "/realms/cn-example/protocol/openid-connect";
const ownPhone = origin + "/realms/cn-example/cn-own-phone";
const redirectUri = origin + "/app";
const fixtureHeaders = { "X-E2E-Fixture": process.env.E2E_FIXTURE };
const adminUrl = origin + "/admin/realms/cn-example";
const externalRequests = new Set();
const pass = (label) => console.log("PASS " + label);
function captchaAnswer(challengeId) {
  assert.match(challengeId, /^[0-9a-f]{32}$/);
  const digest = createHmac("sha256", process.env.KC_CN_TEST_CAPTCHA_HMAC_KEY).update("captcha:" + challengeId).digest();
  const alphabet = "23456789ACDEFHJKMNPRTUVWXY";
  return Array.from(digest.subarray(0, 5), byte => alphabet[byte % alphabet.length]).join("");
}

async function status(response, expected, label) {
  assert.equal(response.status, expected, label + " " + (response.status === expected ? "" : (await response.text()).slice(0, 550)));
  return response;
}

async function json(url, options) {
  return (await status(await fetch(url, options), 200, url)).json();
}

async function token(base, params) {
  const response = await fetch(base + "/token", { method: "POST", body: new URLSearchParams(params) });
  return (await status(response, 200, "OIDC token exchange")).json();
}

let firstGrant;
let firstGrantExpiresAt;
let adminGrantCount = 0;

async function issueAdminToken() {
  const result = await token(origin + "/realms/master/protocol/openid-connect", {
    client_id: "admin-cli", grant_type: "password", username: "admin", password: process.env.E2E_ADMIN_PASSWORD,
  });
  if (!firstGrant) {
    firstGrant = result;
    const claims = JSON.parse(Buffer.from(result.access_token.split(".")[1], "base64url"));
    firstGrantExpiresAt = claims.exp * 1000;
  }
  adminGrantCount++;
  return result;
}

const adminRequest = createAdminRequest(issueAdminToken);
const keys = await json(oidc + "/certs");

async function adminGet(path = "") {
  return (await status(await adminRequest(adminUrl + path), 200, path)).json();
}

async function adminWrite(method, path, payload, expected) {
  const options = { method, headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload) };
  return status(await adminRequest(adminUrl + path, options), expected, path);
}

async function realmSettings(update) {
  const realm = await adminGet();
  await adminWrite("PUT", "", { attributes: { ...realm.attributes, ...update } }, 204);
}

async function phoneUsers(phone) {
  return adminGet("/users?briefRepresentation=false&q=" + encodeURIComponent("phone_number:" + phone));
}

const browser = await chromium.launch({
  executablePath: process.env.E2E_BROWSER_EXECUTABLE || undefined,
  args: ["--disable-background-networking", "--no-default-browser-check"],
});

async function begin(options = {}) {
  const context = await browser.newContext({
    viewport: { width: 1440, height: 960 }, deviceScaleFactor: 2, locale: "zh-CN",
    colorScheme: "light", serviceWorkers: "block", ...options.browser,
  });
  await context.route("**/*", async route => {
    const url = route.request().url();
    if (new URL(url).origin !== origin) {
      externalRequests.add(url);
      await route.abort();
    } else {
      await route.continue();
    }
  });
  if (options.observePasskeys) await context.addInitScript(() => {
    const original = CredentialsContainer.prototype.get;
    CredentialsContainer.prototype.get = function (options) {
      if (options?.publicKey) window.passkeyRequest = { mediation: options.mediation, challenge: options.publicKey.challenge.byteLength };
      return original.call(this, options);
    };
  });
  const page = await context.newPage();
  page.setDefaultTimeout(12_000);
  const verifier = randomBytes(48).toString("base64url");
  const state = randomBytes(18).toString("base64url");
  const nonce = randomBytes(18).toString("base64url");
  const client = options.client || "cn-e2e";
  const query = new URLSearchParams({
    client_id: client, redirect_uri: redirectUri, response_type: "code", scope: "openid",
    state, nonce, code_challenge_method: "S256", ui_locales: "zh-CN",
    code_challenge: createHash("sha256").update(verifier).digest("base64url"),
  });
  const response = await page.goto(oidc + "/auth?" + query);
  if (response.status() >= 400) throw new Error("Login page returned HTTP " + response.status() + " " + await page.locator("body").innerText());
  return { context, page, verifier, state, nonce, client };
}

async function visible(page, selector) {
  await page.locator(selector).waitFor({ state: "visible" });
}

async function text(page, selector, expected) {
  const element = page.locator(selector);
  await element.waitFor();
  assert.match(await element.innerText(), expected);
}

async function capture(page, filename) {
  await page.screenshot({ path: screenshotDir + "/" + filename + ".png", fullPage: true });
}

async function accountLogin(page, username, passphrase = password) {
  await page.locator("#username").fill(username);
  await page.locator("#password").fill(passphrase);
  await page.locator("#kc-login").click();
}

async function switchOnce(page, label, expected, absent) {
  let navigationCount = 0;
  const count = request => {
    if (request.isNavigationRequest() && request.frame() === page.mainFrame()) navigationCount++;
  };
  page.on("request", count);
  try {
    await page.locator("#cn-methods").getByRole("button", { name: label }).click();
    await visible(page, expected);
    assert.equal(await page.locator(absent).count(), 0);
    assert.equal(await page.locator("#kc-select-credential-form").count(), 0);
    assert.equal(navigationCount, 1, "Tab submits the selected authentication execution directly");
  } finally {
    page.off("request", count);
  }
}

async function exchange(flow, wrongVerifier = false) {
  try {
    await flow.page.waitForURL(url => url.pathname === "/app" && url.searchParams.has("code"));
  } catch (error) {
    throw new Error("OIDC callback missing at " + new URL(flow.page.url()).pathname + ": "
      + (await flow.page.locator("body").innerText()).slice(0, 850), { cause: error });
  }
  const url = new URL(flow.page.url());
  assert.equal(url.searchParams.get("state"), flow.state);
  const params = {
    grant_type: "authorization_code", client_id: flow.client, redirect_uri: redirectUri,
    code: url.searchParams.get("code"), code_verifier: wrongVerifier ? "X".repeat(64) : flow.verifier,
  };
  if (wrongVerifier) {
    const response = await fetch(oidc + "/token", { method: "POST", body: new URLSearchParams(params) });
    await status(response, 400, "Incorrect PKCE verifier");
    assert.equal((await response.json()).error, "invalid_grant");
    return;
  }
  const tokens = await token(oidc, params);
  const [encodedHeader, encodedClaims, signature] = tokens.id_token.split(".");
  const header = JSON.parse(Buffer.from(encodedHeader, "base64url"));
  const claims = JSON.parse(Buffer.from(encodedClaims, "base64url"));
  assert.equal(header.alg, "RS256");
  const key = keys.keys.find(item => item.kid === header.kid);
  assert.ok(key);
  assert.ok(verify("RSA-SHA256", Buffer.from(encodedHeader + "." + encodedClaims),
    createPublicKey({ key, format: "jwk" }), Buffer.from(signature, "base64url")));
  assert.equal(claims.iss, origin + "/realms/cn-example");
  assert.ok([claims.aud].flat().includes(flow.client));
  assert.equal(claims.nonce, flow.nonce);
  assert.ok(claims.sub);
  return { ...tokens, claims };
}

async function answerCaptcha(page) {
  const image = page.locator("#cn-captcha-image");
  assert.ok(await image.evaluate(async img => { await img.decode(); return img.naturalWidth === 172 && img.naturalHeight === 56; }));
  await page.locator("#captcha").fill(captchaAnswer(await page.locator('input[name="challengeId"]').inputValue()));
}

async function smsPage(flow) {
  await switchOnce(flow.page, "短信验证码", "#cn-phone-login", "#kc-form-login");
}

async function sendSms(page, phone, solve = true) {
  await page.locator("#phone").fill(phone);
  if (solve) await answerCaptcha(page);
  await page.getByRole("button", { name: "获取验证码", exact: true }).click();
}

async function submitCode(page, code) {
  await page.locator("#otp").fill(code);
  await page.locator('#cn-phone-login button[value="login"]').click();
}

async function waitFor(read, ready, label) {
  const until = Date.now() + 8000;
  do {
    const value = await read();
    if (ready(value)) return value;
    await new Promise(resolve => setTimeout(resolve, 100));
  } while (Date.now() < until);
  throw new Error("Timed out waiting for " + label);
}

function sms(phone) {
  return waitFor(() => json(origin + "/mock/sms?phone=" + phone, { headers: fixtureHeaders }), Boolean, "fixture delivery");
}

function stats() {
  return json(origin + "/mock/stats", { headers: fixtureHeaders });
}

function variant(provider, value) {
  return json(origin + "/mock/control", {
    method: "POST", headers: { ...fixtureHeaders, "Content-Type": "application/json" },
    body: JSON.stringify({ provider, variant: value }),
  });
}

async function ownRequest(action, auth, payload) {
  const headers = { "Content-Type": "application/json" };
  if (auth) headers.Authorization = "Bearer " + auth;
  return fetch(ownPhone + "/" + action, { method: "POST", headers, body: JSON.stringify(payload) });
}

async function own(action, auth, payload, expected) {
  return status(await ownRequest(action, auth, payload), expected, "Own phone " + action);
}

async function ownProof(auth, phone) {
  const { challengeId } = await (await own("captcha", auth, { phone }, 200)).json();
  const { requestId } = await (await own("send", auth, { phone, challengeId, captcha: captchaAnswer(challengeId) }, 200)).json();
  return { phone, requestId, code: (await sms(phone)).code };
}

async function verifyConcurrentBindings() {
  const users = [];
  for (let i = 0; i < 6; i++) {
    const flow = await begin();
    await accountLogin(flow.page, "pool-" + i);
    users.push(await exchange(flow));
    await flow.context.close();
  }

  const proofs = await Promise.all(users.map((user, i) => ownProof(user.access_token, "1390000120" + i)));
  assert.equal((await stats()).poolDeliveries, 6);
  await Promise.all(users.map((user, i) => own("confirm", user.access_token, proofs[i], 204)));
  for (const [i, user] of users.entries()) {
    const { attributes } = await adminGet("/users/" + user.claims.sub);
    assert.deepEqual(attributes.phone_number, [proofs[i].phone]);
    assert.deepEqual(attributes.phone_number_verified, ["true"]);
    assert.match(attributes.cn_phone_rev[0], /^[0-9a-f]{32}$/);
  }
  pass("4-connection pool: 6 concurrent sends, 4 overlapping carrier receipts, 6 concurrent confirmations (204), all changes read back");

  const sharedPhone = "13900001300";
  await realmSettings({ cn_sms_send_cooldown_seconds: "1" });
  const first = await ownProof(users[0].access_token, sharedPhone);
  await new Promise(resolve => setTimeout(resolve, 2100)); // Allow the real per-number delivery throttle to expire.
  const second = await ownProof(users[1].access_token, sharedPhone);
  const results = await Promise.all([first, second].map((proof, i) => ownRequest("confirm", users[i].access_token, proof)));
  assert.deepEqual(results.map(r => r.status).sort(), [204, 409]);
  const winner = results.findIndex(r => r.status === 204);
  const owners = await phoneUsers(sharedPhone);
  assert.deepEqual(owners.map(user => user.id), [users[winner].claims.sub]);
  const loser = 1 - winner;
  assert.deepEqual((await adminGet("/users/" + users[loser].claims.sub)).attributes.phone_number, [proofs[loser].phone]);
  await realmSettings({ cn_sms_send_cooldown_seconds: "60" });
  pass("two different subjects with valid proofs for the same new number: 204/409, exactly one owner, losing phone unchanged");
}

async function brokerConfig(provider) {
  const feishu = JSON.parse(readFileSync(new URL("../../examples/idp/feishu-oauth2.json", import.meta.url), "utf8"));
  assert.equal(feishu.config.tokenUrl, "https://accounts.feishu.cn/oauth/v3/token");
  return {
    ...(provider === "feishu" ? feishu : { alias: provider, providerId: provider }),
    displayName: null,
    enabled: true, storeToken: false, trustEmail: false, firstBrokerLoginFlowAlias: "cn-e2e-first-broker",
    config: {
      ...(provider === "feishu" ? feishu.config : {}),
      authorizationUrl: origin + "/mock/" + provider + "/authorize",
      tokenUrl: "http://mock:9000/mock/" + provider + (provider === "feishu" ? new URL(feishu.config.tokenUrl).pathname : "/token"),
      userInfoUrl: "http://mock:9000/mock/" + provider + "/user",
      clientId: provider + "-app", clientSecret: process.env.E2E_IDP_SECRET, syncMode: "IMPORT",
      ...(provider === "wecom" ? { agentId: "1000002", mode: "web_qr" } : {}),
    },
  };
}

async function completeProfile(page, identity) {
  await page.waitForURL(url => url.pathname === "/app" || url.pathname.endsWith("/required-action"));
  if (new URL(page.url()).pathname === "/app") return;
  const form = page.locator("form").filter({ has: page.locator('input[name="email"]') });
  await form.locator('input[name="email"]').fill(identity + "@example.test");
  await form.locator('input[name="firstName"]').fill("测试");
  await form.locator('input[name="lastName"]').fill("用户");
  await form.locator('[type="submit"]').first().click();
}

async function verifyContrast(page) {
  const pairs = await page.evaluate(() => {
    const style = getComputedStyle(document.documentElement);
    const properties = [
      ["--foreground", "--background", 4.5], ["--muted-foreground", "--background", 4.5],
      ["--muted-foreground", "--muted", 4.5], ["--primary-foreground", "--primary", 4.5],
      ["--link", "--background", 4.5], ["--danger", "--danger-bg", 4.5],
      ["--success", "--success-bg", 4.5], ["--input-border", "--background", 3],
      ["--ring", "--background", 3],
    ];
    return properties.map(([fore, back, threshold]) => [fore, style.getPropertyValue(fore).trim(),
      style.getPropertyValue(back).trim(), threshold]);
  });
  const luminance = color => {
    assert.match(color, /^#(?:[0-9a-f]{3}|[0-9a-f]{6})$/i);
    const hex = color.length === 4 ? [...color.slice(1)].map(value => value.repeat(2)).join("") : color.slice(1);
    const rgb = [...Buffer.from(hex, "hex")].map(value => value / 255)
      .map(value => value <= 0.04045 ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4);
    return 0.2126 * rgb[0] + 0.7152 * rgb[1] + 0.0722 * rgb[2];
  };
  for (const [name, a, b, threshold] of pairs) {
    const [dark, light] = [luminance(a), luminance(b)].sort((x, y) => x - y);
    assert.ok((light + 0.05) / (dark + 0.05) >= threshold, name + " fails AA contrast");
  }
}

async function brokerLogin(provider, expectedId) {
  const flow = await begin();
  await flow.page.locator("#social-" + provider).click();
  if (!expectedId) {
    await visible(flow.page, '[role="alert"]');
    assert.notEqual(new URL(flow.page.url()).pathname, "/app");
    assert.equal(await flow.page.locator("#kc-form-login").count(), 0);
    await flow.context.close();
    return null;
  }
  await completeProfile(flow.page, provider);
  const tokens = await exchange(flow);
  const links = await adminGet("/users/" + tokens.claims.sub + "/federated-identity");
  assert.equal(links.find(item => item.identityProvider === provider)?.userId, expectedId);
  await flow.context.close();
  return tokens.claims.sub;
}

async function verifyProductionCaptcha() {
  let rejected = 0;
  for (let i = 0; i < 4; i++) {
    const flow = await begin({ client: "cn-e2e-captcha" });
    await answerCaptcha(flow.page);
    await Promise.all([
      flow.page.waitForNavigation({ waitUntil: "domcontentloaded" }),
      flow.page.getByRole("button", { name: "继续" }).click(),
    ]);
    if (await flow.page.locator("#cn-captcha-image").count()) {
      await text(flow.page, '[role="alert"]', /图形验证码错误/);
      rejected++;
    } else {
      assert.equal(await flow.page.locator("#kc-form-login").count(), 1,
        "Unexpected CAPTCHA response: " + (await flow.page.locator("body").innerText()).slice(0, 750));
    }
    await flow.context.close();
  }
  // Allow one chance collision between independent random strings. A deterministic provider would accept all four.
  assert.ok(rejected >= 3, "Unmodified production image used the sandbox answer generator");
  pass("unmounted production image with test key injected rejected " + rejected + "/4 fixture-derived CAPTCHA answers");
}

async function verifySandbox() {
  const [phoneExecution] = (await adminGet("/authentication/flows/cn-browser-forms/executions"))
    .filter(item => item.providerId === "cn-phone-otp");
  const protectedConfig = {
    alias: "e2e-protected-sms", config: {
      aliyunAccessKeySecret: process.env.E2E_ALIYUN_SECRET, accessKeySecret: randomBytes(32).toString("hex"),
      webhookSecret: process.env.E2E_WEBHOOK_SECRET, otpTtlSeconds: "300",
    },
  };
  const saved = await adminWrite("POST", "/authentication/executions/" + phoneExecution.id + "/config", protectedConfig, 201);
  const configId = new URL(saved.headers.get("location")).pathname.split("/").pop();
  const viewer = await token(oidc, { client_id: "admin-cli", grant_type: "password", username: "viewer", password });
  const [viewerUser] = await adminGet("/users?username=viewer&exact=true");
  const [management] = await adminGet("/clients?clientId=realm-management");
  const grants = await adminGet("/users/" + viewerUser.id + "/role-mappings/clients/" + management.id + "/composite");
  assert.deepEqual(grants.map(r => r.name), ["view-realm"]);
  const viewerHeaders = { Authorization: "Bearer " + viewer.access_token };
  await status(await fetch(adminUrl + "/users", { headers: viewerHeaders }), 403, "viewer cannot query users");
  for (const path of ["/authentication/config/" + configId,
    "/authentication/executions/" + phoneExecution.id + "/config/" + configId]) {
    const result = await json(adminUrl + path, { headers: viewerHeaders });
    assert.equal(result.config.otpTtlSeconds, "300");
    for (const key of ["aliyunAccessKeySecret", "accessKeySecret", "webhookSecret"]) {
      assert.ok(/^\*+$/.test(result.config[key]), key + " must be redacted");
    }
  }
  pass("view-realm only admin sees masks on both execution configuration endpoints");

  const desktop = await begin();
  const page = desktop.page;
  await visible(page, "#kc-form-login");
  const hero = await page.locator(".hero").boundingBox();
  const work = await page.locator(".work").boundingBox();
  assert.ok(hero.x < work.x && hero.y === work.y);
  assert.match(await page.locator("#brand-background").getAttribute("src"), /illustration\.svg$/);
  assert.equal(await page.locator(".social").count(), 0);
  assert.equal(await page.locator("#brand-background").evaluate(img => img.complete && img.naturalWidth > 0), true);
  assert.equal(await page.locator("#username").getAttribute("autocomplete"), "username");
  assert.equal(await page.locator("#webauth").count(), 0);
  await verifyContrast(page);
  await capture(page, "01-default-desktop");
  await accountLogin(page, "demo", "this-password-is-incorrect");
  await text(page, '[role="alert"]', /账号或密码错误/);
  await capture(page, "02-incorrect-password");
  await accountLogin(page, "demo");
  const demo = await exchange(desktop);
  await desktop.context.close();
  pass("default desktop, no fake IdPs, Chinese password error, password login, RS256 + PKCE");

  const badPkce = await begin();
  await accountLogin(badPkce.page, "demo");
  await exchange(badPkce, true);
  await badPkce.context.close();
  pass("incorrect PKCE code verifier rejected");

  await adminWrite("PUT", "", { webAuthnPolicyPasswordlessRpEntityName: "Sandbox", webAuthnPolicyPasswordlessPasskeysEnabled: true }, 204);
  assert.equal((await adminGet()).webAuthnPolicyPasswordlessPasskeysEnabled, true);
  const passkeys = await begin({ observePasskeys: true });
  assert.equal(await passkeys.page.locator("#username").getAttribute("autocomplete"), "username webauthn");
  assert.equal(await passkeys.page.locator("#webauth input[name=signature]").count(), 1);
  await visible(passkeys.page, "#authenticateWebAuthnButton");
  await passkeys.page.waitForFunction(() => window.passkeyRequest?.mediation === "conditional" && window.passkeyRequest.challenge > 0);
  await passkeys.context.close();
  await adminWrite("PUT", "", { webAuthnPolicyPasswordlessRpEntityName: "Sandbox", webAuthnPolicyPasswordlessPasskeysEnabled: false }, 204);
  pass("passkey policy off/on: normal autocomplete vs live conditional WebAuthn request and assertion form");

  await realmSettings({ cn_sms_max_sends_per_ip: "2", cn_sms_ip_window_seconds: "30" });
  const quota = await begin();
  await smsPage(quota);
  for (const number of ["13900001021", "13900001022"]) {
    await sendSms(quota.page, number);
    await text(quota.page, '[role="status"]', /如果该手机号符合登录条件/);
    await sms(number);
  }
  await sendSms(quota.page, "13900001023");
  await text(quota.page, '[role="alert"]', /发送过于频繁/);
  assert.equal((await stats()).aliyun, 2);
  await quota.context.close();
  await realmSettings({ cn_sms_max_sends_per_ip: "50", cn_sms_ip_window_seconds: "600" });
  pass("anonymous source quota shared across three different eligible numbers");

  const smsFlow = await begin();
  const smsTab = smsFlow.page;
  await smsPage(smsFlow);
  await switchOnce(smsTab, "密码登录", "#kc-form-login", "#cn-phone-login");
  await smsPage(smsFlow);
  await capture(smsTab, "03-sms-login");
  const previousChallenge = await smsTab.locator('input[name="challengeId"]').inputValue();
  const previousAnswer = captchaAnswer(previousChallenge);
  await smsTab.locator("#captcha").fill("ZZZZZ");
  await sendSms(smsTab, "13900001001", false);
  await text(smsTab, '[role="alert"]', /图形验证码错误/);
  await smsTab.locator('input[name="challengeId"]').evaluate((input, value) => { input.value = value; }, previousChallenge);
  await smsTab.locator("#captcha").fill(previousAnswer);
  await sendSms(smsTab, "13900001001", false);
  await text(smsTab, '[role="alert"]', /图形验证码错误/);
  const oldImage = await smsTab.locator("#cn-captcha-image").getAttribute("src");
  await smsTab.getByRole("button", { name: "换一张" }).click();
  assert.notEqual(await smsTab.locator("#cn-captcha-image").getAttribute("src"), oldImage);
  await sendSms(smsTab, "13900001001");
  await text(smsTab, '[role="status"]', /验证码已发送/);
  const delivered = await sms("13900001001");
  assert.equal(delivered.provider, "aliyun");
  await sendSms(smsTab, "13900001001");
  await text(smsTab, '[role="alert"]', /发送过于频繁/);
  assert.equal((await stats()).aliyun, 3);
  await submitCode(smsTab, delivered.code === "000000" ? "000001" : "000000");
  await text(smsTab, '[role="alert"]', /短信验证码错误/);
  await submitCode(smsTab, delivered.code);
  assert.equal((await exchange(smsFlow)).claims.sub, demo.claims.sub);
  await smsFlow.context.close();
  pass("one navigation per login tab, refreshed PNG, wrong CAPTCHA and replay denied, ACS3 verified, cooldown and SMS PKCE login");

  const locked = await begin();
  await smsPage(locked);
  await sendSms(locked.page, "13900001003");
  const lockedCode = (await sms("13900001003")).code;
  for (let i = 0; i < 5; i++) {
    await submitCode(locked.page, lockedCode === "000000" ? "000001" : "000000");
    await text(locked.page, '[role="alert"]', i === 4 ? /尝试次数已用完/ : /短信验证码错误/);
  }
  await submitCode(locked.page, lockedCode);
  await text(locked.page, '[role="alert"]', /尝试次数已用完/);
  const beforeSuppression = (await stats()).aliyun;
  for (const phone of ["13900001006", "13900001007", "13900001011", "13900001012"]) {
    await sendSms(locked.page, phone);
    await text(locked.page, '[role="status"]', /^如果该手机号符合登录条件，验证码已发送，请查收。$/);
    await sendSms(locked.page, phone);
    await text(locked.page, '[role="alert"]', /发送过于频繁/);
    await submitCode(locked.page, "000000");
    await text(locked.page, '[role="alert"]', /短信验证码错误/);
    assert.equal(await json(origin + "/mock/sms?phone=" + phone, { headers: fixtureHeaders }), null);
  }
  assert.equal((await stats()).aliyun, beforeSuppression);
  assert.equal((await phoneUsers("13900001007")).length, 0);
  await sendSms(locked.page, "13900001013");
  await text(locked.page, '[role="status"]', /^如果该手机号符合登录条件，验证码已发送，请查收。$/);
  await waitFor(stats, s => s.waitingDelivery === 1, "gateway blocked on test latch");
  const revoked = await sms("13900001013");
  await submitCode(locked.page, revoked.code);
  await text(locked.page, '[role="alert"]', /短信验证码错误/);
  await json(origin + "/mock/release-delivery", { headers: fixtureHeaders });
  const [beforeRevocation] = await phoneUsers("13900001013");
  await adminWrite("PUT", "/users/" + beforeRevocation.id,
    { attributes: { ...beforeRevocation.attributes, phone_number_verified: ["false"] } }, 204);
  await submitCode(locked.page, revoked.code);
  await text(locked.page, '[role="alert"]', /无法使用该手机号/);
  await locked.context.close();
  pass("OTP lockout; duplicate, missing, unverified and disabled phones show identical send/cooldown/wrong-code feedback, zero deliveries");
  pass("neutral response precedes slow gateway receipt, pending OTP cannot log in, revoking verification blocks the acknowledged OTP");

  const standalone = await begin({ client: "cn-e2e-captcha" });
  await visible(standalone.page, "#cn-captcha-image");
  await standalone.page.locator("#captcha").fill("ZZZZZ");
  await standalone.page.getByRole("button", { name: "继续" }).click();
  await text(standalone.page, '[role="alert"]', /图形验证码错误/);
  await answerCaptcha(standalone.page);
  await standalone.page.getByRole("button", { name: "继续" }).click();
  await visible(standalone.page, "#kc-form-login");
  await accountLogin(standalone.page, "demo");
  assert.equal((await exchange(standalone)).claims.sub, demo.claims.sub);
  await standalone.context.close();
  pass("standalone CAPTCHA execution rejects bad answers and gates password login");

  await realmSettings({ cn_sms_provider: "webhook", cn_sms_endpoint: "http://mock:9000/mock/webhook", cn_sms_allow_registration: "true" });
  const register = await begin();
  await smsPage(register);
  await sendSms(register.page, "13900001008");
  const registrationCode = await sms("13900001008");
  assert.equal(registrationCode.provider, "webhook");
  await submitCode(register.page, registrationCode.code);
  await text(register.page, '[role="alert"]', /请勾选确认/);
  assert.equal((await phoneUsers("13900001008")).length, 0);
  await register.page.locator('[name="confirmRegistration"]').check();
  await submitCode(register.page, registrationCode.code);
  await completeProfile(register.page, "sms-registered");
  const created = await exchange(register);
  const registered = await phoneUsers("13900001008");
  assert.equal(registered.length, 1);
  assert.equal(registered[0].id, created.claims.sub);
  assert.deepEqual(registered[0].attributes.phone_number_verified, ["true"]);
  await register.context.close();
  pass("Webhook HMAC verified and explicit confirmation creates exactly one verified user");

  const firstLogin = await begin();
  await accountLogin(firstLogin.page, "first-login");
  await visible(firstLogin.page, "#password-new");
  await capture(firstLogin.page, "04-forced-password-update");
  const newPassword = password + "-updated";
  await firstLogin.page.locator("#password-new").fill(newPassword);
  await firstLogin.page.locator("#password-confirm").fill(newPassword);
  await firstLogin.page.locator("#kc-passwd-update-form button[name=login]").click();
  const updated = await exchange(firstLogin);
  assert.equal(updated.claims.preferred_username, "first-login");
  await firstLogin.context.close();
  await adminWrite("PUT", "/users/" + updated.claims.sub, { requiredActions: ["UPDATE_PASSWORD"] }, 204);
  const forceAgain = await begin();
  await accountLogin(forceAgain.page, "first-login", newPassword);
  const logout = forceAgain.page.locator('[name="logout-sessions"]');
  await logout.check();
  await forceAgain.page.locator("#password-new").fill(newPassword + "-2");
  await forceAgain.page.locator("#password-confirm").fill(newPassword + "-2");
  await forceAgain.page.locator("#kc-passwd-update-form button[name=login]").click();
  const retained = await exchange(forceAgain);
  assert.notEqual(retained.session_state, updated.session_state);
  const invalidated = await fetch(oidc + "/token", { method: "POST", body: new URLSearchParams({
    client_id: "cn-e2e", grant_type: "refresh_token", refresh_token: updated.refresh_token,
  }) });
  assert.equal((await (await status(invalidated, 400, "other session refresh")).json()).error, "invalid_grant");
  await token(oidc, { client_id: "cn-e2e", grant_type: "refresh_token", refresh_token: retained.refresh_token });
  await forceAgain.context.close();
  pass("forced password change revokes the other session's refresh token and preserves the current session");
  pass("first-login required password update completes");

  const reset = await begin();
  await reset.page.getByRole("link", { name: /忘记密码/ }).click();
  await visible(reset.page, "#kc-reset-password-form");
  await reset.context.close();

  const mobile = await begin({ browser: { viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true, colorScheme: "dark" } });
  const mobileHero = await mobile.page.locator(".hero").boundingBox();
  const mobileWork = await mobile.page.locator(".work").boundingBox();
  assert.ok(mobileHero.y < mobileWork.y && mobileHero.width === mobileWork.width);
  assert.equal(await mobile.page.evaluate(() => document.documentElement.scrollWidth), 390);
  await verifyContrast(mobile.page);
  await capture(mobile.page, "05-mobile-dark");
  await mobile.context.close();
  pass("password reset template, mobile dark mode and WCAG AA contrast tokens in both schemes");

  await realmSettings({
    cn_branding_name: "示例产品",
    cn_branding_subtitle: "<span>自定义品牌文案</span>",
    cn_branding_system_name: "示例身份中心",
    cn_branding_logo_url: "//untrusted.invalid/logo.svg",
    cn_branding_background_url: "/mock/brand.svg",
  });
  const brand = await json(origin + "/realms/cn-example/cn-branding/config");
  assert.equal(brand.logoUrl, undefined);
  await realmSettings({ cn_branding_logo_url: "/mock/brand.svg?v=logo" });
  const branding = await begin();
  await branding.page.waitForFunction(() => document.querySelector("#brand-name")?.textContent === "示例产品");
  await branding.page.locator(".has-background").waitFor();
  await visible(branding.page, "#brand-mark img");
  assert.equal(await branding.page.locator("#brand-subtitle").innerText(), brand.subtitle);
  assert.equal(await branding.page.locator("#brand-subtitle span").count(), 0);
  assert.equal(await branding.page.locator("#brand-system").innerText(), "示例身份中心");
  await realmSettings({ cn_branding_subtitle: "一个账号，访问你的应用与服务" });
  await branding.page.reload();
  await text(branding.page, "#brand-subtitle", /一个账号，访问你的应用与服务/);
  await branding.page.locator(".has-background").waitFor();
  await capture(branding.page, "06-dynamic-brand");
  await realmSettings(Object.fromEntries(Object.keys((await adminGet()).attributes)
    .filter(name => name.startsWith("cn_branding_")).map(name => [name, ""])));
  await branding.context.close();
  pass("white-label text and artwork switch, markup escaped, scheme-relative URL rejected");

  const second = await begin();
  await accountLogin(second.page, "second");
  const other = await exchange(second);
  await second.context.close();
  for (const [client, expected] of [["cn-e2e-no-aud", 401], ["cn-e2e-forbidden", 403]]) {
    const foreign = await begin({ client });
    await accountLogin(foreign.page, "demo");
    const tokens = await exchange(foreign);
    await own("captcha", tokens.access_token, { phone: "13900001009" }, expected);
    await foreign.context.close();
  }
  const occupied = { phone: "13900001002" };
  const occupiedChallenge = await (await own("captcha", demo.access_token, occupied, 200)).json();
  const target = { phone: "13900001009" };
  await own("captcha", null, target, 401);
  await own("captcha", demo.id_token, target, 401);
  const challenge = await (await own("captcha", demo.access_token, target, 200)).json();

  const submittedOccupied = {
    ...occupied, challengeId: occupiedChallenge.challengeId,
    captcha: captchaAnswer(occupiedChallenge.challengeId),
  };
  await own("send", demo.access_token, submittedOccupied, 409);
  const answer = captchaAnswer(challenge.challengeId);
  const proof = { ...target, challengeId: challenge.challengeId, captcha: answer };
  await own("send", other.access_token, proof, 403);
  const send = await (await own("send", demo.access_token, proof, 200)).json();
  await own("send", demo.access_token, proof, 403);
  const selfSms = await sms(target.phone);
  assert.equal(selfSms.scene, "own-phone");
  const confirmation = { ...target, requestId: send.requestId, code: selfSms.code };
  await own("confirm", other.access_token, confirmation, 403);
  await own("confirm", demo.access_token, { ...confirmation, phone: "13900001010" }, 403);
  await own("confirm", demo.access_token, confirmation, 204);
  await own("confirm", demo.access_token, confirmation, 403);
  const changed = await adminGet("/users/" + demo.claims.sub);
  assert.deepEqual(changed.attributes.phone_number, [target.phone]);
  assert.deepEqual(changed.attributes.phone_number_verified, ["true"]);
  assert.deepEqual((await adminGet("/users/" + other.claims.sub)).attributes.phone_number, ["13900001002"]);
  const beforeSelfChange = (await adminGet("/users/" + other.claims.sub)).attributes.cn_phone_rev || [];
  const concurrent = [];
  for (const phone of ["13900001031", "13900001032", "13900001033"]) concurrent.push(await ownProof(other.access_token, phone));
  const pair = await Promise.all(concurrent.slice(0, 2).map(proof => ownRequest("confirm", other.access_token, proof)));
  assert.deepEqual(pair.map(r => r.status).sort(), [204, 409]);
  const winner = concurrent[pair.findIndex(r => r.status === 204)].phone;
  assert.deepEqual((await adminGet("/users/" + other.claims.sub)).attributes.phone_number, [winner]);
  // Restore the original value with a fresh proof. An older proof for this value must still be stale.
  const firstRevision = (await adminGet("/users/" + other.claims.sub)).attributes.cn_phone_rev;
  assert.match(firstRevision[0], /^[0-9a-f]{32}$/);
  assert.notDeepEqual(firstRevision, beforeSelfChange);
  const restored = await ownProof(other.access_token, "13900001002");
  await own("confirm", other.access_token, restored, 204);
  const restoredAttrs = (await adminGet("/users/" + other.claims.sub)).attributes;
  assert.match(restoredAttrs.cn_phone_rev[0], /^[0-9a-f]{32}$/);
  assert.notDeepEqual(restoredAttrs.cn_phone_rev, firstRevision);
  await own("confirm", other.access_token, concurrent[2], 409);
  assert.deepEqual((await adminGet("/users/" + other.claims.sub)).attributes.phone_number, ["13900001002"]);
  pass("concurrent confirmations for same original number return 204/409, winner persists and pre-change proof is rejected after restoring original number");
  const otherPath = "/users/" + other.claims.sub;
  const originalAttrs = (await adminGet(otherPath)).attributes;
  const thirdPhone = "13900001042";
  // Hold the real SMS receipt while an admin PUT attempts to change the same user's phone.
  const [adminProof] = await Promise.all([
    ownProof(other.access_token, "13900001041"),
    (async () => {
      await sms("13900001041");
      try {
        const update = { attributes: { phone_number: [thirdPhone], phone_number_verified: ["true"] } };
        await status(await fetch(adminUrl + otherPath, {
          method: "PUT", headers: { ...viewerHeaders, "Content-Type": "application/json" }, body: JSON.stringify(update),
        }), 403, "view-realm cannot change phone during send");
        await adminWrite("PUT", otherPath, update, 204);
        assert.deepEqual((await adminGet(otherPath)).attributes.phone_number, [thirdPhone]);
      } finally {
        await json(origin + "/mock/release-delivery", { method: "POST", headers: fixtureHeaders });
      }
    })(),
  ]);
  await own("confirm", other.access_token, adminProof, 409);
  const adminChanged = (await adminGet(otherPath)).attributes;
  assert.deepEqual(adminChanged.phone_number, [thirdPhone]);
  assert.deepEqual(adminChanged.cn_phone_rev, originalAttrs.cn_phone_rev);
  pass("admin phone update succeeds while SMS receipt is pending; old proof returns 409 and changed number persists");
  const afterAdmin = await ownProof(other.access_token, "13900001043");
  await adminWrite("PUT", otherPath, { firstName: "Renamed" }, 204);
  assert.deepEqual((await adminGet(otherPath)).attributes.cn_phone_rev, adminChanged.cn_phone_rev);
  await own("confirm", other.access_token, afterAdmin, 204);
  assert.deepEqual((await adminGet(otherPath)).attributes.phone_number, [afterAdmin.phone]);
  pass("unrelated admin rename preserves fresh proof (204)");
  pass("own-phone validates Bearer JWT, audience and client, rejects cross-user/replay, then persists verified number");
  await verifyConcurrentBindings();
  const rollbackLogin = await begin();
  await accountLogin(rollbackLogin.page, "unverified");
  const rollbackUser = await exchange(rollbackLogin);
  await rollbackLogin.context.close();
  const rollbackProof = await ownProof(rollbackUser.access_token, "13900001301");
  const refused = await ownRequest("confirm", rollbackUser.access_token, rollbackProof);
  // Keycloak maps Hibernate constraint violations to conflict; the suite separately verifies the exact PG error.
  assert.ok(refused.status === 409 || refused.status >= 500, "Unexpected rollback response " + refused.status);
  const persisted = (await adminGet("/users/" + rollbackUser.claims.sub)).attributes;
  assert.deepEqual(persisted.phone_number, ["13900001011"]);
  assert.deepEqual(persisted.phone_number_verified, ["false"]);
  assert.equal(persisted.cn_phone_rev, undefined);
  pass("revision write rejected (HTTP " + refused.status + "): original phone and verification flag preserved, no revision persisted");

  for (const provider of ["wechat", "dingtalk", "wecom", "feishu"]) {
    await adminWrite("POST", "/identity-provider/instances", await brokerConfig(provider), 201);
  }
  const identities = await begin();
  const names = { wechat: "微信", dingtalk: "钉钉", wecom: "企业微信", feishu: "飞书" };
  for (const [provider, name] of Object.entries(names)) {
    assert.equal((await identities.page.locator("#social-" + provider).innerText()).trim(), name);
  }
  await capture(identities.page, "07-identity-providers");
  await smsPage(identities);
  assert.equal(await identities.page.locator(".social li").count(), 4);
  await identities.context.close();

  const custom = await adminGet("/identity-provider/instances/wechat");
  await adminWrite("PUT", "/identity-provider/instances/wechat", { ...custom, displayName: "伙伴微信" }, 204);
  const labelled = await begin();
  assert.equal((await labelled.page.locator("#social-wechat").innerText()).trim(), "伙伴微信");
  await labelled.context.close();
  pass("Chinese default names for four IdPs and administrator display name override");

  await variant("wechat", "missing-union");
  await brokerLogin("wechat", null);
  const wechat = await brokerLogin("wechat", "wechat-union-e2e");
  await variant("wechat", "same-union");
  assert.equal(await brokerLogin("wechat", "wechat-union-e2e"), wechat);
  pass("WeChat GET exchange, missing unionid denied and different openid maps to same unionid account");
  await brokerLogin("dingtalk", "ding-union-e2e");
  pass("DingTalk JSON token exchange, x-acs-dingtalk-access-token and unionId binding");
  const wecom = await brokerLogin("wecom", "wecom-app:member-e2e");
  assert.equal(await brokerLogin("wecom", "wecom-app:member-e2e"), wecom);
  assert.equal((await stats()).wecomToken, 1);
  await variant("wecom", "refresh");
  assert.equal(await brokerLogin("wecom", "wecom-app:member-e2e"), wecom);
  assert.equal((await stats()).wecomToken, 2);
  await variant("wecom", "external");
  await brokerLogin("wecom", null);
  pass("WeCom member binding, application token cache, refresh retry and external account denied");
  await brokerLogin("feishu", "feishu-open-e2e");
  pass("Feishu native Keycloak oauth2 with data.open_id linked and RS256 ID token issued");
  const feishu = await adminGet("/identity-provider/instances/feishu");
  await adminWrite("PUT", "/identity-provider/instances/feishu", { ...feishu, firstBrokerLoginFlowAlias: "cn-e2e-link" }, 204);
  await variant("feishu", "existing-email");
  const link = await begin();
  await link.page.locator("#social-feishu").click();
  await link.page.locator("#linkAccount").click();
  await link.page.getByRole("link", { name: /忘记密码/ }).click();
  const resetForm = link.page.locator("#kc-reset-password-form");
  const resetUser = resetForm.locator('input[name="username"]');
  assert.equal(await resetUser.getAttribute("type"), "hidden");
  assert.equal(await resetUser.inputValue(), "demo");
  await resetForm.getByRole("button").click();
  await waitFor(stats, s => s.resetEmail === 1, "SMTP delivery for existing linked identity");
  assert.equal(await resetForm.count(), 0);
  await link.context.close();
  pass("first broker link to an existing account submits prefilled username and sends reset email to its fixture mailbox");

  const pending = await ownProof(demo.access_token, "13900001034");
  const unused = await (await own("captcha", demo.access_token, { phone: "13900001035" }, 200)).json();
  const beforeDisable = (await stats()).webhook;
  await adminWrite("PUT", "", { enabled: false }, 204);
  try {
    await own("captcha", demo.access_token, { phone: "13900001035" }, 403);
    await own("send", demo.access_token, { phone: "13900001035", challengeId: unused.challengeId, captcha: captchaAnswer(unused.challengeId) }, 403);
    await own("confirm", demo.access_token, pending, 403);
    await status(await fetch(origin + "/realms/cn-example/cn-branding/config"), 403, "disabled realm branding");
    assert.equal((await stats()).webhook, beforeDisable);
  } finally {
    await adminWrite("PUT", "", { enabled: true }, 204);
  }
  assert.deepEqual((await adminGet("/users/" + demo.claims.sub)).attributes.phone_number, [target.phone]);
  pass("disabled realm rejects all three own-phone endpoints and branding, no delivery or user update");

  assert.equal(externalRequests.size, 0, Array.from(externalRequests).join(", "));
  pass("browser requested zero external resources");

  const masterRealm = await (await status(await adminRequest(origin + "/admin/realms/master"), 200, "master realm")).json();
  assert.equal(masterRealm.accessTokenLifespan, 60);
  // expires_in is the remaining lifetime at response serialization, which can be 59 at a second boundary.
  assert.ok(firstGrant.expires_in > 0 && firstGrant.expires_in <= masterRealm.accessTokenLifespan);
  await new Promise(resolve => setTimeout(resolve, Math.max(0, firstGrantExpiresAt + 1500 - Date.now())));
  await adminGet();
  assert.ok(adminGrantCount >= 2, "Expected proactive renewal across the first token lifetime");
  // Model a stale client cache using a genuinely expired token; exercise the same retry code against Keycloak.
  let attempts = 0;
  const observed = [];
  const staleRequest = createAdminRequest(() => ++attempts === 1 ? Promise.resolve(firstGrant) : issueAdminToken(),
    async (url, options) => {
      const response = await fetch(url, options);
      observed.push(response.status);
      return response;
    });
  await status(await staleRequest(adminUrl), 200, "admin 401 recovery");
  assert.equal(attempts, 2);
  assert.deepEqual(observed, [401, 200]);
  pass("master token lifetime 60s elapsed: proactive renewal succeeded; real expired bearer 401 retried once to 200");
}

try {
  if (process.argv[2] === "--production-captcha") await verifyProductionCaptcha();
  else await verifySandbox();
} finally {
  await browser.close();
}
