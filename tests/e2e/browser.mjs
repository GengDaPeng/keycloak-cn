import assert from "node:assert/strict";
import { createHash, createHmac, createPublicKey, randomBytes, verify } from "node:crypto";
import { createServer as createHttpsServer } from "node:https";
import { readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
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
  const context = options.existingContext || await browser.newContext({
    viewport: { width: 1440, height: 960 }, deviceScaleFactor: 2, locale: "zh-CN",
    colorScheme: "light", serviceWorkers: "block", ...options.browser,
  });
  if (!options.existingContext) {
    await context.route("**/*", async route => {
      const url = route.request().url();
      if (new URL(url).origin !== origin && url !== options.brandImage) {
        externalRequests.add(url);
        await route.abort();
      } else {
        await route.continue();
      }
    });
  }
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
    client_id: client, redirect_uri: redirectUri, response_type: "code", scope: options.scope || "openid",
    state, nonce, code_challenge_method: "S256", ui_locales: options.locale || "zh-CN",
    code_challenge: createHash("sha256").update(verifier).digest("base64url"),
  });
  if (options.action) query.set("kc_action", options.action);
  const response = await page.goto(oidc + "/auth?" + query);
  if (response.status() >= 400) throw new Error("Login page returned HTTP " + response.status() + " " + await page.locator("body").innerText());
  await visible(page, "#kc-page-title");
  assert.deepEqual(await page.evaluate(() => [window.kcContext.themeName, window.kcContext.themeVersion, window.kcContext.keycloakifyVersion]),
    ["keycloak-cn", process.env.E2E_THEME_VERSION, process.env.E2E_KEYCLOAKIFY_VERSION]);
  return { context, page, verifier, state, nonce, client, clientSecret: options.clientSecret };
}

async function visible(page, selector) {
  await page.locator(selector).waitFor({ state: "visible" });
}

async function text(page, selector, expected) {
  const element = page.locator(selector).filter({ hasText: expected });
  await element.waitFor();
  assert.match(await element.innerText(), expected);
}

async function fieldError(page, name, expected) {
  const field = '[data-slot="field"][data-invalid="true"]';
  const error = '#input-error-' + name;
  await text(page, field + ' > [data-slot="field-error"]' + error, expected);
  const control = page.locator(field).filter({ has: page.locator(error) }).locator("#" + name);
  assert.equal(await control.getAttribute("aria-invalid"), "true");
  assert.equal(await control.getAttribute("aria-describedby"), error.slice(1));
  const inputBox = await control.boundingBox();
  assert.ok((await page.locator(error).boundingBox()).y >= inputBox.y + inputBox.height);
  assert.equal(await page.locator('[data-slot="alert"]:visible').count(), 0);
}

async function fieldCleared(page, name) {
  const control = page.locator("#" + name);
  assert.equal(await control.getAttribute("aria-invalid"), "false");
  assert.equal(await control.getAttribute("aria-describedby"), null);
  assert.equal(await control.evaluate(el => el.closest('[data-slot="field"]').hasAttribute("data-invalid")), false);
  assert.equal(await page.locator("#input-error-" + name).count(), 0);
}

// axe leaves text over artwork for manual review. Sample the actual rendered backdrop
// beneath each brand text range, with only the lettering temporarily transparent.
async function brandContrast(page) {
  const hero = page.locator(".hero");
  const pixels = await hero.screenshot({
    scale: "css", style: "#brand-system, #brand-name, #brand-subtitle { color: transparent !important }",
  });
  return hero.evaluate(async (element, data) => {
    const image = new Image();
    image.src = "data:image/png;base64," + data;
    await image.decode();
    const canvas = document.createElement("canvas");
    canvas.width = image.width;
    canvas.height = image.height;
    const context = canvas.getContext("2d");
    context.drawImage(image, 0, 0);
    const rgba = context.getImageData(0, 0, image.width, image.height).data;
    const bounds = element.getBoundingClientRect();
    const linear = value => (value /= 255) <= 0.04045 ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4;
    const luminance = (r, g, b) => 0.2126 * linear(r) + 0.7152 * linear(g) + 0.0722 * linear(b);
    return ["brand-system", "brand-name", "brand-subtitle"].map(id => {
      const label = document.getElementById(id);
      const range = document.createRange();
      range.selectNodeContents(label);
      const style = getComputedStyle(label);
      context.fillStyle = style.color;
      context.fillRect(0, 0, 1, 1);
      const foreground = luminance(...context.getImageData(0, 0, 1, 1).data);
      let ratio = Infinity;
      for (const rect of range.getClientRects()) {
        for (let y = Math.max(0, Math.floor(rect.top - bounds.top)); y < Math.min(image.height, rect.bottom - bounds.top); y++) {
          for (let x = Math.max(0, Math.floor(rect.left - bounds.left)); x < Math.min(image.width, rect.right - bounds.left); x++) {
            const offset = 4 * (y * image.width + x);
            const back = luminance(rgba[offset], rgba[offset + 1], rgba[offset + 2]);
            ratio = Math.min(ratio, (Math.max(back, foreground) + 0.05) / (Math.min(back, foreground) + 0.05));
          }
        }
      }
      const large = parseFloat(style.fontSize) >= 24 || (parseFloat(style.fontSize) >= 18.67 && Number(style.fontWeight) >= 700);
      return { id, ratio, threshold: large ? 3 : 4.5 };
    });
  }, pixels.toString("base64"));
}

const axePath = createRequire(import.meta.url).resolve("axe-core/axe.min.js");
async function checkPageContrast(page, filename, fullAudit = false) {
  await page.addScriptTag({ path: axePath });
  const result = await page.evaluate(async fullAudit => {
    // Measure the rendered scheme after shadcn's color transitions have settled.
    await document.fonts.ready;
    await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
    await Promise.allSettled(document.getAnimations()
      .filter(animation => animation instanceof CSSTransition)
      .map(animation => animation.finished));
    const { violations, passes, incomplete } = await window.axe.run(document, fullAudit ? {} : { runOnly: ["color-contrast"] });
    return {
      failures: violations.flatMap(rule => rule.nodes.map(node => [node.target, node.failureSummary])),
      checked: passes.filter(rule => rule.id === "color-contrast").flatMap(rule => rule.nodes).length,
      manual: incomplete.filter(rule => rule.id === "color-contrast").flatMap(rule => rule.nodes).length,
    };
  }, fullAudit);
  assert.deepEqual(result.failures, [], filename + " axe violations: " + JSON.stringify(result.failures));
  assert.ok(result.checked > 0, filename + " has no measurable text");
  const brand = await brandContrast(page);
  for (const { id, ratio, threshold } of brand) {
    assert.ok(Number.isFinite(ratio) && ratio >= threshold, filename + " " + id + " contrast " + ratio + " < " + threshold);
  }
  pass(filename + (fullAudit ? ": full axe audit passed; " : ": ") + "axe contrast " + result.checked + " measured, " + result.manual
    + " indeterminate; artwork background sampled " + brand.map(item => item.id + "=" + item.ratio.toFixed(2)).join(", "));
}

async function capture(page, filename, fullAudit = false) {
  await checkPageContrast(page, filename, fullAudit);
  await page.screenshot({ path: screenshotDir + "/" + filename + ".png", fullPage: true });
}

async function accountLogin(page, username, passphrase = password) {
  await page.locator("#username").fill(username);
  await page.locator("#password").fill(passphrase);
  await page.locator("#kc-login").click();
}

async function switchOnce(page, label, expected, absent, registrationButton) {
  await page.waitForLoadState("networkidle");
  let navigations = 0;
  const requests = [];
  const onRequest = request => requests.push(request.resourceType());
  const onNavigate = frame => { if (frame === page.mainFrame()) navigations++; };
  const tabs = page.getByRole("tablist");
  const position = await tabs.boundingBox();
  const heading = page.locator("#kc-page-title");
  const subtitle = page.locator("header p");
  const titleY = (await heading.boundingBox()).y;
  const subtitleBefore = await subtitle.boundingBox();
  page.on("framenavigated", onNavigate);
  page.on("request", onRequest);
  try {
    const tab = tabs.getByRole("tab", { name: label });
    await (registrationButton ?? tab).click();
    await visible(page, expected);
    await page.evaluate(() => new Promise(done => requestAnimationFrame(() => requestAnimationFrame(done))));
    assert.equal(await tab.getAttribute("aria-selected"), "true");
    assert.equal(await page.locator(absent).isVisible(), false);
    assert.equal(await page.locator(absent).evaluate(el => getComputedStyle(el.closest('[role="tabpanel"]')).display), "none");
    assert.equal((await heading.boundingBox()).y, titleY, "title moved on tab switch");
    const subtitleAfter = await subtitle.boundingBox();
    assert.equal(subtitleAfter.y, subtitleBefore.y, "subtitle moved on tab switch");
    assert.deepEqual(await tabs.boundingBox(), { ...position, y: position.y + subtitleAfter.height - subtitleBefore.height },
      "tab position must follow the subtitle's natural line count");
    if (registrationButton) assert.equal(await page.locator("#phone").evaluate(el => el === document.activeElement), true);
    assert.equal(navigations, 0, "main-frame navigations on tab switch");
    assert.deepEqual(requests, [], "network requests on tab switch");
  } finally {
    page.off("framenavigated", onNavigate);
    page.off("request", onRequest);
  }
}

async function verifySlider(flow, smsLabel = "短信验证码") {
  const { page } = flow;
  const slider = page.locator('[role="tablist"] > [aria-hidden="true"]');
  const start = await slider.boundingBox();
  assert.ok(start && start.width > 0);
  await slider.evaluate(el => {
    window.sliderSamples = [];
    const sample = () => window.sliderSamples.push(el.getBoundingClientRect().x);
    el.addEventListener("transitionrun", () => {
      const record = () => {
        sample();
        if (el.getAnimations().some(a => a.playState === "running")) requestAnimationFrame(record);
      };
      requestAnimationFrame(record);
    }, { once: true });
  });
  await switchOnce(page, smsLabel, "#cn-phone-login", "#kc-form-login");
  await slider.evaluate(el => Promise.all(el.getAnimations().map(a => a.finished)));
  const end = await slider.boundingBox();
  assert.equal(end.x - start.x, start.width);
  assert.ok(await page.evaluate(([a, b]) => window.sliderSamples.some(x => x > a && x < b), [start.x, end.x]));
  await page.emulateMedia({ reducedMotion: "reduce" });
  assert.equal(await slider.evaluate(el => getComputedStyle(el).transitionProperty), "none");
  await page.emulateMedia({ reducedMotion: "no-preference" });
  pass("slider traversed " + start.width + "px with intermediate frames; reduced motion removes the transition");
}

async function partialAction(page, button, intent) {
  const before = await page.evaluate(() => {
    window.partialImage = document.querySelector("#cn-captcha-image");
    return {
      image: window.partialImage.src, id: document.querySelector('[name="challengeId"]').value,
      action: window.partialImage.closest("form").action,
    };
  });
  let navigations = 0;
  const onNavigation = frame => { if (frame === page.mainFrame()) navigations++; };
  page.on("framenavigated", onNavigation);
  try {
    const [response] = await Promise.all([page.waitForResponse(r => r.url() === before.action && r.request().method() === "POST"), button.click()]);
    const request = response.request();
    assert.equal(request.resourceType(), "fetch");
    assert.equal(request.headers()["x-requested-with"], "fetch");
    assert.equal(request.headers().accept, "application/json");
    assert.equal(new URLSearchParams(request.postData()).get("intent"), intent);
    assert.equal(response.status(), 200);
    assert.match(response.headers()["content-type"], /^application\/json/i);
    assert.match(response.headers()["cache-control"], /no-store/);
    const data = await response.json();
    assert.deepEqual(Object.keys(data).sort(), ["captchaImage", "challengeId", "cooldownSeconds", "field", "messageKey", "phone", "status"]);
    assert.equal(data.field, ({ cnPhoneInvalid: "phone", cnCaptchaInvalid: "captcha" })[data.messageKey] ?? null);
    assert.notEqual(data.challengeId, before.id);
    assert.ok(data.captchaImage.startsWith("data:image/png;base64,") && data.captchaImage !== before.image);
    await page.waitForFunction(id => document.querySelector('[name="challengeId"]')?.value === id, data.challengeId);
    assert.equal(await page.evaluate(() => window.partialImage === document.querySelector("#cn-captcha-image")), true, "lost document or image node");
    assert.ok(await page.locator("#cn-captcha-image").getAttribute("src") === data.captchaImage);
    assert.equal(await page.locator("#captcha").inputValue(), "");
    assert.equal(navigations, 0, "main-frame navigations on " + intent);
    return data;
  } finally {
    page.off("framenavigated", onNavigation);
  }
}

function refresh(page, image = false) {
  return partialAction(page, image ? page.locator("#cn-captcha-image") : page.getByRole("button", { name: "换一张", exact: true }), "refresh");
}

async function verifyBusyRefresh(page) {
  const action = await page.locator("#cn-phone-login").evaluate(form => form.action);
  const matches = url => url.href === action;
  let release;
  const gate = new Promise(resolve => { release = resolve; });
  let requests = 0;
  await page.route(matches, async route => {
    requests++;
    await gate;
    await route.continue();
  });
  const refreshImage = refresh(page, true);
  try {
    await page.waitForFunction(() => {
      const controls = document.querySelectorAll('#cn-phone-login button[value="refresh"], #cn-phone-login button[value="send"]');
      return controls.length === 3 && [...controls].every(button => button.disabled);
    });
    await page.locator('#cn-phone-login button[value="send"]').evaluate(button => button.click());
  } finally {
    release();
    await refreshImage;
    await page.unroute(matches);
  }
  assert.equal(requests, 1);
  pass("one in-flight refresh disables both refresh controls and SMS send, with a single POST");
}

async function verifyExpiredFallback() {
  for (const accept of ["application/json", "text/html"]) {
    const flow = await begin();
    const { page } = flow;
    await smsPage(flow);
    await flow.context.clearCookies();
    const action = await page.locator("#cn-phone-login").evaluate(form => form.action);
    if (accept === "text/html") {
      // Exercise an HTML responder using Keycloak's own content negotiation.
      await page.route(url => url.href === action, route => route.continue({
        headers: { ...route.request().headers(), accept },
      }), { times: 1 });
    }
    const requests = [];
    page.on("request", request => {
      if (request.method() === "POST") requests.push([request.resourceType(), new URLSearchParams(request.postData()).get("intent")]);
    });
    const [expired, native] = await Promise.all([
      page.waitForResponse(r => r.url() === action && r.request().resourceType() === "fetch"),
      page.waitForNavigation(),
      page.getByRole("button", { name: "换一张", exact: true }).click(),
    ]);
    assert.equal(expired.status(), 400);
    assert.equal(expired.headers()["content-type"].split(";")[0], accept);
    assert.match(native.headers()["content-type"], /^text\/html/);
    await visible(page, "#kc-page-title");
    assert.deepEqual(requests, [["fetch", "refresh"], ["document", "refresh"]]);
    assert.equal(await page.evaluate(() => window.kcContext.pageId), "error.ftl");
    await flow.context.close();
    pass("missing session (" + accept + "): one native form POST preserves intent and displays Keycloak's error page");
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
  if (flow.clientSecret) params.client_secret = flow.clientSecret;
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
  return partialAction(page, page.getByRole("button", { name: "获取验证码", exact: true }), "send");
}

// Exercise the server-side throttle even when the real UI has disabled the resend control.
async function submitDuringCooldown(page, phone) {
  assert.equal(await page.locator("#phone").inputValue(), phone);
  const send = page.locator('button[value="send"]');
  assert.equal(await send.isDisabled(), true);
  assert.match(await send.innerText(), /^[1-9][0-9]* 秒后重发$/);
  await answerCaptcha(page);
  await Promise.all([
    page.waitForNavigation(),
    send.evaluate(button => {
      const intent = document.createElement("input");
      Object.assign(intent, { type: "hidden", name: "intent", value: "send" });
      button.form.append(intent);
      button.form.submit();
    }),
  ]);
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

async function verifyInputFocus(page, selector) {
  const radius = await page.evaluate(() =>
    CSSNumericValue.parse(getComputedStyle(document.documentElement).getPropertyValue("--radius").trim()).toString());
  assert.equal(radius, "0.625rem");
  const input = page.locator(selector);
  await input.focus();
  await page.waitForFunction(selector => {
    const input = document.querySelector(selector);
    const ringHost = input.closest('[data-slot="input-group"]') ?? input;
    return input.matches(":focus-visible") && getComputedStyle(ringHost).boxShadow.includes("0px 0px 0px 3px");
  }, selector);
  assert.notEqual(await input.evaluate(el => getComputedStyle(el).outlineStyle), "solid");
}

// Compare the upstream form controls with the rendered shadcn controls in the same browser.
async function formStyles(page, input, submit) {
  await page.mouse.move(0, 0);
  await verifyInputFocus(page, input);
  return page.evaluate(async ([input, submit]) => {
    const controls = [document.querySelector(input), document.querySelector(submit)];
    await Promise.all(controls.flatMap(el => el.getAnimations().map(animation => animation.finished)));
    return controls.map(el => {
      const css = getComputedStyle(el);
      return [css.height, css.borderRadius, css.borderColor, css.backgroundColor, css.color,
        css.boxShadow, css.fontSize, css.fontWeight, css.paddingInlineStart, css.paddingInlineEnd];
    });
  }, [input, submit]);
}

async function verifyLanguageSelect(page) {
  const trigger = page.locator('[data-slot="select-trigger"]');
  for (const [label, tag, title] of [[/^English$/, "en", /^Sign in$/], [/^中文\s*[(（]简体[)）]$/, "zh-CN", /^登录$/]]) {
    assert.equal(await page.locator("select").count(), 0);
    await trigger.click();
    const menu = page.locator('[data-slot="select-content"]');
    await menu.waitFor();
    assert.equal(await page.locator("select").count(), 0);
    const animation = await menu.evaluate(el => {
      const style = getComputedStyle(el);
      return [style.animationName, parseFloat(style.animationDuration), style.borderRadius, style.boxShadow];
    });
    assert.notEqual(animation[0], "none");
    assert.ok(animation[1] > 0 && parseFloat(animation[2]) > 0 && animation[3] !== "none");
    const [navigation] = await Promise.all([
      page.waitForNavigation(),
      menu.getByRole("option", { name: label }).click(),
    ]);
    assert.ok(navigation?.ok());
    await text(page, "#kc-page-title", title);
    assert.equal(await page.locator("html").getAttribute("lang"), tag);
    assert.match(await trigger.innerText(), label);
    assert.equal(await page.locator("select").count(), 0);
  }
  pass("shadcn Select: animated popover, no native select, real Chinese → English → Chinese navigations");
}

async function brokerLogin(provider, expectedId, phone) {
  const flow = await begin();
  await smsPage(flow);
  await refresh(flow.page);
  if (phone) {
    assert.equal((await sendSms(flow.page, phone)).status, "sent");
    await text(flow.page, '[role="status"]', /验证码已发送/);
  }
  await switchOnce(flow.page, "密码登录", "#kc-form-login", "#cn-phone-login");
  await flow.page.locator("#social-" + provider).click();
  if (!expectedId) {
    await visible(flow.page, "#kc-error-message .instruction");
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
    await visible(flow.page, "#kc-page-title");
    if (await flow.page.locator("#cn-captcha-image").count()) {
      await fieldError(flow.page, "captcha", /图形验证码错误/);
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

async function verifyBrokerDisplay(page, pageId) {
  await page.waitForFunction(id => window.kcContext?.pageId === id, pageId);
  assert.equal((await page.content()).includes("e2e-stored-broker-token."), false);
  const keys = await page.evaluate(() => ({
    raw: "identityProviderBrokerCtx" in window.kcContext,
    fields: Object.keys(window.kcContext.brokerContext),
  }));
  assert.deepEqual(keys, { raw: false, fields: ["username"] });
}

async function verifyBrandSources() {
  const headers = (await adminGet()).browserSecurityHeaders;
  const svg = await (await fetch(origin + "/mock/brand.svg")).text();
  const requests = [];
  const server = createHttpsServer({
    key: readFileSync(process.env.TMPDIR + "/brand.key"), cert: readFileSync(process.env.TMPDIR + "/brand.crt"),
  }, (req, res) => {
    requests.push([req.url, req.headers.referer]);
    res.writeHead(200, { "Content-Type": "image/svg+xml" }).end(svg);
  });
  await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
  const imageOrigin = "https://127.0.0.1:" + server.address().port;
  const brandImage = imageOrigin + "/brand.svg";
  try {
    await realmSettings({ cn_branding_logo_url: brandImage });
    for (const allowed of [false, true]) {
      await adminWrite("PUT", "", { browserSecurityHeaders: { ...headers,
        contentSecurityPolicy: headers.contentSecurityPolicy + "; img-src 'self' data:" + (allowed ? " " + imageOrigin : ""),
      } }, 204);
      const flow = await begin({ brandImage, browser: { ignoreHTTPSErrors: true } });
      const image = flow.page.locator("#brand-mark img");
      await image.waitFor({ state: "attached" });
      assert.equal(await image.evaluate(async img => {
        try { await img.decode(); return img.naturalWidth > 0; } catch { return false; }
      }), allowed);
      assert.equal(await image.isVisible(), allowed);
      await flow.context.close();
    }
    assert.deepEqual(requests, [["/brand.svg", undefined]]);
    const bad = "javascript:void(0)";
    await realmSettings({ cn_branding_logo_url: bad });
    assert.equal((await json(origin + "/realms/cn-example/cn-branding/config")).logoUrl, undefined);
    await realmSettings({ cn_branding_logo_url: "http://evil.test/logo.png" });
    assert.equal((await json(origin + "/realms/cn-example/cn-branding/config")).logoUrl, undefined);
    const unsafe = await begin();
    await unsafe.page.route("**/cn-branding/config", route => route.fulfill({ json: { name: "URL test", logoUrl: "http://evil.test/logo.png" } }));
    await unsafe.page.reload();
    await text(unsafe.page, "#brand-name", /URL test/);
    assert.equal(await unsafe.page.locator("#brand-mark img").count(), 0);
    await unsafe.context.close();
    pass("real cross-origin HTTPS logo loads only when Realm CSP permits, without Referer; server and browser reject javascript and public http URLs");
  } finally {
    await new Promise(resolve => server.close(resolve));
    await adminWrite("PUT", "", { browserSecurityHeaders: headers }, 204);
  }
}

async function verifyRegistrationScript() {
  const realm = await adminGet();
  const alias = "cn-e2e-recaptcha";
  await adminWrite("POST", "/authentication/flows/" + realm.registrationFlow + "/copy", { newName: alias }, 201);
  const executions = "/authentication/flows/" + alias + "/executions";
  const step = (await adminGet(executions)).find(item => item.providerId === "registration-recaptcha-action");
  await adminWrite("POST", "/authentication/executions/" + step.id + "/config", {
    alias, config: { "site.key": "sandbox-site", "secret.key": "sandbox-secret" },
  }, 201);
  await adminWrite("PUT", executions, { ...step, requirement: "REQUIRED" }, 204);
  await adminWrite("PUT", "", { registrationAllowed: true, registrationFlow: alias }, 204);
  const flow = await begin({ client: "cn-e2e-legacy" });
  await flow.page.route(/^https:\/\/www\.google\.com\/recaptcha\/api\.js(?:\?|$)/, route =>
    route.fulfill({ contentType: "application/javascript", body: "document.documentElement.dataset.recaptchaFixture = 'loaded'" }));
  await flow.page.locator('a[href*="registration"]').click();
  await flow.page.waitForFunction(() => document.documentElement.dataset.recaptchaFixture === "loaded");
  assert.equal(await flow.page.locator(".g-recaptcha").getAttribute("data-sitekey"), "sandbox-site");
  await flow.context.close();
  await adminWrite("PUT", "", { registrationAllowed: realm.registrationAllowed, registrationFlow: realm.registrationFlow }, 204);
  pass("official registration reCAPTCHA execution supplies its cross-origin script and site key; local script fixture executed");
}

async function verifyPhonePassword(subject) {
  const number = "13900001001";
  await realmSettings({ cn_login_identifier_mode: "phone" });
  const { failureFactor } = await adminGet();
  await adminWrite("PUT", "", { loginWithEmailAllowed: false, failureFactor: 1 }, 204);
  const flow = await begin();
  const page = flow.page;
  assert.equal(await page.locator('label[for="username"]').innerText(), "手机号");
  assert.equal(await page.locator("#username").getAttribute("type"), "tel");
  assert.equal(await page.locator("#username").getAttribute("placeholder"), "请输入 11 位手机号");
  await accountLogin(page, "demo");
  await text(page, "#input-error", /账号或密码错误/);
  const failures = "/attack-detection/brute-force/users/" + subject;
  const previousFailures = (await adminGet(failures)).numFailures ?? 0;
  const [failureResponse] = await Promise.all([
    page.waitForResponse(response => response.request().isNavigationRequest() && response.request().method() === "POST"),
    accountLogin(page, number, "incorrect"),
  ]);
  await text(page, "#input-error", /账号或密码错误/);
  assert.equal(await page.locator("#username").inputValue(), number);
  for (const html of [await failureResponse.text(), await page.content()]) {
    assert.ok(!/\bdemo\b/i.test(html), "internal username in the password error response");
  }
  await waitFor(() => adminGet(failures), result => result.disabled && result.numFailures === previousFailures + 1, "native lockout of the phone owner");
  await smsPage(flow);
  assert.equal(await page.locator("#input-error").isVisible(), false);
  await switchOnce(page, "密码登录", "#kc-form-login", "#cn-phone-login");
  await accountLogin(page, number);
  await visible(page, "#input-error");
  assert.equal(await page.locator("#username").inputValue(), number);
  assert.deepEqual(await page.evaluate(() => [window.kcContext.cnActiveTab, window.kcContext.cnSmsTabEnabled]), ["password", true]);
  assert.ok(!/\bdemo\b/i.test(await page.content()), "internal username on the locked account challenge");
  await adminWrite("DELETE", failures, undefined, 204);
  await adminWrite("PUT", "", { failureFactor }, 204);
  await accountLogin(page, number);
  assert.equal((await exchange(flow)).claims.sub, subject);
  await flow.context.close();

  await adminWrite("PUT", "", { loginWithEmailAllowed: true }, 204);
  const email = await begin();
  assert.equal(await email.page.locator('label[for="username"]').innerText(), "手机号或邮箱");
  await accountLogin(email.page, "demo@example.test");
  assert.equal((await exchange(email)).claims.sub, subject);
  await email.context.close();
  await realmSettings({ cn_login_identifier_mode: "" });
  pass("phone mode rejects ordinary username; wrong password echoes only the mobile number and locks its owner through native brute-force protection; mobile and realm-enabled email authenticate");
}

async function verifyStandaloneSms() {
  const legacy = await begin({ client: "cn-e2e-legacy" });
  for (const [name, id] of [["短信验证码", "cn-phone-login.ftl"], ["密码登录", "login.ftl"]]) {
    await Promise.all([legacy.page.waitForNavigation(), legacy.page.getByRole("tab", { name }).click()]);
    await legacy.page.waitForFunction(id => window.kcContext?.pageId === id, id);
  }
  await legacy.context.close();
  const solo = await begin({ client: "cn-e2e-sms-only" });
  assert.equal(await solo.page.evaluate(() => window.kcContext.pageId), "cn-phone-login.ftl");
  assert.equal(await solo.page.getByRole("tab").count(), 0);
  await sendSms(solo.page, "13900001981");
  await text(solo.page, '[role="status"]', /验证码已发送/);
  await submitCode(solo.page, (await sms("13900001981")).code);
  assert.equal((await exchange(solo)).claims.preferred_username, "sms-only");
  await solo.context.close();
  pass("legacy ALTERNATIVE tabs navigate both directions; standalone cn-phone-otp exchanges a real SMS proof for an OIDC token");
}

async function assertSmsResponse(page) {
  assert.equal(await page.evaluate(() => window.kcContext.pageId), "login.ftl");
  assert.equal(await page.getByRole("tab", { name: "短信验证码" }).getAttribute("aria-selected"), "true");
}

async function verifyAppAuth() {
  const base = origin + "/realms/cn-example/cn-app-auth/";
  async function grant(client, human = false) {
    const secret = createHmac("sha256", process.env.E2E_FIXTURE).update(client).digest("hex");
    const grant = human ? { grant_type: "password", username: "app-member", password } : { grant_type: "client_credentials" };
    return (await token(oidc, { client_id: client, client_secret: secret, ...grant })).access_token;
  }
  const bff = await grant("app-bff");
  const peer = await grant("app-bff-peer");
  async function request(path, body, expected = 200, expectedError, bearer = bff) {
    const headers = { "Content-Type": "application/json" };
    if (bearer) headers.Authorization = "Bearer " + bearer;
    const response = await fetch(base + path, { method: body ? "POST" : "GET", headers, body: JSON.stringify(body) });
    if (Array.isArray(expected)) assert.ok(expected.includes(response.status), path + " returned " + response.status);
    else await status(response, expected, "cn-app-auth/" + path);
    assert.equal(response.headers.get("Cache-Control"), "no-store");
    if (expectedError === "token_required") assert.equal(response.headers.get("WWW-Authenticate"), "Bearer");
    const result = await response.json();
    if (expectedError) {
      if (expectedError === "rate_limited") {
        assert.equal(result.error, "rate_limited");
        assert.equal(typeof result.limitScope, "string");
        assert.ok(Number.isInteger(result.retryAfterSeconds) && result.retryAfterSeconds > 0);
      } else {
        assert.deepEqual(result, { error: expectedError });
      }
    }
    return result;
  }
  async function challenge(source) {
    const { challengeId, image, expiresIn } = await request("captcha", { source });
    assert.match(image, /^data:image\/png;base64,iVBOR/);
    assert.equal(expiresIn, 180);
    return { challengeId, captcha: captchaAnswer(challengeId) };
  }
  async function proof(phone, source, captcha) {
    const sent = await request("send", { phone, source, ...captcha });
    assert.deepEqual(sent, { status: "SENT", cooldownSeconds: 60, expiresIn: 300 });
    const { code, scene } = await sms(phone);
    assert.equal(scene, "app-login");
    return { phone, source, code };
  }
  const original = (await adminGet()).attributes;
  const eventConfig = await adminGet("/events/config");
  try {
    await request("status", undefined, 401, "token_required", null);
    await request("status", undefined, 401, "token_required", await grant("app-no-aud"));
    await request("status", undefined, 403, "client_forbidden", await grant("app-forbidden"));
    await request("status", undefined, 403, "client_forbidden", await grant("app-bff", true));
    assert.deepEqual(await request("status"), { available: true, registrationEnabled: false, captchaPolicy: "always" });
    await realmSettings({ cn_app_auth_captcha_policy: "bad" });
    await request("status", undefined, 503, "unavailable");
    await realmSettings({ cn_app_auth_captcha_policy: "always", cn_sms_send_cooldown_seconds: "60" });
    await request("send", { phone: "13900001701", source: "app" }, 403, "captcha_required");
    const captcha = await challenge(" app ");
    await request("send", { phone: "13900001701", source: "other", ...captcha }, 403, "captcha_required");
    await request("send", { phone: "13900001701", source: "app", ...captcha }, 403, "captcha_required", peer);
    const login = await proof("13900001701", "app", captcha);
    await request("send", { phone: login.phone, source: "app", ...captcha }, 403, "captcha_required");
    await request("authenticate", login, 401, "code_expired", peer);
    await adminWrite("PUT", "/events/config", { ...eventConfig, eventsEnabled: true, enabledEventTypes: ["LOGIN", "REGISTER"] }, 204);
    const member = (await phoneUsers(login.phone))[0];
    const logins = await Promise.all([1, 2].map(() => request("authenticate", login, [200, 401])));
    assert.deepEqual(logins.filter(r => r.error), [{ error: "code_expired" }]);
    const result = logins.find(r => r.status === "AUTHENTICATED");
    assert.deepEqual(result, { status: "AUTHENTICATED", subject: member.id, authTime: result.authTime });
    assert.ok(Number.isInteger(result.authTime) && Math.abs(Date.now() / 1000 - result.authTime) < 10);
    await request("authenticate", login, 401, "code_expired");
    pass("app-auth requires allowlisted BFF service account and audience; CAPTCHA and OTP are isolated between clients; signed app-login delivery and LOGIN");

    await realmSettings({ cn_app_auth_captcha_policy: "risk", cn_sms_max_sends_per_ip: "2" });
    const quotaSource = "app-quota";
    // Inactive (13900001702) and unverified (13900001703) accounts must be silently suppressed:
    // 200 SENT + quota consumed, ZERO real SMS dispatched, authenticate rejects with 401 code_invalid.
    assert.deepEqual(await request("send", { phone: "13900001702", source: quotaSource }),
      { status: "SENT", cooldownSeconds: 60, expiresIn: 300 });
    await request("send", { phone: "13900001703", source: quotaSource }, 403, "captcha_required");
    assert.deepEqual(await request("send", { phone: "13900001703", source: quotaSource, ...await challenge(quotaSource) }),
      { status: "SENT", cooldownSeconds: 60, expiresIn: 300 });
    await request("send", { phone: "13900001704", source: quotaSource, ...await challenge(quotaSource) }, 429, "rate_limited");
    // Independent free slot for the peer, same realm-wide source limit.
    await request("send", { phone: "13900001704", source: quotaSource }, 429, "rate_limited", peer);
    for (const suppressedPhone of ["13900001702", "13900001703"]) {
      const box = await json(origin + "/mock/sms?phone=" + suppressedPhone, { headers: fixtureHeaders });
      assert.equal(box, null, "suppressed phone must receive zero SMS: " + suppressedPhone);
      await request("authenticate", { phone: suppressedPhone, code: "000000", source: quotaSource }, 401, "code_invalid");
    }
    pass("app-auth risk quota per client/source, shared SMS source quota, silent suppression hides inactive and unverified accounts");

    await realmSettings({ cn_app_auth_captcha_policy: "never" });
    // Unregistered with registration disabled is also silently suppressed (0 SMS, 401 code_invalid)
    assert.deepEqual(await request("send", { phone: "13900001704", source: "disabled-registration" }),
      { status: "SENT", cooldownSeconds: 60, expiresIn: 300 });
    assert.equal(await json(origin + "/mock/sms?phone=13900001704", { headers: fixtureHeaders }), null);
    await request("authenticate", { phone: "13900001704", code: "000000", source: "disabled-registration" }, 401, "code_invalid");
    // TOCTOU: send while registration is enabled, then disable before authenticate -> 403 registration_disabled
    await realmSettings({ cn_app_auth_allow_registration: "true" });
    const toctouReg = await proof("13900001709", "toctou-reg");
    await realmSettings({ cn_app_auth_allow_registration: "false" });
    await request("authenticate", toctouReg, 403, "registration_disabled");
    await request("authenticate", toctouReg, 401, "code_expired");
    await realmSettings({ cn_app_auth_allow_registration: "true" });
    const signup = await proof("13900001705", "new-signup");
    const ref = "AppSignup_01";
    await request("registrations/" + ref, undefined, 404, "not_found");
    assert.deepEqual(await request("authenticate", signup), { status: "SIGNUP_REQUIRED" });
    assert.deepEqual(await phoneUsers(signup.phone), []);
    const created = await request("authenticate", { ...signup, registrationRef: ref });
    assert.equal(created.status, "AUTHENTICATED");
    assert.ok(Number.isInteger(created.authTime));
    const [owner] = await phoneUsers(signup.phone);
    assert.equal(owner.id, created.subject);
    assert.equal(owner.username, ref.toLowerCase());
    assert.deepEqual(owner.attributes.phone_number_verified, ["true"]);
    assert.deepEqual(await request("registrations/" + ref), { subject: created.subject });
    await request("authenticate", { ...signup, registrationRef: ref }, 401, "code_expired");
    const duplicate = await proof("13900001706", "duplicate-ref");
    await request("authenticate", { ...duplicate, registrationRef: ref.toUpperCase() }, 409, "registration_ref_in_use");
    assert.deepEqual(await phoneUsers(duplicate.phone), []);
    const contenders = await Promise.all(["13900001707", "13900001708"].map(phone => proof(phone, "ref-race-" + phone)));
    const race = await Promise.all(contenders.map((data, i) => request("authenticate",
      { ...data, registrationRef: i ? "AppRace_1" : "apprace_1" }, [200, 409])));
    assert.deepEqual(race.filter(r => r.error), [{ error: "registration_ref_in_use" }]);
    const winner = race.findIndex(r => r.status === "AUTHENTICATED");
    assert.ok(winner >= 0);
    assert.deepEqual(await request("registrations/AppRace_1"), { subject: race[winner].subject });
    assert.deepEqual(await phoneUsers(contenders[1 - winner].phone), []);
    for (const [type, subject] of [["REGISTER", created.subject], ["LOGIN", member.id]]) {
      const records = await adminGet("/events?type=" + type + "&user=" + subject);
      assert.ok(records.some(e => e.clientId === "app-bff" && e.details.cn_channel === "app-auth"));
    }
    pass("app-auth two-step signup, subject lookup, OTP replay, duplicate username conflict and persisted LOGIN/REGISTER events");
  } finally {
    await adminWrite("PUT", "/events/config", eventConfig, 204);
    await adminWrite("PUT", "", { attributes: original }, 204);
  }
}

async function verifyWave2AccountSecurityAndConsent() {
  const secBase = origin + "/realms/cn-example/cn-account-security/";
  const appBase = origin + "/realms/cn-example/cn-app-auth/";
  async function grant(client, human = false) {
    const secret = createHmac("sha256", process.env.E2E_FIXTURE).update(client).digest("hex");
    const params = human ? { grant_type: "password", username: "app-member", password } : { grant_type: "client_credentials" };
    return (await token(oidc, { client_id: client, client_secret: secret, ...params })).access_token;
  }
  const bff = await grant("app-bff");
  const peer = await grant("app-bff-peer");
  async function sec(path, body, expected = 200, bearer = bff) {
    const headers = { "Content-Type": "application/json" };
    if (bearer) headers.Authorization = "Bearer " + bearer;
    const response = await fetch(secBase + path, { method: body ? "POST" : "GET", headers, body: body ? JSON.stringify(body) : undefined });
    await status(response, expected, "cn-account-security/" + path);
    assert.equal(response.headers.get("Cache-Control"), "no-store");
    return response.json();
  }

  // Register the new custom required action in this realm so kc_action=cn-phone-change-reauth:<ticket> works.
  await adminWrite("POST", "/authentication/register-required-action", {
    providerId: "cn-phone-change-reauth",
    name: "CN Phone Change Fresh Password Verification",
  }, 204);

  const original = (await adminGet()).attributes;
  const eventConfig = await adminGet("/events/config");
  const browserSecret = createHmac("sha256", process.env.E2E_FIXTURE).update("jwxt-browser").digest("hex");
  const browserClient = { client: "jwxt-browser", clientSecret: browserSecret };
  try {
    await adminWrite("PUT", "/events/config", { ...eventConfig, eventsEnabled: true, enabledEventTypes: ["UPDATE_PROFILE", "LOGIN", "REGISTER"] }, 204);
    await realmSettings({
      cn_sms_provider: "webhook",
      cn_sms_endpoint: "http://mock:9000/mock/webhook",
      cn_sms_allow_registration: "true",
      cn_sms_require_consent: "true",
      cn_sms_consent_endpoint: "",
      cn_sms_send_cooldown_seconds: "2",
      cn_sms_max_sends_per_ip: "50",
      cn_app_auth_captcha_policy: "never",
    });

    // Fail-closed: require_consent=true with missing consent endpoint must NOT fall back to legacy confirmRegistration
    const missingConsent = await begin();
    await smsPage(missingConsent);
    assert.equal(await missingConsent.page.locator("#confirmRegistration").count(), 0);
    await sendSms(missingConsent.page, "13900001852");
    await submitCode(missingConsent.page, (await sms("13900001852")).code);
    await text(missingConsent.page, '[role="alert"]', /未创建任何账号/);
    assert.equal((await phoneUsers("13900001852")).length, 0);
    await missingConsent.context.close();

    await realmSettings({
      cn_sms_consent_endpoint: "http://mock:9000/mock/consent",
    });

    // 1. Authorization & status boundary on cn-account-security
    await sec("status", undefined, 401, null);
    await sec("status", undefined, 401, await grant("app-no-aud"));
    await sec("status", undefined, 403, peer);
    await sec("status", undefined, 403, await grant("app-bff", true));
    assert.deepEqual(await sec("status"), { available: true });
    pass("cn-account-security enforces confidential allowlist, audience and service-account isolation");

    // 2. Web SMS self-registration pre-creation external platform consent
    const consentDecline = await begin();
    await smsPage(consentDecline);
    assert.equal(await consentDecline.page.locator("#confirmRegistration").count(), 0);
    await sendSms(consentDecline.page, "13900001850");
    const declineCode = (await sms("13900001850")).code;
    await submitCode(consentDecline.page, declineCode);
    await visible(consentDecline.page, "#cn-phone-consent");
    assert.equal(await consentDecline.page.evaluate(() => window.kcContext.pageId), "cn-phone-consent.ftl");
    assert.equal(await consentDecline.page.evaluate(() => window.kcContext.cnConsentPhoneMasked), "139****1850");
    assert.equal((await phoneUsers("13900001850")).length, 0);
    // Submitting unchecked stays on consent page with inline error and zero user
    await consentDecline.page.locator("#cn-consent-accept").click();
    await fieldError(consentDecline.page, "consentAgreed", /请先勾选同意/);
    assert.equal((await phoneUsers("13900001850")).length, 0);
    // Declining cancels registration with zero user
    await consentDecline.page.locator("#cn-consent-decline").click();
    await text(consentDecline.page, '[role="alert"]', /未同意平台协议/);
    assert.equal((await phoneUsers("13900001850")).length, 0);
    await consentDecline.context.close();

    // /accept failure fails closed (0 user), then recovery creates user with reg_* username & sends /linked
    await json(origin + "/mock/consent-control", { method: "POST", headers: fixtureHeaders, body: JSON.stringify({ acceptStatus: 503 }) });
    const consentOk = await begin();
    await smsPage(consentOk);
    await sendSms(consentOk.page, "13900001851");
    const okCode = (await sms("13900001851")).code;
    await submitCode(consentOk.page, okCode);
    await visible(consentOk.page, "#cn-phone-consent");
    const regRef = await consentOk.page.evaluate(() => window.kcContext.cnRegistrationRef);
    assert.match(regRef, /^reg_[0-9a-f]{32}$/);
    await consentOk.page.getByRole("checkbox").check();
    await consentOk.page.locator("#cn-consent-accept").click();
    await text(consentOk.page, '[role="alert"]', /未创建任何账号/);
    assert.equal((await phoneUsers("13900001851")).length, 0);

    await json(origin + "/mock/consent-control", { method: "POST", headers: fixtureHeaders, body: JSON.stringify({ acceptStatus: 200 }) });
    await consentOk.page.getByRole("checkbox").check();
    await consentOk.page.locator("#cn-consent-accept").click();
    await completeProfile(consentOk.page, "web-consent-user");
    const consented = await exchange(consentOk);
    await consentOk.context.close();
    const [createdWebUser] = await phoneUsers("13900001851");
    assert.equal(createdWebUser.id, consented.claims.sub);
    assert.equal(createdWebUser.username, regRef);
    assert.deepEqual(createdWebUser.attributes.phone_number_verified, ["true"]);
    assert.deepEqual(await sec("registrations/" + regRef), { subject: createdWebUser.id });
    const linked = await waitFor(
      () => json(origin + "/mock/consent-linked?ref=" + encodeURIComponent(regRef), { headers: fixtureHeaders }),
      data => data && data.subject === createdWebUser.id,
      "post-commit /consent/linked delivery",
    );
    assert.equal(linked.channel, "WEB");
    assert.equal(linked.phone, "13900001851");

    // Existing user skips consent page completely even while external consent is enabled
    const existingSms = await begin();
    await smsPage(existingSms);
    await sendSms(existingSms.page, "13900001891");
    await submitCode(existingSms.page, (await sms("13900001891")).code);
    const existingTokens = await exchange(existingSms);
    assert.equal(existingTokens.claims.preferred_username, "sec-existing");
    await existingSms.context.close();
    pass("Web SMS pre-creation platform consent: decline/unchecked/503 create 0 users; accept creates reg_* user, notifies /linked, and skips consent for existing users");

    // 3. Private two-step SMS phone change (old/send -> old/verify -> new/send -> new/confirm)
    const secMemberSession = await begin(browserClient);
    await accountLogin(secMemberSession.page, "sec-member");
    const sessionBeforeChange = await exchange(secMemberSession);
    const secMemberSub = sessionBeforeChange.claims.sub;
    const opEvents = async (opId) => (await adminGet("/events?type=UPDATE_PROFILE&user=" + secMemberSub))
      .filter(e => e.details?.cn_action === "phone_change" && e.details?.cn_operation_id === opId);

    const op1 = "op_e2e_phone_01";
    const loginRef = "platform-session-e2e-1";
    await sec("phone-change/old/send", { subject: secMemberSub, channel: "APP", platformLoginRef: loginRef, operationId: op1, source: "10.0.1.1" });
    const oldSms = await sms("13900001890");
    assert.equal(oldSms.scene, "phone-change-old");
    const { proofToken } = await sec("phone-change/old/verify", {
      subject: secMemberSub, channel: "APP", platformLoginRef: loginRef, operationId: op1, code: oldSms.code,
    });
    assert.match(proofToken, /^[0-9a-f]{64}$/);
    await sec("phone-change/new/send", {
      subject: secMemberSub, channel: "APP", platformLoginRef: loginRef, operationId: op1,
      proofToken, newPhone: "13900001860", source: "10.0.1.1",
    });
    const newSms = await sms("13900001860");
    assert.equal(newSms.scene, "phone-change-new");
    // Wrong OTP and old-phone OTP must NOT change phone, burn proof, or emit UPDATE_PROFILE
    assert.equal((await sec("phone-change/new/confirm", {
      subject: secMemberSub, channel: "APP", platformLoginRef: loginRef, operationId: op1,
      proofToken, newPhone: "13900001860", code: oldSms.code,
    }, 401)).error, "code_invalid");
    assert.deepEqual((await adminGet("/users/" + secMemberSub)).attributes.phone_number, ["13900001890"]);
    assert.equal((await opEvents(op1)).length, 0);
    const done1 = await sec("phone-change/new/confirm", {
      subject: secMemberSub, channel: "APP", platformLoginRef: loginRef, operationId: op1,
      proofToken, newPhone: "13900001860", code: newSms.code,
    });
    assert.equal(done1.status, "COMPLETED");
    assert.match(done1.phoneRev, /^[0-9a-f]{32}$/);
    assert.deepEqual((await adminGet("/users/" + secMemberSub)).attributes.phone_number, ["13900001860"]);
    const opReceipt = await sec("phone-change/operations/" + op1 + "?subject=" + encodeURIComponent(secMemberSub));
    assert.equal(opReceipt.status, "COMPLETED");
    assert.equal(opReceipt.phoneRev, done1.phoneRev);
    // Immediately after success: assert persisted UPDATE_PROFILE event count === 1
    const immediateOp1Events = await opEvents(op1);
    assert.equal(immediateOp1Events.length, 1);
    assert.equal(immediateOp1Events[0].details.cn_verification_method, "OLD_PHONE_SMS");
    assert.equal(immediateOp1Events[0].details.cn_phone_rev, done1.phoneRev);
    // Duplicate operationId rejected consistently on BOTH old/send AND direct retry of new/confirm!
    assert.equal((await sec("phone-change/old/send", {
      subject: secMemberSub, channel: "APP", platformLoginRef: loginRef, operationId: op1, source: "10.0.1.1",
    }, 409)).error, "operation_already_completed");
    assert.equal((await sec("phone-change/new/confirm", {
      subject: secMemberSub, channel: "APP", platformLoginRef: loginRef, operationId: op1,
      proofToken, newPhone: "13900001860", code: newSms.code,
    }, 409)).error, "operation_already_completed");
    // After replay attempts: persisted UPDATE_PROFILE event count STILL === 1
    assert.equal((await opEvents(op1)).length, 1);
    await token(oidc, {
      client_id: "jwxt-browser", client_secret: browserSecret,
      grant_type: "refresh_token", refresh_token: sessionBeforeChange.refresh_token,
    });
    pass("two-step SMS phone change verifies old+new OTP, persists durable DB receipt + single UPDATE_PROFILE event, blocks duplicate opId, and preserves active SSO session");

    // 4. Old-phone-unavailable fresh-password reauth fallback (Step 1B -> exchange -> Step 2)
    const [nopassUser] = await phoneUsers("13900001888");
    // Public client cn-e2e must be rejected as targetClientId!
    assert.equal((await sec("phone-change/password-reauth/prepare", {
      subject: secMemberSub, targetClientId: "cn-e2e", channel: "WEB", platformLoginRef: loginRef, operationId: "op_e2e_pub_reject",
    }, 403)).error, "target_client_forbidden");
    assert.equal((await sec("phone-change/password-reauth/prepare", {
      subject: nopassUser.id, targetClientId: "jwxt-browser", channel: "WEB", platformLoginRef: loginRef, operationId: "op_e2e_nopass_01",
    }, 409)).error, "password_not_configured");

    const op2 = "op_e2e_phone_02";
    const prepReauth = await sec("phone-change/password-reauth/prepare", {
      subject: secMemberSub, targetClientId: "jwxt-browser", channel: "WEB", platformLoginRef: loginRef, operationId: op2,
    });
    assert.equal(prepReauth.action, "cn-phone-change-reauth:" + prepReauth.ticketId);
    // Open inside secMemberSession (WITH active SSO cookie, even in the same second!) -> must force password-only reauth!
    const reauthFlow = await begin({ ...browserClient, existingContext: secMemberSession.context, action: prepReauth.action });
    assert.equal(await reauthFlow.page.evaluate(() => window.kcContext.cnSmsTabEnabled), false);
    assert.equal(await reauthFlow.page.locator("#cn-phone-login").count(), 0);
    await reauthFlow.page.locator("#password").fill(password);
    await reauthFlow.page.locator("#kc-login").click();
    await exchange(reauthFlow);

    const exchanged = await sec("phone-change/password-reauth/exchange", {
      subject: secMemberSub, channel: "WEB", platformLoginRef: loginRef, operationId: op2, ticketId: prepReauth.ticketId,
    });
    await sec("phone-change/password-reauth/exchange", {
      subject: secMemberSub, channel: "WEB", platformLoginRef: loginRef, operationId: op2, ticketId: prepReauth.ticketId,
    }, 403);
    await sec("phone-change/new/send", {
      subject: secMemberSub, channel: "WEB", platformLoginRef: loginRef, operationId: op2,
      proofToken: exchanged.proofToken, newPhone: "13900001861", source: "10.0.1.2",
    });
    const newSms2 = await sms("13900001861");
    const done2 = await sec("phone-change/new/confirm", {
      subject: secMemberSub, channel: "WEB", platformLoginRef: loginRef, operationId: op2,
      proofToken: exchanged.proofToken, newPhone: "13900001861", code: newSms2.code,
    });
    assert.equal(done2.status, "COMPLETED");
    assert.deepEqual((await adminGet("/users/" + secMemberSub)).attributes.phone_number, ["13900001861"]);
    const persistedOp2Events = await opEvents(op2);
    assert.equal(persistedOp2Events.length, 1);
    assert.equal(persistedOp2Events[0].details.cn_verification_method, "FRESH_PASSWORD");
    pass("old-phone-unavailable fresh-password reauth enforces confidential browser client, rejects passwordless users, forces password-only reauth over SSO, exchanges once, and completes Step 2");

    // 5. Subject-bound UPDATE_PASSWORD AIA: existing-password update, ordinary cancellation, passwordless first-set (fresh + SSO), and cross-subject hijack blocked!
    assert.equal((await sec("password-action/prepare", {
      subject: secMemberSub, targetClientId: "cn-e2e", channel: "WEB", platformLoginRef: loginRef, operationId: "op_pwd_pub_reject",
    }, 403)).error, "target_client_forbidden");
    // 5a. Existing-password ticketed UPDATE_PASSWORD over SSO (must force fresh password reauth!)
    const prepExistingPwd = await sec("password-action/prepare", {
      subject: secMemberSub, targetClientId: "jwxt-browser", channel: "WEB", platformLoginRef: loginRef, operationId: "op_pwd_exist_1",
    });
    assert.equal(prepExistingPwd.hasPassword, true);
    const existingPwdFlow = await begin({ ...browserClient, existingContext: secMemberSession.context, action: prepExistingPwd.action });
    assert.equal(await existingPwdFlow.page.evaluate(() => window.kcContext.cnSmsTabEnabled), false);
    await existingPwdFlow.page.locator("#password").fill(password);
    await existingPwdFlow.page.locator("#kc-login").click();
    await visible(existingPwdFlow.page, "#kc-passwd-update-form");
    await text(existingPwdFlow.page, "#kc-page-title", /修改登录密码/);
    assert.equal(await existingPwdFlow.page.getByRole("checkbox").isChecked(), true);
    const secMemberNewPass = password + "-secchanged";
    await existingPwdFlow.page.locator("#password-new").fill(secMemberNewPass);
    await existingPwdFlow.page.locator("#password-confirm").fill(secMemberNewPass);
    await existingPwdFlow.page.locator("#kc-passwd-update-form [type=submit]:not([name=cancel-aia])").click();
    await exchange(existingPwdFlow);
    const pwdStatus = await sec("password-action/tickets/" + prepExistingPwd.ticketId + "?subject=" + encodeURIComponent(secMemberSub));
    assert.equal(pwdStatus.status, "COMPLETED");
    assert.equal(pwdStatus.logoutOtherSessions, true);
    const updatedSecMember = await adminGet("/users/" + secMemberSub);
    assert.ok(Array.isArray(updatedSecMember.attributes?.cn_pwd_op) && updatedSecMember.attributes.cn_pwd_op.length >= 1,
      "durable cn_pwd_op receipt must be persisted in PG");

    // 5b. Ordinary AIA cancellation invokes initiatedActionCanceled -> CANCELLED and non-reusable
    const prepCancel = await sec("password-action/prepare", {
      subject: secMemberSub, targetClientId: "jwxt-browser", channel: "WEB", platformLoginRef: loginRef, operationId: "op_pwd_cancel_1",
    });
    const cancelFlow = await begin({ ...browserClient, existingContext: secMemberSession.context, action: prepCancel.action });
    await cancelFlow.page.locator("#password").fill(secMemberNewPass);
    await cancelFlow.page.locator("#kc-login").click();
    await visible(cancelFlow.page, "#kc-passwd-update-form");
    await cancelFlow.page.locator('#kc-passwd-update-form [name="cancel-aia"]').click();
    await cancelFlow.page.waitForURL(url => url.pathname === "/app");
    assert.equal((await sec("password-action/tickets/" + prepCancel.ticketId)).status, "CANCELLED");
    await secMemberSession.context.close();

    // 5c. Passwordless user WITHOUT SSO -> SMS login -> first password set
    const prepNoPass = await sec("password-action/prepare", {
      subject: nopassUser.id, targetClientId: "jwxt-browser", channel: "APP", platformLoginRef: loginRef, operationId: "op_pwd_nopass_1",
    });
    assert.equal(prepNoPass.hasPassword, false);
    assert.equal((await sec("password-action/tickets/" + prepNoPass.ticketId)).status, "PENDING");
    const setPwdFlow = await begin({ ...browserClient, action: prepNoPass.action });
    assert.equal(await setPwdFlow.page.evaluate(() => window.kcContext.cnActiveTab), "sms");
    await sendSms(setPwdFlow.page, "13900001888");
    await submitCode(setPwdFlow.page, (await sms("13900001888")).code);
    await visible(setPwdFlow.page, "#kc-passwd-update-form");
    await text(setPwdFlow.page, "#kc-page-title", /设置登录密码/);
    assert.equal(await setPwdFlow.page.getByRole("checkbox").isChecked(), false);
    // Validation failure (mismatched confirm) must preserve "set" title and unchecked default!
    const firstSetPass = password + "-firstset";
    await setPwdFlow.page.locator("#password-new").fill(firstSetPass);
    await setPwdFlow.page.locator("#password-confirm").fill(firstSetPass + "-mismatch");
    await setPwdFlow.page.locator("#kc-passwd-update-form [type=submit]:not([name=cancel-aia])").click();
    await visible(setPwdFlow.page, "#input-error-password-confirm");
    await text(setPwdFlow.page, "#kc-page-title", /设置登录密码/);
    assert.equal(await setPwdFlow.page.getByRole("checkbox").isChecked(), false);
    await setPwdFlow.page.locator("#password-new").fill(firstSetPass);
    await setPwdFlow.page.locator("#password-confirm").fill(firstSetPass);
    await setPwdFlow.page.locator("#kc-passwd-update-form [type=submit]:not([name=cancel-aia])").click();
    await exchange(setPwdFlow);
    await setPwdFlow.context.close();
    assert.equal((await sec("password-action/tickets/" + prepNoPass.ticketId)).status, "COMPLETED");
    const verifyFirstPass = await begin(browserClient);
    await accountLogin(verifyFirstPass.page, "13900001888", firstSetPass);
    assert.equal((await exchange(verifyFirstPass)).claims.sub, nopassUser.id);
    await verifyFirstPass.context.close();

    // 5d. Passwordless user WITH active SSO cookie -> fixed-user locked-phone SMS reauth (no password box!)
    const [nopassSsoUser] = await phoneUsers("13900001889");
    const nopassSso = await begin(browserClient);
    await smsPage(nopassSso);
    await sendSms(nopassSso.page, "13900001889");
    await submitCode(nopassSso.page, (await sms("13900001889")).code);
    assert.equal((await exchange(nopassSso)).claims.sub, nopassSsoUser.id);
    await new Promise(resolve => setTimeout(resolve, 2200));
    const prepNoPassSso = await sec("password-action/prepare", {
      subject: nopassSsoUser.id, targetClientId: "jwxt-browser", channel: "WEB", platformLoginRef: loginRef, operationId: "op_pwd_nopass_2",
    });
    const fixedSmsFlow = await begin({ ...browserClient, existingContext: nopassSso.context, action: prepNoPassSso.action });
    assert.equal(await fixedSmsFlow.page.evaluate(() => window.kcContext.cnPasswordDisabled), true);
    assert.equal(await fixedSmsFlow.page.evaluate(() => window.kcContext.cnFixedPhoneMasked), "139****1889");
    assert.equal(await fixedSmsFlow.page.locator("#password").count(), 0);
    await answerCaptcha(fixedSmsFlow.page);
    await partialAction(fixedSmsFlow.page, fixedSmsFlow.page.getByRole("button", { name: "获取验证码", exact: true }), "send");
    await submitCode(fixedSmsFlow.page, (await sms("13900001889")).code);
    await visible(fixedSmsFlow.page, "#kc-passwd-update-form");
    await text(fixedSmsFlow.page, "#kc-page-title", /设置登录密码/);
    assert.equal(await fixedSmsFlow.page.getByRole("checkbox").isChecked(), false);
    const ssoSetPass = password + "-ssoset";
    await fixedSmsFlow.page.locator("#password-new").fill(ssoSetPass);
    await fixedSmsFlow.page.locator("#password-confirm").fill(ssoSetPass);
    await fixedSmsFlow.page.locator("#kc-passwd-update-form [type=submit]:not([name=cancel-aia])").click();
    await exchange(fixedSmsFlow);
    await nopassSso.context.close();
    assert.equal((await sec("password-action/tickets/" + prepNoPassSso.ticketId)).status, "COMPLETED");

    // 5e. Cross-subject anti-hijack: User B (second) SSO cookie opening User A's (sec-member) ticket is blocked!
    const prepHijack = await sec("password-action/prepare", {
      subject: secMemberSub, targetClientId: "jwxt-browser", channel: "WEB", platformLoginRef: loginRef, operationId: "op_pwd_hijack_1",
    });
    const userBSso = await begin(browserClient);
    await accountLogin(userBSso.page, "second");
    await exchange(userBSso);
    const hijackFlow = await begin({ ...browserClient, existingContext: userBSso.context, action: prepHijack.action });
    await text(hijackFlow.page, '[role="alert"]', /账号不一致/);
    assert.equal(await hijackFlow.page.locator("#kc-form-login").count(), 0);
    assert.equal(await hijackFlow.page.locator("#kc-passwd-update-form").count(), 0);
    await userBSso.context.close();
    const hijackStatus = await sec("password-action/tickets/" + prepHijack.ticketId);
    assert.equal(hijackStatus.status, "FAILED");
    assert.equal(hijackStatus.reason, "subject_mismatch");

    // 5f. Concurrent two-ticket first-password race on real PostgreSQL (READ COMMITTED + advisory lock + CredentialEntity count):
    // Two distinct SMS-authenticated passwordless tickets submitted concurrently -> ONLY ONE may reach COMPLETED!
    const [raceUser] = await phoneUsers("13900001892");
    const prepRace1 = await sec("password-action/prepare", {
      subject: raceUser.id, targetClientId: "jwxt-browser", channel: "WEB", platformLoginRef: loginRef, operationId: "op_pwd_race_1",
    });
    const prepRace2 = await sec("password-action/prepare", {
      subject: raceUser.id, targetClientId: "jwxt-browser", channel: "WEB", platformLoginRef: loginRef, operationId: "op_pwd_race_2",
    });
    const raceFlow1 = await begin({ ...browserClient, action: prepRace1.action });
    await sendSms(raceFlow1.page, "13900001892");
    await submitCode(raceFlow1.page, (await sms("13900001892")).code);
    await visible(raceFlow1.page, "#kc-passwd-update-form");
    await new Promise(resolve => setTimeout(resolve, 2200));
    const raceFlow2 = await begin({ ...browserClient, action: prepRace2.action });
    await sendSms(raceFlow2.page, "13900001892");
    await submitCode(raceFlow2.page, (await sms("13900001892")).code);
    await visible(raceFlow2.page, "#kc-passwd-update-form");
    await raceFlow1.page.locator("#password-new").fill(password + "-race1");
    await raceFlow1.page.locator("#password-confirm").fill(password + "-race1");
    await raceFlow2.page.locator("#password-new").fill(password + "-race2");
    await raceFlow2.page.locator("#password-confirm").fill(password + "-race2");
    await Promise.all([
      raceFlow1.page.locator("#kc-passwd-update-form [type=submit]:not([name=cancel-aia])").click(),
      raceFlow2.page.locator("#kc-passwd-update-form [type=submit]:not([name=cancel-aia])").click(),
    ]);
    await Promise.all([
      raceFlow1.page.waitForURL(url => url.pathname === "/app"),
      raceFlow2.page.waitForURL(url => url.pathname === "/app"),
    ]);
    await raceFlow1.context.close();
    await raceFlow2.context.close();
    const raceStatuses = [
      await sec("password-action/tickets/" + prepRace1.ticketId),
      await sec("password-action/tickets/" + prepRace2.ticketId),
    ];
    assert.deepEqual(raceStatuses.map(s => s.status).sort(), ["COMPLETED", "FAILED"]);
    assert.equal(raceStatuses.find(s => s.status === "FAILED").reason, "reauth_required");
    pass("subject-bound UPDATE_PASSWORD AIA verifies existing-password update, AIA cancellation, passwordless first-set (fresh, SSO fixed-phone SMS, and concurrent 2-ticket race), durable cn_pwd_op receipt, and cross-subject SSO hijack block");

    // 5g. Controlled session revocation endpoints: revoke-others (with keepIdpSessionId), offline token revocation, and revoke-all
    const revSess1 = await begin(browserClient);
    await accountLogin(revSess1.page, "sec-member", secMemberNewPass);
    const revTok1 = await exchange(revSess1);
    const revSess2 = await begin(browserClient);
    await accountLogin(revSess2.page, "sec-member", secMemberNewPass);
    const revTok2 = await exchange(revSess2);
    // Issue an offline session as well to verify offline-aware targeted & bulk revocation!
    const offlineSess = await begin({ ...browserClient, scope: "openid offline_access" });
    await accountLogin(offlineSess.page, "sec-member", secMemberNewPass);
    const offlineTok = await exchange(offlineSess);
    // Targeted onlyIdpSessionId revokes both online & offline records for offlineSess!
    const revOnlyOfflineRes = await sec("sessions/revoke-all", {
      subject: secMemberSub, channel: "APP", platformLoginRef: loginRef, operationId: "op_rev_e2e_offline",
      onlyIdpSessionId: offlineTok.session_state,
    });
    assert.equal(revOnlyOfflineRes.status, "COMPLETED");
    assert.ok(revOnlyOfflineRes.revokedOfflineSessions >= 1);
    const offlineCheck = await fetch(oidc + "/token", {
      method: "POST",
      body: new URLSearchParams({ client_id: "jwxt-browser", client_secret: browserSecret, grant_type: "refresh_token", refresh_token: offlineTok.refresh_token }),
    });
    assert.equal((await (await status(offlineCheck, 400, "revoked offline session")).json()).error, "invalid_grant");
    await offlineSess.context.close();

    const revOthersRes = await sec("sessions/revoke-others", {
      subject: secMemberSub, channel: "WEB", platformLoginRef: loginRef, operationId: "op_rev_e2e_1",
      keepIdpSessionId: revTok1.session_state,
    });
    assert.equal(revOthersRes.status, "COMPLETED");
    assert.equal(revOthersRes.keptIdpSessionId, revTok1.session_state);
    assert.ok(revOthersRes.revokedOnlineSessions >= 1);
    // Session 1 still refreshes; Session 2 is revoked
    await token(oidc, { client_id: "jwxt-browser", client_secret: browserSecret, grant_type: "refresh_token", refresh_token: revTok1.refresh_token });
    const rev2Check = await fetch(oidc + "/token", {
      method: "POST",
      body: new URLSearchParams({ client_id: "jwxt-browser", client_secret: browserSecret, grant_type: "refresh_token", refresh_token: revTok2.refresh_token }),
    });
    assert.equal((await (await status(rev2Check, 400, "revoked session 2")).json()).error, "invalid_grant");
    // revoke-all revokes remaining session 1
    const revAllRes = await sec("sessions/revoke-all", {
      subject: secMemberSub, channel: "APP", platformLoginRef: loginRef, operationId: "op_rev_e2e_2",
    });
    assert.equal(revAllRes.status, "COMPLETED");
    assert.ok(revAllRes.revokedOnlineSessions >= 1);
    const rev1Check = await fetch(oidc + "/token", {
      method: "POST",
      body: new URLSearchParams({ client_id: "jwxt-browser", client_secret: browserSecret, grant_type: "refresh_token", refresh_token: revTok1.refresh_token }),
    });
    assert.equal((await (await status(rev1Check, 400, "revoked session 1")).json()).error, "invalid_grant");
    await revSess1.context.close();
    await revSess2.context.close();
    pass("cn-account-security sessions/revoke-others and sessions/revoke-all verified live");

    // 6. 5A SMS quota delivery semantics: 400=NOT_SENT releases quota; 503/504=UNKNOWN retains quota
    await realmSettings({ cn_sms_max_sends_per_ip: "1", cn_sms_send_cooldown_seconds: "60", cn_app_auth_allow_registration: "true" });
    await json(origin + "/mock/webhook-mode", { method: "POST", headers: fixtureHeaders, body: JSON.stringify({ phone: "13900001870", status: 400 }) });
    const notSentRes = await fetch(appBase + "send", {
      method: "POST", headers: { "Content-Type": "application/json", Authorization: "Bearer " + bff },
      body: JSON.stringify({ phone: "13900001870", source: "campus-nat-e2e" }),
    });
    await status(notSentRes, 503, "NOT_SENT delivery");
    assert.deepEqual(await notSentRes.json(), { error: "sms_not_sent", deliveryStatus: "NOT_SENT" });
    await json(origin + "/mock/webhook-mode", { method: "POST", headers: fixtureHeaders, body: JSON.stringify({ phone: "13900001870", status: null }) });
    const retryRes = await fetch(appBase + "send", {
      method: "POST", headers: { "Content-Type": "application/json", Authorization: "Bearer " + bff },
      body: JSON.stringify({ phone: "13900001870", source: "campus-nat-e2e" }),
    });
    await status(retryRes, 200, "retry after NOT_SENT succeeds because quota released");

    await json(origin + "/mock/webhook-mode", { method: "POST", headers: fixtureHeaders, body: JSON.stringify({ phone: "13900001871", status: 503 }) });
    const unknownRes = await fetch(appBase + "send", {
      method: "POST", headers: { "Content-Type": "application/json", Authorization: "Bearer " + bff },
      body: JSON.stringify({ phone: "13900001871", source: "campus-nat-e2e-2" }),
    });
    await status(unknownRes, 503, "503 treated as UNKNOWN delivery");
    assert.deepEqual(await unknownRes.json(), { error: "unavailable", deliveryStatus: "UNKNOWN" });
    await json(origin + "/mock/webhook-mode", { method: "POST", headers: fixtureHeaders, body: JSON.stringify({ phone: "13900001871", status: null }) });
    const keptRes = await fetch(appBase + "send", {
      method: "POST", headers: { "Content-Type": "application/json", Authorization: "Bearer " + bff },
      body: JSON.stringify({ phone: "13900001871", source: "campus-nat-e2e-2" }),
    });
    await status(keptRes, 429, "quota retained after 503 UNKNOWN");
    assert.equal((await keptRes.json()).limitScope, "phone_cooldown");
    pass("5A delivery semantics verified live: 400 NOT_SENT releases quota; 503 UNKNOWN retains quota");
  } finally {
    await adminWrite("PUT", "/events/config", eventConfig, 204);
    await json(origin + "/mock/consent-control", { method: "POST", headers: fixtureHeaders, body: JSON.stringify({ acceptStatus: 200 }) });
    await adminWrite("PUT", "", { attributes: original }, 204);
  }
}

async function verifySandbox() {
  const offlineBacklog = await beginOfflineSecurityEventBacklog();
  const protectedConfig = {
    accessKeyId: "e2e-aliyun", aliyunAccessKeySecret: process.env.E2E_ALIYUN_SECRET, accessKeySecret: randomBytes(32).toString("hex"),
    webhookSecret: process.env.E2E_WEBHOOK_SECRET, consentSecret: process.env.E2E_CONSENT_SECRET, otpTtlSeconds: "300",
  };
  const viewer = await token(oidc, { client_id: "admin-cli", grant_type: "password", username: "viewer", password });
  const [viewerUser] = await adminGet("/users?username=viewer&exact=true");
  const [management] = await adminGet("/clients?clientId=realm-management");
  const grants = await adminGet("/users/" + viewerUser.id + "/role-mappings/clients/" + management.id + "/composite");
  assert.deepEqual(grants.map(r => r.name), ["view-realm"]);
  const viewerHeaders = { Authorization: "Bearer " + viewer.access_token };
  await status(await fetch(adminUrl + "/users", { headers: viewerHeaders }), 403, "viewer cannot query users");
  for (const [alias, provider] of [["cn-browser-forms", "cn-login"], ["cn-e2e-sms-only", "cn-phone-otp"]]) {
    const phoneExecution = (await adminGet("/authentication/flows/" + alias + "/executions")).find(step => step.providerId === provider);
    const config = { alias: "protected-" + provider, config: protectedConfig };
    const saved = await adminWrite("POST", "/authentication/executions/" + phoneExecution.id + "/config", config, 201);
    const configId = new URL(saved.headers.get("location")).pathname.split("/").pop();
    for (const path of ["/authentication/config/" + configId,
      "/authentication/executions/" + phoneExecution.id + "/config/" + configId]) {
      const result = await json(adminUrl + path, { headers: viewerHeaders });
      assert.equal(result.config.otpTtlSeconds, "300");
      for (const key of ["accessKeyId", "aliyunAccessKeySecret", "accessKeySecret", "webhookSecret", "consentSecret"]) {
        assert.ok(/^\*+$/.test(result.config[key]), key + " must be redacted");
      }
    }
  }
  pass("view-realm masks all five sensitive fields on both configuration endpoints for cn-login and cn-phone-otp");

  const desktop = await begin();
  const page = desktop.page;
  await visible(page, "#kc-form-login");
  const publicContext = await page.evaluate(() => JSON.stringify(window.kcContext));
  for (const secret of ["accessKeyId", "aliyunAccessKeySecret", "accessKeySecret", "webhookSecret", "consentSecret"]) {
    assert.ok(!publicContext.includes(protectedConfig[secret]), "Private SMS setting in browser context: " + secret);
  }
  const hero = await page.locator(".hero").boundingBox();
  const work = await page.locator(".work").boundingBox();
  assert.ok(hero.x < work.x && hero.y === work.y);
  assert.match(await page.locator("#brand-background").getAttribute("src"), /illustration\.svg$/);
  assert.equal(await page.locator(".social").count(), 0);
  assert.equal(await page.locator("#brand-background").evaluate(async img => { await img.decode(); return img.naturalWidth > 0; }), true);
  assert.equal(await page.locator("#username").getAttribute("autocomplete"), "username");
  assert.equal(await page.locator("#webauth").count(), 0);
  await verifyLanguageSelect(page);
  const loginStyles = await formStyles(page, "#username", "#kc-login");
  await capture(page, "01-default-desktop");
  assert.equal(externalRequests.size, 0, "empty branding must not request external resources");
  await accountLogin(page, "demo", "this-password-is-incorrect");
  await text(page, '[role="alert"]', /账号或密码错误/);
  for (const name of ["username", "password"]) {
    const input = page.locator('[data-slot="field"][data-invalid="true"] #' + name);
    assert.equal(await input.getAttribute("aria-invalid"), "true");
    assert.equal(await input.getAttribute("aria-describedby"), "input-error");
  }
  assert.equal(await page.locator('[data-slot="alert"]:visible').count(), 0);
  await capture(page, "02-incorrect-password");
  await accountLogin(page, "13900001001");
  const demo = await exchange(desktop);
  await desktop.context.close();
  pass("default desktop, no fake IdPs, Chinese password error, password login, RS256 + PKCE");

  await verifyPhonePassword(demo.claims.sub);

  const english = await begin({ locale: "en", browser: { locale: "en" } });
  await text(english.page, "#kc-page-title", /^Sign in$/);
  await visible(english.page, '[data-slot="input-group"] > #password[data-slot="input-group-control"]');
  await visible(english.page, '[data-slot="input-group-addon"][data-align="inline-end"] button[aria-controls="password"]');
  await english.page.locator("#password").fill("visibility-test");
  await english.page.locator('button[aria-controls="password"]').click();
  assert.equal(await english.page.locator("#password").getAttribute("type"), "text");
  await english.page.locator('button[aria-controls="password"]').click();
  assert.equal(await english.page.locator("#password").getAttribute("type"), "password");
  await verifySlider(english, "SMS code");
  await english.context.close();
  pass("English login, password visibility toggle in both directions");

  const [checkUser] = await adminGet("/users?username=second&exact=true");
  const terms = (await adminGet("/authentication/required-actions")).find(action => action.providerId === "TERMS_AND_CONDITIONS");
  assert.ok(terms);
  await adminWrite("PUT", "/authentication/required-actions/" + terms.alias, { ...terms, enabled: true }, 204);
  await adminWrite("PUT", "/users/" + checkUser.id, { requiredActions: [terms.alias] }, 204);
  const agreement = await begin();
  await accountLogin(agreement.page, "second");
  await visible(agreement.page, ".work #kc-accept");
  await visible(agreement.page, "#kc-decline");
  await agreement.page.locator("#kc-accept").click();
  assert.equal((await exchange(agreement)).claims.sub, checkUser.id);
  await agreement.context.close();
  await adminWrite("PUT", "/users/" + checkUser.id, { emailVerified: false, requiredActions: ["VERIFY_EMAIL"] }, 204);
  const emailCheck = await begin();
  await accountLogin(emailCheck.page, "second");
  await text(emailCheck.page, ".panel > .instruction", /second@example.test/);
  await visible(emailCheck.page, "#kc-info a");
  await waitFor(stats, s => s.verificationEmail >= 1, "verification email delivered to the fixture mailbox");
  await emailCheck.context.close();
  const emailAction = await begin({ action: "VERIFY_EMAIL" });
  await accountLogin(emailAction.page, "pool-0");
  await text(emailAction.page, ".panel > .instruction", /pool-0@example.test/);
  const beforeSend = (await stats()).verificationEmail;
  await emailAction.page.locator("#kc-info a").click();
  await waitFor(stats, s => s.verificationEmail > beforeSend, "application-initiated verification email");
  await visible(emailAction.page, "#kc-info a");
  await emailAction.context.close();
  await adminWrite("PUT", "/users/" + checkUser.id, { emailVerified: true, requiredActions: [] }, 204);
  pass("upstream terms accepted; email verification delivered in ordinary and application-initiated flows via DefaultPage");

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
  await smsPage(passkeys);
  await verifyBusyRefresh(passkeys.page);
  await assertSmsResponse(passkeys.page);
  await passkeys.page.waitForFunction(() => window.passkeyRequest?.mediation === "conditional" && window.passkeyRequest.challenge > 0);
  await switchOnce(passkeys.page, "密码登录", "#kc-form-login", "#cn-phone-login");
  await visible(passkeys.page, "#authenticateWebAuthnButton");
  await accountLogin(passkeys.page, "demo");
  assert.equal((await exchange(passkeys)).claims.sub, demo.claims.sub);
  await passkeys.context.close();
  pass("password form and conditional passkey request survive in-place image refresh; password exchanges for original OIDC subject");
  await adminWrite("PUT", "", { webAuthnPolicyPasswordlessRpEntityName: "Sandbox", webAuthnPolicyPasswordlessPasskeysEnabled: false }, 204);
  pass("passkey policy off/on: normal autocomplete vs live conditional WebAuthn request and assertion form");

  await realmSettings({ cn_sms_max_sends_per_ip: "2", cn_sms_ip_window_seconds: "30", cn_sms_send_cooldown_seconds: "3" });
  const quota = await begin();
  await smsPage(quota);
  for (const number of ["13900001021", "13900001022"]) {
    const sent = await sendSms(quota.page, number);
    await text(quota.page, '[role="status"]', /如果该手机号符合登录条件/);
    await sms(number);
    if (number === "13900001021") {
      const initial = sent.cooldownSeconds;
      assert.ok(initial > 0 && initial <= 3);
      await quota.page.getByRole("button", { name: "获取验证码", exact: true }).waitFor({ timeout: 5000 });
      pass("configured 3s countdown expires and re-enables resend");
    }
  }
  await sendSms(quota.page, "13900001023");
  await text(quota.page, '[role="alert"]', /发送过于频繁/);
  assert.equal((await stats()).aliyun, 2);
  await quota.context.close();
  await realmSettings({ cn_sms_max_sends_per_ip: "50", cn_sms_ip_window_seconds: "600" });
  pass("anonymous source quota shared across three different eligible numbers");

  const cooldown = 120;
  await realmSettings({ cn_sms_send_cooldown_seconds: String(cooldown) });
  const smsFlow = await begin();
  const smsTab = smsFlow.page;
  await smsTab.locator("#username").fill("typed-identifier");
  await smsTab.locator("#password").fill("typed-password");
  await verifySlider(smsFlow);
  await smsTab.locator("#phone").fill("13900001001");
  await smsTab.locator("#otp").fill("123456");
  await switchOnce(smsTab, "密码登录", "#kc-form-login", "#cn-phone-login");
  assert.equal(await smsTab.locator("#username").inputValue(), "typed-identifier");
  assert.equal(await smsTab.locator("#password").inputValue(), "typed-password");
  await smsPage(smsFlow);
  assert.equal(await smsTab.locator("#phone").inputValue(), "13900001001");
  assert.equal(await smsTab.locator("#otp").inputValue(), "123456");
  await smsTab.locator("#otp").fill("");
  await smsTab.locator("#phone").fill("");
  assert.equal(await smsTab.locator('#cn-phone-login :is(input,button)[type="submit"]').count(), 1);
  await capture(smsTab, "03-sms-login");
  await sendSms(smsTab, "123", false);
  await fieldError(smsTab, "phone", /有效的中国大陆手机号/);
  await smsTab.locator("#phone").fill("13900001001");
  await fieldCleared(smsTab, "phone");
  const previousChallenge = await smsTab.locator('input[name="challengeId"]').inputValue();
  const previousAnswer = captchaAnswer(previousChallenge);
  await smsTab.locator("#captcha").fill("ZZZZZ");
  await sendSms(smsTab, "13900001001", false);
  await fieldError(smsTab, "captcha", /图形验证码错误/);
  await smsTab.locator('input[name="challengeId"]').evaluate((input, value) => { input.value = value; }, previousChallenge);
  await smsTab.locator("#captcha").fill(previousAnswer);
  await fieldCleared(smsTab, "captcha");
  await sendSms(smsTab, "13900001001", false);
  await fieldError(smsTab, "captcha", /图形验证码错误/);
  const oldImage = await smsTab.locator("#cn-captcha-image").getAttribute("src");
  await refresh(smsTab);
  await fieldCleared(smsTab, "captcha");
  await assertSmsResponse(smsTab);
  assert.notEqual(await smsTab.locator("#cn-captcha-image").getAttribute("src"), oldImage);
  assert.equal(await smsTab.getByRole("alert").count(), 0);
  const sent = await sendSms(smsTab, "13900001001");
  await text(smsTab, '[role="status"]', /验证码已发送/);
  await assertSmsResponse(smsTab);
  await switchOnce(smsTab, "密码登录", "#kc-form-login", "#cn-phone-login");
  assert.equal(await smsTab.getByRole("status").count(), 0);
  await smsPage(smsFlow);
  const sendControl = smsTab.locator('button[value="send"]');
  const initialSeconds = sent.cooldownSeconds;
  assert.ok(initialSeconds >= cooldown - 5 && initialSeconds <= cooldown);
  await text(smsTab, 'button[value="send"]', /1[01][0-9] 秒后重发|120 秒后重发/);
  const delivered = await sms("13900001001");
  assert.equal(delivered.provider, "aliyun");
  // The success notice is visible only after delivery, outside the initial SMS screenshot.
  for (const colorScheme of ["dark", "light"]) {
    await smsTab.emulateMedia({ colorScheme });
    await smsTab.waitForFunction(dark => document.documentElement.classList.contains("dark") === dark, colorScheme === "dark");
    await checkPageContrast(smsTab, "SMS delivery notice (" + colorScheme + ")");
  }
  await submitDuringCooldown(smsTab, "13900001001");
  await text(smsTab, '[role="alert"]', /发送过于频繁/);
  assert.equal((await stats()).aliyun, 3);
  await submitCode(smsTab, delivered.code === "000000" ? "000001" : "000000");
  await fieldError(smsTab, "otp", /短信验证码错误/);
  await smsTab.locator("#otp").fill("111111");
  await fieldCleared(smsTab, "otp");
  assert.equal(await sendControl.isDisabled(), true, "wrong SMS code preserves the configured cooldown");
  await refresh(smsTab);
  assert.equal(await sendControl.isDisabled(), true, "refreshing the CAPTCHA preserves the cooldown");
  await smsTab.reload();
  await visible(smsTab, "#otp");
  await assertSmsResponse(smsTab);
  assert.equal(await smsTab.evaluate(() => window.kcContext.cnActiveTab), "sms");
  const remaining = await smsTab.evaluate(() => window.kcContext.cnCooldownSeconds);
  assert.ok(remaining > 60 && remaining <= initialSeconds);
  assert.equal(await sendControl.isDisabled(), true);
  await smsTab.locator("#otp").fill(delivered.code);
  await smsTab.locator("#otp").press("Enter");
  assert.equal((await exchange(smsFlow)).claims.sub, demo.claims.sub);
  await smsFlow.context.close();
  pass("configured 120s resend countdown survives incorrect OTP, CAPTCHA refresh and page reload; Enter submits SMS login");
  pass("zero requests and zero main-frame navigations per tab switch, both forms and tab position preserved, refreshed PNG, wrong CAPTCHA and replay denied, ACS3 verified, cooldown and SMS PKCE login");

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
    await submitDuringCooldown(locked.page, phone);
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
  assert.equal(await standalone.page.locator('form:has(#captcha) :is(input,button)[type="submit"]').count(), 1);
  await standalone.page.locator("#captcha").fill("ZZZZZ");
  await standalone.page.getByRole("button", { name: "继续" }).click();
  await fieldError(standalone.page, "captcha", /图形验证码错误/);
  await refresh(standalone.page, true);
  await fieldCleared(standalone.page, "captcha");
  assert.equal(await standalone.page.getByRole("alert").count(), 0);
  await answerCaptcha(standalone.page);
  await standalone.page.locator("#captcha").press("Enter");
  await visible(standalone.page, "#kc-form-login");
  await accountLogin(standalone.page, "demo");
  assert.equal((await exchange(standalone)).claims.sub, demo.claims.sub);
  await standalone.context.close();
  pass("standalone CAPTCHA rejects bad answers; Enter submits verification and advances to password login");

  await realmSettings({ cn_sms_provider: "webhook", cn_sms_endpoint: "http://mock:9000/mock/webhook", cn_sms_allow_registration: "true" });
  await verifyAppAuth();
  await verifyWave2AccountSecurityAndConsent();
  await verifySecurityEventOutbox();
  const updatePasswordPath = "/authentication/required-actions/UPDATE_PASSWORD";
  const updatePassword = await adminGet(updatePasswordPath);
  await adminWrite("PUT", updatePasswordPath, { ...updatePassword, enabled: true, defaultAction: true }, 204);
  const englishRegistration = await begin({ locale: "en" });
  await text(englishRegistration.page, '#kc-form-login [data-slot="field-description"]', /^Don't have an account\? Sign up with SMS$/);
  await englishRegistration.context.close();
  const register = await begin();
  await text(register.page, '#kc-form-login [data-slot="field-description"]', /^还没有账号？ 使用短信验证码注册$/);
  await switchOnce(register.page, "短信验证码", "#cn-phone-login", "#kc-form-login",
    register.page.getByRole("button", { name: "使用短信验证码注册" }));
  await sendSms(register.page, "13900001008");
  const registrationCode = await sms("13900001008");
  assert.equal(registrationCode.provider, "webhook");
  await submitCode(register.page, registrationCode.code);
  await fieldError(register.page, "confirmRegistration", /请勾选确认/);
  assert.equal((await phoneUsers("13900001008")).length, 0);
  await register.page.getByRole("checkbox", { name: /确认创建新账号/ }).check();
  await fieldCleared(register.page, "confirmRegistration");
  await submitCode(register.page, registrationCode.code);
  await visible(register.page, '#password-new, form input[name="email"]');
  if (await register.page.locator('form input[name="email"]').isVisible()) await completeProfile(register.page, "sms-registered");
  await visible(register.page, "#kc-passwd-update-form");
  const registeredPassword = password + "-registered";
  await register.page.locator("#password-new").fill(registeredPassword);
  await register.page.locator("#password-confirm").fill(registeredPassword);
  await register.page.locator("#kc-passwd-update-form [type=submit]:not([name=cancel-aia])").click();
  await completeProfile(register.page, "sms-registered");
  const created = await exchange(register);
  const registered = await phoneUsers("13900001008");
  assert.equal(registered.length, 1);
  assert.equal(registered[0].id, created.claims.sub);
  assert.deepEqual(registered[0].attributes.phone_number_verified, ["true"]);
  await register.context.close();
  await adminWrite("PUT", updatePasswordPath, updatePassword, 204);
  const registeredLogin = await begin();
  await accountLogin(registeredLogin.page, "13900001008", registeredPassword);
  assert.equal((await exchange(registeredLogin)).claims.sub, created.claims.sub);
  await registeredLogin.context.close();
  pass("SMS registration switches locally and focuses phone; consent creates one verified user; default Update Password and subsequent password login succeed");

  await verifyStandaloneSms();
  await verifyExpiredFallback();

  const firstLogin = await begin();
  await accountLogin(firstLogin.page, "first-login");
  await visible(firstLogin.page, "#password-new");
  assert.equal(await firstLogin.page.getByRole("checkbox").isChecked(), true);
  await visible(firstLogin.page, '[data-slot="alert"][role="status"].bg-card.text-card-foreground svg.lucide-triangle-alert');
  await capture(firstLogin.page, "04-forced-password-update", true);
  await firstLogin.page.emulateMedia({ colorScheme: "dark" });
  await firstLogin.page.waitForFunction(() => document.documentElement.classList.contains("dark"));
  await verifyInputFocus(firstLogin.page, "#password-new");
  await checkPageContrast(firstLogin.page, "04-forced-password-update (dark)", true);
  const newPassword = password + "-updated";
  await firstLogin.page.locator("#password-new").fill(newPassword);
  await firstLogin.page.locator("#password-confirm").fill(newPassword);
  await firstLogin.page.locator("#kc-passwd-update-form [type=submit]:not([name=cancel-aia])").click();
  const updated = await exchange(firstLogin);
  assert.equal(updated.claims.preferred_username, "first-login");
  await firstLogin.context.close();
  await adminWrite("PUT", "/users/" + updated.claims.sub, { requiredActions: ["UPDATE_PASSWORD"] }, 204);
  const forceAgain = await begin();
  await accountLogin(forceAgain.page, "first-login", newPassword);
  const logout = forceAgain.page.getByRole("checkbox");
  assert.equal(await logout.isChecked(), true);
  await forceAgain.page.locator("#password-new").fill(newPassword + "-2");
  await forceAgain.page.locator("#password-confirm").fill(newPassword + "-2");
  await forceAgain.page.locator("#kc-passwd-update-form [type=submit]:not([name=cancel-aia])").click();
  const retained = await exchange(forceAgain);
  assert.notEqual(retained.session_state, updated.session_state);
  const invalidated = await fetch(oidc + "/token", { method: "POST", body: new URLSearchParams({
    client_id: "cn-e2e", grant_type: "refresh_token", refresh_token: updated.refresh_token,
  }) });
  assert.equal((await (await status(invalidated, 400, "other session refresh")).json()).error, "invalid_grant");
  await token(oidc, { client_id: "cn-e2e", grant_type: "refresh_token", refresh_token: retained.refresh_token });
  await forceAgain.context.close();
  pass("forced password change defaults to revoking other sessions and preserves the current session");
  pass("first-login required password update completes");

  const aia = await begin({ action: "UPDATE_PASSWORD" });
  await accountLogin(aia.page, "first-login", newPassword + "-2");
  await visible(aia.page, "#kc-passwd-update-form");
  assert.equal(await aia.page.getByRole("checkbox").isChecked(), true);
  await aia.page.getByRole("checkbox").uncheck();
  await aia.page.locator("#password-new").fill(newPassword + "-3");
  await aia.page.locator("#password-confirm").fill(newPassword + "-3");
  await aia.page.locator("#kc-passwd-update-form [type=submit]:not([name=cancel-aia])").click();
  await exchange(aia);
  await token(oidc, { client_id: "cn-e2e", grant_type: "refresh_token", refresh_token: retained.refresh_token });
  await aia.context.close();
  pass("application-initiated password update preserves the other session when logout is unchecked");

  const fallback = await begin({ action: "CONFIGURE_TOTP" });
  await accountLogin(fallback.page, "demo");
  await visible(fallback.page, "#kc-totp-settings");
  await visible(fallback.page, "#totp");
  assert.equal(await fallback.page.locator(".work #kc-totp-settings").count(), 1);
  assert.equal(await fallback.page.locator("html").getAttribute("lang"), "zh-CN");
  await fallback.context.close();
  pass("unmodified Keycloakify OTP setup renders its upstream fields in the shared Chinese theme");

  const reset = await begin();
  await smsPage(reset);
  await refresh(reset.page);
  await switchOnce(reset.page, "密码登录", "#kc-form-login", "#cn-phone-login");
  await reset.page.getByRole("link", { name: /忘记密码/ }).click();
  await visible(reset.page, "#kc-reset-password-form");
  assert.deepEqual(await formStyles(reset.page, "#username", "#kc-reset-password-form [type=submit]"), loginStyles);
  pass("DefaultPage reset input and submit match the rendered shadcn Input and Button");
  await reset.context.close();

  const mobile = await begin({ browser: { viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true, colorScheme: "dark" } });
  const mobileHero = await mobile.page.locator(".hero").boundingBox();
  const mobileWork = await mobile.page.locator(".work").boundingBox();
  assert.ok(mobileHero.y < mobileWork.y && mobileHero.width === mobileWork.width);
  assert.equal(await mobile.page.evaluate(() => document.documentElement.scrollWidth), 390);
  await verifyInputFocus(mobile.page, "#username");
  await capture(mobile.page, "05-mobile-dark");
  await smsPage(mobile);
  await switchOnce(mobile.page, "密码登录", "#kc-form-login", "#cn-phone-login");
  await mobile.context.close();
  pass("password reset template, mobile dark mode and rendered text contrast and official input focus ring");

  await realmSettings({
    cn_branding_name: "示例产品",
    cn_branding_subtitle: "<span>自定义品牌文案</span>",
    cn_branding_system_name: "示例身份中心",
    cn_branding_logo_url: "//untrusted.invalid/logo.svg",
    cn_branding_background_url: "/mock/brand.svg",
  });
  const brand = await json(origin + "/realms/cn-example/cn-branding/config");
  assert.equal(brand.logoUrl, undefined);
  await verifyBrandSources();
  await realmSettings({ cn_branding_logo_url: "/mock/brand.svg?v=logo" });
  const branding = await begin();
  await branding.page.waitForFunction(() => document.querySelector("#brand-name")?.textContent === "示例产品");
  await branding.page.locator(".has-background").waitFor();
  await visible(branding.page, "#brand-mark img");
  assert.equal(await branding.page.locator("#brand-subtitle").innerText(), brand.subtitle);
  assert.equal(await branding.page.locator("#brand-subtitle span").count(), 0);
  assert.equal(await branding.page.locator("#brand-system").innerText(), "示例身份中心");
  await realmSettings({ cn_branding_subtitle: "一个账号，访问你的应用与服务" });
  const configRequest = branding.page.waitForRequest(request => new URL(request.url()).pathname.endsWith("/cn-branding/config"));
  const artRequest = branding.page.waitForRequest(request => new URL(request.url()).pathname === "/mock/brand.svg");
  await branding.page.reload();
  const config = await configRequest;
  assert.equal(new URL(config.url()).search, "");
  assert.equal(await config.headerValue("cookie"), null);
  assert.equal(await (await artRequest).headerValue("referer"), null);
  await text(branding.page, "#brand-subtitle", /一个账号，访问你的应用与服务/);
  await branding.page.locator(".has-background").waitFor();
  await capture(branding.page, "06-dynamic-brand");
  await branding.page.emulateMedia({ colorScheme: "dark" });
  await branding.page.waitForFunction(() => document.documentElement.classList.contains("dark"));
  await checkPageContrast(branding.page, "06-dynamic-brand (dark)");
  await realmSettings(Object.fromEntries(Object.keys((await adminGet()).attributes)
    .filter(name => name.startsWith("cn_branding_")).map(name => [name, ""])));
  await branding.context.close();
  pass("white-label text and artwork switch, markup escaped, scheme-relative URL rejected");
  await verifyRegistrationScript();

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
  async function checkSocialGap(page, lastRow) {
    const gap = await page.evaluate(selector =>
      document.querySelector('[data-slot="field-separator-content"]').getBoundingClientRect().top -
      document.querySelector(selector).getBoundingClientRect().bottom, lastRow);
    assert.ok(gap > 0 && gap <= 32, "last login row to other sign-in methods: " + gap + "px");
    pass(lastRow + " to other sign-in methods gap = " + gap + "px");
  }
  await realmSettings({ cn_sms_allow_registration: "false" });
  const registrationOff = await begin();
  assert.equal(await registrationOff.page.locator('#kc-form-login [data-slot="field-description"]').count(), 0);
  await checkSocialGap(registrationOff.page, "#kc-login");
  await registrationOff.context.close();
  await realmSettings({ cn_sms_allow_registration: "true" });
  const identities = await begin();
  const names = { wechat: "微信", dingtalk: "钉钉", wecom: "企业微信", feishu: "飞书" };
  for (const [provider, name] of Object.entries(names)) {
    assert.equal((await identities.page.locator("#social-" + provider).innerText()).trim(), name);
  }
  await checkSocialGap(identities.page, '#kc-form-login [data-slot="field-description"]');
  await capture(identities.page, "07-identity-providers");
  await smsPage(identities);
  await refresh(identities.page);
  await assertSmsResponse(identities.page);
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
  const wechat = await brokerLogin("wechat", "wechat-union-e2e", "13900001991");
  await variant("wechat", "same-union");
  assert.equal(await brokerLogin("wechat", "wechat-union-e2e"), wechat);
  pass("WeChat GET exchange, missing unionid denied and different openid maps to same unionid account");
  await brokerLogin("dingtalk", "ding-union-e2e", "13900001992");
  pass("DingTalk JSON token exchange, x-acs-dingtalk-access-token and unionId binding");
  const wecom = await brokerLogin("wecom", "wecom-app:member-e2e", "13900001993");
  assert.equal(await brokerLogin("wecom", "wecom-app:member-e2e"), wecom);
  assert.equal((await stats()).wecomToken, 1);
  await variant("wecom", "refresh");
  assert.equal(await brokerLogin("wecom", "wecom-app:member-e2e"), wecom);
  assert.equal((await stats()).wecomToken, 2);
  await variant("wecom", "external");
  await brokerLogin("wecom", null);
  pass("WeCom member binding, application token cache, refresh retry and external account denied");
  await brokerLogin("feishu", "feishu-open-e2e", "13900001994");
  pass("Feishu native Keycloak oauth2 with data.open_id linked and RS256 ID token issued");
  const feishu = await adminGet("/identity-provider/instances/feishu");
  await adminWrite("PUT", "/identity-provider/instances/feishu", { ...feishu, storeToken: true, firstBrokerLoginFlowAlias: "cn-e2e-link" }, 204);
  await variant("feishu", "existing-email");
  const link = await begin();
  await link.page.locator("#social-feishu").click();
  await verifyBrokerDisplay(link.page, "login-idp-link-confirm.ftl");
  await link.page.locator("#linkAccount").click();
  await link.page.getByRole("link", { name: /忘记密码/ }).click();
  const resetForm = link.page.locator("#kc-reset-password-form");
  const resetUser = resetForm.locator('input[name="username"]');
  await resetUser.waitFor({ state: "visible" });
  assert.equal(await resetUser.inputValue(), "demo");
  await resetForm.locator("[type=submit]").click();
  await waitFor(stats, s => s.resetEmail === 1, "SMTP delivery for existing linked identity");
  assert.equal(await resetForm.count(), 0);
  await link.context.close();
  pass("first broker link to an existing account submits prefilled username and sends reset email to its fixture mailbox");

  const linkExecutions = "/authentication/flows/cn-e2e-link-existing/executions";
  const emailStep = (await adminGet(linkExecutions)).find(step => step.providerId === "idp-email-verification");
  await adminWrite("PUT", linkExecutions, { ...emailStep, requirement: "REQUIRED" }, 204);
  await variant("feishu", "existing-email");
  const linkEmail = await begin();
  await linkEmail.page.locator("#social-feishu").click();
  await linkEmail.page.locator("#linkAccount").click();
  await verifyBrokerDisplay(linkEmail.page, "login-idp-link-email.ftl");
  await linkEmail.context.close();
  pass("Store Tokens enabled: both actual broker link documents omit the fixture token and raw context; only username is available");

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
  pass("zero unexpected external browser requests; configured HTTPS brand served on loopback and reCAPTCHA script fulfilled in the sandbox");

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

  await finishOfflineSecurityEventBacklog(offlineBacklog);
}

async function grantBffToken(client = "app-bff") {
  const secret = createHmac("sha256", process.env.E2E_FIXTURE).update(client).digest("hex");
  return (await token(oidc, { client_id: client, client_secret: secret, grant_type: "client_credentials" })).access_token;
}

function verifySecurityEventToken(entry) {
  const pubPem = readFileSync(process.env.E2E_SECEVENT_PUBKEY_PATH, "utf8");
  const pubKey = createPublicKey(pubPem);
  const [h, p, s] = entry.token.split(".");
  assert.equal(verify(null, Buffer.from(`${h}.${p}`, "ascii"), pubKey, Buffer.from(s, "base64url")), true,
    `Ed25519 signature verification failed for ${entry.target} ${entry.claims?.eventId}`);
  assert.deepEqual(entry.header, { alg: "EdDSA", kid: "e2e-secevent-1", typ: "secevent+jwt" });
  assert.equal(entry.claims.exp - entry.claims.iat, 300);
}

async function securityEventsLog() {
  return json(origin + "/mock/security-events-log", { headers: fixtureHeaders });
}

async function setSecurityEventMode(target, statusCode, subject) {
  const payload = { target, status: statusCode };
  if (subject) payload.subject = subject;
  await json(origin + "/mock/security-events-mode", {
    method: "POST",
    headers: { ...fixtureHeaders, "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}

function businessClaims(claims) {
  return {
    schemaVersion: claims.schemaVersion,
    eventId: claims.eventId,
    sourceRef: claims.sourceRef,
    subject: claims.subject,
    targetSchoolId: claims.targetSchoolId,
    scope: claims.scope,
    eventType: claims.eventType,
    occurredAt: claims.occurredAt,
    stateVersion: claims.stateVersion,
    accountStatus: claims.accountStatus,
    revocationVersion: claims.revocationVersion,
    revokedThrough: claims.revokedThrough,
  };
}

async function beginOfflineSecurityEventBacklog() {
  const [offlineUser] = await adminGet("/users?username=sec-outbox-offline&exact=true");
  await setSecurityEventMode("school-a", 503, offlineUser.id);
  await adminWrite("PUT", "/users/" + offlineUser.id, {
    firstName: "Test", lastName: "sec-outbox-offline", email: "sec-outbox-offline@example.test", enabled: false,
  }, 204);
  const initial = await waitFor(
    async () => {
      const logs = (await securityEventsLog()).filter(e => e.claims.subject === offlineUser.id);
      return {
        platform: logs.filter(e => e.target === "platform" && e.status === 200),
        schoolA: logs.filter(e => e.target === "school-a" && e.status === 503),
      };
    },
    r => r.platform.length === 1 && r.schoolA.length >= 1,
    "sec-outbox-offline delivered to platform and first 503 captured on school-a",
  );
  verifySecurityEventToken(initial.platform[0]);
  verifySecurityEventToken(initial.schoolA[0]);
  return { subject: offlineUser.id, firstAttempt: initial.schoolA[0] };
}

async function finishOfflineSecurityEventBacklog(backlog) {
  const first = backlog.firstAttempt;
  const remainingMs = Math.max(0, (first.claims.exp + 2) * 1000 - Date.now());
  if (remainingMs > 0) {
    await new Promise(resolve => setTimeout(resolve, remainingMs));
  }
  // Original JWT from first attempt is now genuinely expired in real wall-clock time; restore school-a to 200
  // without mutating any database row and wait for Keycloak's unmodified TimerProvider to re-sign and deliver.
  await setSecurityEventMode("school-a", null, backlog.subject);

  const deadline = Date.now() + 390_000;
  let okAttempt = null;
  while (Date.now() < deadline) {
    const logs = (await securityEventsLog()).filter(
      e => e.claims.eventId === first.claims.eventId && e.target === "school-a" && e.status === 200);
    if (logs.length > 0) {
      okAttempt = logs[0];
      break;
    }
    await new Promise(resolve => setTimeout(resolve, 1000));
  }
  assert.ok(okAttempt, "Timed out waiting for natural TimerProvider re-sign delivery after >300s offline outage");
  verifySecurityEventToken(okAttempt);
  assert.ok(okAttempt.claims.iat > first.claims.exp,
    `expected re-signed iat (${okAttempt.claims.iat}) > expired initial exp (${first.claims.exp})`);
  assert.equal(okAttempt.claims.exp - okAttempt.claims.iat, 300);
  assert.notEqual(okAttempt.claims.jti, first.claims.jti);
  assert.deepEqual(businessClaims(okAttempt.claims), businessClaims(first.claims),
    "all 12 business claims must remain byte-for-byte identical across >300s offline re-signing");
  pass("real wall-clock >300s offline outage: unmodified outbox row re-signed after initial JWT expired with identical 12 business claims, new iat/exp/jti and DELIVERED");
}

async function verifySecurityEventOutbox() {
  const bff = await grantBffToken("app-bff");
  const secBase = origin + "/realms/cn-example/cn-account-security/";
  async function sec(path, body, expected = 200) {
    const response = await fetch(secBase + path, {
      method: body !== undefined ? "POST" : "GET",
      headers: { "Content-Type": "application/json", Authorization: "Bearer " + bff },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    await status(response, expected, "cn-account-security/" + path);
    return response.json();
  }

  const eventsFor = async (subject, target) => (await securityEventsLog())
    .filter(e => e.claims.subject === subject && (!target || e.target === target));

  // 1. Zero-event proof for sec-member (ran phone-change, UPDATE_PASSWORD, revoke-others, revoke-all in Wave 2)
  const [secMember] = await adminGet("/users?username=sec-member&exact=true");
  assert.equal((await eventsFor(secMember.id)).length, 0,
    "phone-change, self-service password update, revoke-others and revoke-all must emit ZERO security events");

  // 2. Single-session delete & service account actions emit ZERO security events
  const [secExisting] = await adminGet("/users?username=sec-existing&exact=true");
  const existingLogin = await begin();
  await accountLogin(existingLogin.page, "sec-existing");
  await exchange(existingLogin);
  await existingLogin.context.close();
  const existingSessions = await adminGet("/users/" + secExisting.id + "/sessions");
  assert.ok(existingSessions.length >= 1);
  await adminWrite("DELETE", "/sessions/" + existingSessions[0].id, undefined, 204);
  const [svcUser] = await adminGet("/users?username=service-account-app-bff-peer&exact=true");
  await adminWrite("POST", "/users/" + svcUser.id + "/logout", undefined, 204);

  // 3. Full monotonic lifecycle on sec-outbox-user
  const [outboxUser] = await adminGet("/users?username=sec-outbox-user&exact=true");
  const sub = outboxUser.id;

  // 3a. Ordinary profile update (no enabled flip) -> ZERO events
  await adminWrite("PUT", "/users/" + sub, { firstName: "ProfileOnly", lastName: "sec-outbox-user", email: "sec-outbox-user@example.test", enabled: true }, 204);

  // 3b. Disable (enabled: true -> false) -> ACCOUNT_DISABLED (v1, rev1)
  await adminWrite("PUT", "/users/" + sub, { firstName: "ProfileOnly", lastName: "sec-outbox-user", email: "sec-outbox-user@example.test", enabled: false }, 204);
  const disabledEvs = await waitFor(
    () => eventsFor(sub),
    list => list.filter(e => e.claims.eventType === "ACCOUNT_DISABLED" && e.status === 200).length === 2,
    "ACCOUNT_DISABLED delivered to platform and school-a",
  );
  for (const e of disabledEvs) {
    verifySecurityEventToken(e);
    assert.equal(e.claims.accountStatus, "DISABLED");
    assert.equal(e.claims.stateVersion, "1");
    assert.equal(e.claims.revocationVersion, "1");
    assert.equal(e.claims.revokedThrough, e.claims.occurredAt);
  }
  const disabledRevokedThrough = disabledEvs[0].claims.revokedThrough;

  // Duplicate disable & profile update while disabled -> ZERO new events
  await adminWrite("PUT", "/users/" + sub, { firstName: "StillDisabled", lastName: "sec-outbox-user", email: "sec-outbox-user@example.test", enabled: false }, 204);

  // 3c. Re-enable (enabled: false -> true) -> ACCOUNT_ENABLED (v2, rev1 preserved!)
  await adminWrite("PUT", "/users/" + sub, { firstName: "StillDisabled", lastName: "sec-outbox-user", email: "sec-outbox-user@example.test", enabled: true }, 204);
  const enabledEvs = await waitFor(
    async () => (await eventsFor(sub)).filter(e => e.claims.eventType === "ACCOUNT_ENABLED" && e.status === 200),
    list => list.length === 2,
    "ACCOUNT_ENABLED delivered to platform and school-a",
  );
  for (const e of enabledEvs) {
    verifySecurityEventToken(e);
    assert.equal(e.claims.accountStatus, "ENABLED");
    assert.equal(e.claims.stateVersion, "2");
    assert.equal(e.claims.revocationVersion, "1");
    assert.equal(e.claims.revokedThrough, disabledRevokedThrough);
  }

  // 3d. Admin POST /users/{id}/logout -> SESSIONS_REVOKED (v2, rev2)
  await adminWrite("POST", "/users/" + sub + "/logout", undefined, 204);
  const logoutEvs = await waitFor(
    async () => (await eventsFor(sub)).filter(e => e.claims.eventType === "SESSIONS_REVOKED" && e.claims.revocationVersion === "2" && e.status === 200),
    list => list.length === 2,
    "SESSIONS_REVOKED (logout) delivered",
  );
  for (const e of logoutEvs) {
    verifySecurityEventToken(e);
    assert.equal(e.claims.stateVersion, "2");
    assert.equal(e.claims.revocationVersion, "2");
  }

  // 3e. Admin PUT /users/{id}/reset-password -> SESSIONS_REVOKED (v2, rev3)
  await adminWrite("PUT", "/users/" + sub + "/reset-password", { type: "password", value: password + "-adm", temporary: false }, 204);
  const resetEvs = await waitFor(
    async () => (await eventsFor(sub)).filter(e => e.claims.eventType === "SESSIONS_REVOKED" && e.claims.revocationVersion === "3" && e.status === 200),
    list => list.length === 2,
    "SESSIONS_REVOKED (reset-password) delivered",
  );
  for (const e of resetEvs) {
    verifySecurityEventToken(e);
    assert.equal(e.claims.stateVersion, "2");
    assert.equal(e.claims.revocationVersion, "3");
  }

  // 3f. Private subject-level AUTHORIZATION_REVOKED -> (v2, rev4) + RR-012 idempotent replay & conflict
  const authRevResp = await sec("security-events/authorization-revoked", { subject: sub, operationId: "op_e2e_authrev_01" });
  assert.equal(authRevResp.status, "RECORDED");
  assert.equal(authRevResp.eventType, "AUTHORIZATION_REVOKED");
  assert.equal(authRevResp.stateVersion, "2");
  assert.equal(authRevResp.revocationVersion, "4");
  assert.equal(authRevResp.idempotentReplay, false);
  const authRevReplay = await sec("security-events/authorization-revoked", { subject: sub, operationId: "op_e2e_authrev_01" });
  assert.equal(authRevReplay.eventId, authRevResp.eventId);
  assert.equal(authRevReplay.revocationVersion, "4");
  assert.equal(authRevReplay.idempotentReplay, true);
  const authRevConflict = await sec("security-events/authorization-revoked", { subject: secExisting.id, operationId: "op_e2e_authrev_01" }, 409);
  assert.equal(authRevConflict.error, "operation_id_conflict");
  const authRevEvs = await waitFor(
    async () => (await eventsFor(sub)).filter(e => e.claims.eventType === "AUTHORIZATION_REVOKED" && e.status === 200),
    list => list.length === 2,
    "AUTHORIZATION_REVOKED delivered",
  );
  authRevEvs.forEach(verifySecurityEventToken);

  // 3g. Admin DELETE /users/{id} -> ACCOUNT_DELETED (v3, rev5, single event per target without duplicate)
  await adminWrite("DELETE", "/users/" + sub, undefined, 204);
  const deletedEvs = await waitFor(
    async () => (await eventsFor(sub)).filter(e => e.claims.eventType === "ACCOUNT_DELETED" && e.status === 200),
    list => list.length === 2,
    "ACCOUNT_DELETED delivered",
  );
  for (const e of deletedEvs) {
    verifySecurityEventToken(e);
    assert.equal(e.claims.accountStatus, "DELETED");
    assert.equal(e.claims.stateVersion, "3");
    assert.equal(e.claims.revocationVersion, "5");
  }
  // RR-013: AUTHORIZATION_REVOKED after real deletion returns 409 account_deleted (not 403 account_unavailable)
  const afterDelResp = await sec("security-events/authorization-revoked", { subject: sub, operationId: "op_e2e_authrev_after_del" }, 409);
  assert.equal(afterDelResp.error, "account_deleted");
  // Exact total = 6 events x 2 targets = 12 (no extra from profile update, duplicate disable, idempotent replay, or duplicate delete)
  assert.equal((await eventsFor(sub)).length, 12);
  assert.equal((await eventsFor(secExisting.id)).length, 0, "single session delete emitted unexpected security event");
  assert.equal((await eventsFor(svcUser.id)).length, 0, "service account logout emitted unexpected security event");

  // 4. Trigger 409 QUARANTINED on sec-outbox-quarantine (school-a) for post-browser DB + replay check
  const [quarantineUser] = await adminGet("/users?username=sec-outbox-quarantine&exact=true");
  await setSecurityEventMode("school-a", 409, quarantineUser.id);
  await adminWrite("PUT", "/users/" + quarantineUser.id, { firstName: "Test", lastName: "sec-outbox-quarantine", email: "sec-outbox-quarantine@example.test", enabled: false }, 204);
  await waitFor(
    async () => (await eventsFor(quarantineUser.id, "school-a")).filter(e => e.status === 409),
    list => list.length >= 1,
    "sec-outbox-quarantine 409 observed on school-a",
  );
  await setSecurityEventMode("school-a", null, quarantineUser.id);
  pass("security event outbox: real EdDSA secevent+jwt verified across disable/enable/logout/reset-password/authorization-revoked(idempotent+conflict+deleted409)/delete with zero false positives");
}

async function verifyReplayDelivery(deliveryId) {
  const bff = await grantBffToken("app-bff");
  const secBase = origin + "/realms/cn-example/cn-account-security/";
  async function sec(path, method = "GET", expected = 200) {
    const response = await fetch(secBase + path, {
      method,
      headers: { "Content-Type": "application/json", Authorization: "Bearer " + bff },
    });
    await status(response, expected, "cn-account-security/" + path);
    return response.json();
  }
  const before = await sec("security-events/deliveries/" + deliveryId);
  assert.equal(before.status, "QUARANTINED");
  assert.equal(before.lastHttpStatus, 409);
  assert.equal(before.lastErrorCode, "AUTH.SECURITY_EVENT_VERSION_CONFLICT");

  await setSecurityEventMode("school-a", 200);
  const replayed = await sec("security-events/deliveries/" + deliveryId + "/replay", "POST", 200);
  assert.equal(replayed.status, "REPLAY_SCHEDULED");

  const delivered = await waitFor(
    () => sec("security-events/deliveries/" + deliveryId),
    d => d.status === "DELIVERED",
    "quarantined delivery replayed to DELIVERED",
  );
  assert.ok(delivered.receiverAuditRef && delivered.receiverAuditRef.startsWith("aud_mock_"));
  const replayAgain = await sec("security-events/deliveries/" + deliveryId + "/replay", "POST", 409);
  assert.equal(replayAgain.error, "already_delivered");

  const schoolLogs = (await securityEventsLog()).filter(e => e.claims.eventId === before.eventId && e.target === "school-a");
  const failedAttempt = schoolLogs.find(e => e.status === 409);
  const okAttempt = schoolLogs.find(e => e.status === 200);
  assert.ok(failedAttempt && okAttempt);
  assert.notEqual(failedAttempt.claims.jti, okAttempt.claims.jti);
  verifySecurityEventToken(okAttempt);
  pass("QUARANTINED delivery inspected via private SPI, manually replayed with fresh jti to DELIVERED, and duplicate replay rejected 409");
}

async function verifyRollbackZeroEvent() {
  const [rollbackUser] = await adminGet("/users?username=sec-outbox-rollback&exact=true");
  const res = await adminRequest(adminUrl + "/users/" + rollbackUser.id, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ firstName: "Test", lastName: "sec-outbox-rollback", email: "sec-outbox-rollback@example.test", enabled: false }),
  });
  assert.ok(res.status >= 400, "DB constraint violation must fail Admin user disable, got " + res.status);
  const after = await adminGet("/users/" + rollbackUser.id);
  assert.equal(after.enabled, true, "rolled-back user disable must keep user enabled");
  const logs = (await securityEventsLog()).filter(e => e.claims.subject === rollbackUser.id);
  assert.equal(logs.length, 0, "rolled-back disable must emit ZERO security events");
  pass("DB rollback on security event outbox aborts user disable atomically with zero events delivered");
}

async function verifyBrokenConfigAbort() {
  const [rollbackUser] = await adminGet("/users?username=sec-outbox-rollback&exact=true");
  assert.equal(rollbackUser.enabled, true);
  const res = await adminRequest(adminUrl + "/users/" + rollbackUser.id, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ firstName: "Test", lastName: "sec-outbox-rollback", email: "sec-outbox-rollback@example.test", enabled: false }),
  });
  assert.ok(res.status >= 400, "Broken security event config must fail Admin user disable, got " + res.status);
  const after = await adminGet("/users/" + rollbackUser.id);
  assert.equal(after.enabled, true, "broken-config abort must keep user enabled in Keycloak");
  const logs = (await securityEventsLog()).filter(e => e.claims.subject === rollbackUser.id);
  assert.equal(logs.length, 0, "broken-config abort must emit ZERO security events");
  pass("cold-start invalid targets config aborts Admin user disable transaction cleanly (HTTP " + res.status + ", user stays enabled, zero outbox)");
}

async function verifyStalePwdHistSetup() {
  const username = "sec-stale-pwdhist";
  const created = await adminWrite("POST", "/users", {
    username, enabled: true, emailVerified: true, firstName: "Stale", lastName: "PwdHist", email: username + "@example.test",
  }, 201);
  const sub = new URL(created.headers.get("location")).pathname.split("/").pop();
  // passwordHistory(2) stores 1 password-history row after 2 password sets, so every subsequent password
  // update REALLY invokes JpaUserCredentialStore.removeCredentialEntity() -> em.flush() before AdminEvent!
  await adminWrite("PUT", "", { passwordPolicy: "passwordHistory(2)" }, 204);
  await adminWrite("PUT", "/users/" + sub + "/reset-password", { type: "password", value: "InitPass#1!", temporary: false }, 204); // v1, rev1
  await adminWrite("PUT", "/users/" + sub + "/reset-password", { type: "password", value: "InitPass#2!", temporary: false }, 204); // v1, rev2 (creates 1 password-history row)
  await adminWrite("PUT", "/users/" + sub, { firstName: "Stale", lastName: "PwdHist", email: username + "@example.test", enabled: false }, 204); // v2, rev3
  await adminWrite("PUT", "/users/" + sub, { firstName: "Stale", lastName: "PwdHist", email: username + "@example.test", enabled: true }, 204); // v3, rev3
  await waitFor(
    async () => (await securityEventsLog()).filter(e => e.claims.subject === sub && e.claims.eventType === "ACCOUNT_ENABLED" && e.claims.stateVersion === "3" && e.status === 200),
    list => list.length === 2,
    "sec-stale-pwdhist baseline ACCOUNT_ENABLED v3 delivered",
  );
  console.log(sub);
}

async function verifyStaleRollback(staleSub) {
  await adminWrite("POST", "/clear-user-cache", undefined, 204);
  const res = await adminRequest(adminUrl + "/users/" + staleSub, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      firstName: "Stale", lastName: "PwdHist", email: "sec-stale-pwdhist@example.test", enabled: true,
      credentials: [{ type: "password", value: "RolledBack#9!", temporary: false }],
    }),
  });
  assert.ok(res.status >= 400, "Rolled-back early-flush flip must fail with 4xx/5xx, got " + res.status);
  const after = await adminGet("/users/" + staleSub);
  assert.equal(after.enabled, false, "Rolled-back early-flush flip must keep user disabled");
}

async function verifyStaleCycle(staleSub, cycleNum) {
  const cycle = Number(cycleNum);
  const expectedStateVersion = String(3 + cycle);
  await adminWrite("POST", "/clear-user-cache", undefined, 204);
  // Single Admin PUT with enabled=true AND password update that prunes password-history row (early em.flush() before AdminEvent!)
  await adminWrite("PUT", "/users/" + staleSub, {
    firstName: "Stale", lastName: "PwdHist", email: "sec-stale-pwdhist@example.test", enabled: true,
    credentials: [{ type: "password", value: "PrunedPass#" + (cycle + 2) + "!", temporary: false }],
  }, 204);
  const reEnabled = await waitFor(
    async () => (await securityEventsLog()).filter(
      e => e.claims.subject === staleSub && e.claims.eventType === "ACCOUNT_ENABLED" && e.claims.stateVersion === expectedStateVersion && e.status === 200),
    list => list.length === 2,
    "RR-002 passwordHistory(2) early-flush stale-snapshot ACCOUNT_ENABLED v" + expectedStateVersion + " delivered (cycle " + cycle + ")",
  );
  reEnabled.forEach(verifySecurityEventToken);
  for (const e of reEnabled) {
    assert.equal(e.claims.revocationVersion, "3");
  }
  if (cycle === 5) {
    await adminWrite("PUT", "", { passwordPolicy: "" }, 204);
    pass("RR-002 passwordHistory(2) real pruning early-flush + same-backend PG JSONB GUC reuse across 5 commits & rollback verified live (v4..v8)");
  }
}

async function assertConcurrentWriterStatus(label, uname, userId, writerStatus, delStatus) {
  const writerStatuses = new Set([204, 400, 404, 409, 500]);
  assert.ok(writerStatuses.has(writerStatus),
    label + " on " + uname + " returned unexpected HTTP " + writerStatus);
  // D-1313 Rev. 2 (RR-024): HTTP 500 from a competing writer is ONLY permitted when DELETE already succeeded (204)
  // and GET confirms the user is gone (404) — upstream Keycloak StaleObjectStateException on deleted USER_ENTITY.
  if (writerStatus === 500) {
    assert.equal(delStatus, 204, label + " returned 500 without concurrent DELETE returning 204 on " + uname);
    const gone = await adminRequest(adminUrl + "/users/" + userId, { method: "GET" });
    assert.equal(gone.status, 404, label + " returned 500 while user " + uname + " still exists (GET " + gone.status + ")");
  }
}

async function verifyPruneControlSetup(kind) {
  // Control fixture proving passwordHistory(3) -> passwordHistory(2) prunes 2->1 and (3)->(1) prunes 2->0 in PostgreSQL.
  const uname = "sec-race-prune-ctrl-" + kind;
  await adminWrite("PUT", "", { passwordPolicy: "passwordHistory(3)" }, 204);
  const res = await adminWrite("POST", "/users", {
    username: uname, enabled: true, emailVerified: true, firstName: "PruneCtrl", lastName: kind, email: uname + "@example.test",
  }, 201);
  const sub = new URL(res.headers.get("location")).pathname.split("/").pop();
  await adminWrite("PUT", "/users/" + sub + "/reset-password", { type: "password", value: "CtrlPass#1!", temporary: false }, 204);
  await adminWrite("PUT", "/users/" + sub + "/reset-password", { type: "password", value: "CtrlPass#2!", temporary: false }, 204);
  await adminWrite("PUT", "/users/" + sub + "/reset-password", { type: "password", value: "CtrlPass#3!", temporary: false }, 204);
  console.log(sub);
}

async function verifyPruneControlExecute(sub, targetPolicy) {
  try {
    await adminWrite("PUT", "", { passwordPolicy: targetPolicy }, 204);
    await adminWrite("PUT", "/users/" + sub + "/reset-password", { type: "password", value: "CtrlPass#4!", temporary: false }, 204);
  } finally {
    await adminWrite("PUT", "", { passwordPolicy: "" }, 204);
  }
}

async function verifyConcurrencySuite(manifestPath) {
  const manifest = { threeWay: [], resetPrune: [], resetDefer: [] };
  const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
  const staggers = [0, 0, 5, 15, 0, 10];
  try {
    // 1. RR-020 / RR-024: 3-way concurrent Admin PUT disable + Admin POST logout + Admin DELETE across 6 users
    await adminWrite("PUT", "", { passwordPolicy: "" }, 204);
    for (let i = 0; i < 6; i++) {
      const uname = "sec-race-3way-" + i;
      const res = await adminWrite("POST", "/users", {
        username: uname, enabled: true, emailVerified: true, firstName: "Race", lastName: String(i), email: uname + "@example.test",
      }, 201);
      const id = new URL(res.headers.get("location")).pathname.split("/").pop();
      manifest.threeWay.push(id);
      const [putRes, logoutRes, delRes] = await Promise.all([
        adminRequest(adminUrl + "/users/" + id, {
          method: "PUT",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ firstName: "Race", lastName: uname, email: uname + "@example.test", enabled: false }),
        }),
        adminRequest(adminUrl + "/users/" + id + "/logout", { method: "POST" }),
        (async () => {
          if (staggers[i] > 0) await sleep(staggers[i]);
          return adminRequest(adminUrl + "/users/" + id, { method: "DELETE" });
        })(),
      ]);
      assert.ok(delRes.status === 204 || delRes.status === 404,
        "RR-020 3-way race DELETE on " + uname + " returned unexpected HTTP " + delRes.status);
      await assertConcurrentWriterStatus("RR-020 PUT", uname, id, putRes.status, delRes.status);
      await assertConcurrentWriterStatus("RR-020 POST /logout", uname, id, logoutRes.status, delRes.status);
      const check = await adminRequest(adminUrl + "/users/" + id, { method: "GET" });
      if (check.status === 200) {
        await adminWrite("DELETE", "/users/" + id, undefined, 204);
      } else {
        assert.equal(check.status, 404);
      }
      await waitFor(
        async () => (await securityEventsLog()).filter(e => e.claims.subject === id && e.claims.eventType === "ACCOUNT_DELETED" && e.status === 200),
        list => list.length === 2,
        "RR-020 3-way race user " + uname + " reached ACCOUNT_DELETED",
      );
    }

    // 2. RR-023: Early-pruning reset-password concurrent against DELETE across 6 users
    //    (3 users under passwordHistory(3)->(2) pruning 2->1; 3 users under passwordHistory(3)->(1) pruning 2->0)
    await adminWrite("PUT", "", { passwordPolicy: "passwordHistory(3)" }, 204);
    const pruneUsers = [];
    for (let i = 0; i < 6; i++) {
      const uname = "sec-race-reset-del-" + i;
      const res = await adminWrite("POST", "/users", {
        username: uname, enabled: true, emailVerified: true, firstName: "ResetRace", lastName: String(i), email: uname + "@example.test",
      }, 201);
      const id = new URL(res.headers.get("location")).pathname.split("/").pop();
      await adminWrite("PUT", "/users/" + id + "/reset-password", { type: "password", value: "HistInit#1!", temporary: false }, 204);
      await adminWrite("PUT", "/users/" + id + "/reset-password", { type: "password", value: "HistInit#2!", temporary: false }, 204);
      await adminWrite("PUT", "/users/" + id + "/reset-password", { type: "password", value: "HistInit#3!", temporary: false }, 204);
      pruneUsers.push({ id, uname, policy: i < 3 ? "passwordHistory(2)" : "passwordHistory(1)" });
      manifest.resetPrune.push(id);
    }
    let pruneResetWonCount = 0;
    for (let i = 0; i < pruneUsers.length; i++) {
      const u = pruneUsers[i];
      await adminWrite("PUT", "", { passwordPolicy: u.policy }, 204);
      const [resetRes, delRes] = await Promise.all([
        adminRequest(adminUrl + "/users/" + u.id + "/reset-password", {
          method: "PUT",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ type: "password", value: "HistPrune#4!", temporary: false }),
        }),
        (async () => {
          // Stagger delete slightly on selected users so the suite deterministically covers BOTH
          // competing reset-password winning (real prune + SESSIONS_REVOKED before DELETE) AND DELETE winning!
          const delayMs = i === 2 || i === 5 ? 60 : staggers[i];
          if (delayMs > 0) await sleep(delayMs);
          return adminRequest(adminUrl + "/users/" + u.id, { method: "DELETE" });
        })(),
      ]);
      assert.ok(delRes.status === 204 || delRes.status === 404,
        "RR-023 reset-password/DELETE race DELETE on " + u.uname + " returned unexpected HTTP " + delRes.status);
      await assertConcurrentWriterStatus("RR-023 PUT /reset-password", u.uname, u.id, resetRes.status, delRes.status);
      if (resetRes.status === 204) pruneResetWonCount++;
      const check = await adminRequest(adminUrl + "/users/" + u.id, { method: "GET" });
      if (check.status === 200) {
        await adminWrite("DELETE", "/users/" + u.id, undefined, 204);
      } else {
        assert.equal(check.status, 404);
      }
      await waitFor(
        async () => (await securityEventsLog()).filter(e => e.claims.subject === u.id && e.claims.eventType === "ACCOUNT_DELETED" && e.status === 200),
        list => list.length === 2,
        "RR-023 reset-password/DELETE race user " + u.uname + " reached ACCOUNT_DELETED",
      );
    }
    assert.ok(pruneResetWonCount >= 1, "RR-023 early-pruning race must observe at least 1 competing reset-password commit");

    // 3. RR-025: Deferred credential-update reset-password (no passwordHistory policy) concurrent against DELETE across 6 users
    await adminWrite("PUT", "", { passwordPolicy: "" }, 204);
    let deferResetWonCount = 0;
    for (let i = 0; i < 6; i++) {
      const uname = "sec-race-defer-" + i;
      const res = await adminWrite("POST", "/users", {
        username: uname, enabled: true, emailVerified: true, firstName: "DeferRace", lastName: String(i), email: uname + "@example.test",
      }, 201);
      const id = new URL(res.headers.get("location")).pathname.split("/").pop();
      await adminWrite("PUT", "/users/" + id + "/reset-password", { type: "password", value: "DeferInit#1!", temporary: false }, 204);
      manifest.resetDefer.push(id);
      const [resetRes, delRes] = await Promise.all([
        adminRequest(adminUrl + "/users/" + id + "/reset-password", {
          method: "PUT",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ type: "password", value: "DeferNext#2!", temporary: false }),
        }),
        (async () => {
          const delayMs = i === 2 || i === 5 ? 60 : staggers[i];
          if (delayMs > 0) await sleep(delayMs);
          return adminRequest(adminUrl + "/users/" + id, { method: "DELETE" });
        })(),
      ]);
      assert.ok(delRes.status === 204 || delRes.status === 404,
        "RR-025 deferred reset/DELETE race DELETE on " + uname + " returned unexpected HTTP " + delRes.status);
      await assertConcurrentWriterStatus("RR-025 PUT /reset-password", uname, id, resetRes.status, delRes.status);
      if (resetRes.status === 204) deferResetWonCount++;
      const check = await adminRequest(adminUrl + "/users/" + id, { method: "GET" });
      if (check.status === 200) {
        await adminWrite("DELETE", "/users/" + id, undefined, 204);
      } else {
        assert.equal(check.status, 404);
      }
      await waitFor(
        async () => (await securityEventsLog()).filter(e => e.claims.subject === id && e.claims.eventType === "ACCOUNT_DELETED" && e.status === 200),
        list => list.length === 2,
        "RR-025 deferred reset/DELETE race user " + uname + " reached ACCOUNT_DELETED",
      );
    }
    assert.ok(deferResetWonCount >= 1, "RR-025 deferred-update race must observe at least 1 competing reset-password commit");

    writeFileSync(manifestPath, JSON.stringify(manifest), "utf8");
    pass("RR-020/023/024/025 live concurrency suite (18 users: 3-way PUT/logout/DELETE + early-pruning reset/DELETE + deferred reset/DELETE) verified with strict upstream-500 boundary & zero deadlocks");
  } finally {
    await adminWrite("PUT", "", { passwordPolicy: "" }, 204);
  }
}

try {
  if (process.argv[2] === "--production-captcha") await verifyProductionCaptcha();
  else if (process.argv[2] === "--replay-delivery") await verifyReplayDelivery(process.argv[3]);
  else if (process.argv[2] === "--setup-stale-pwdhist") await verifyStalePwdHistSetup();
  else if (process.argv[2] === "--verify-stale-rollback") await verifyStaleRollback(process.argv[3]);
  else if (process.argv[2] === "--verify-stale-cycle") await verifyStaleCycle(process.argv[3], process.argv[4]);
  else if (process.argv[2] === "--setup-prune-ctrl") await verifyPruneControlSetup(process.argv[3]);
  else if (process.argv[2] === "--exec-prune-ctrl") await verifyPruneControlExecute(process.argv[3], process.argv[4]);
  else if (process.argv[2] === "--verify-concurrency-suite") await verifyConcurrencySuite(process.argv[3]);
  else if (process.argv[2] === "--verify-rollback") await verifyRollbackZeroEvent();
  else if (process.argv[2] === "--verify-broken-config-abort") await verifyBrokenConfigAbort();
  else await verifySandbox();
} finally {
  await browser.close();
}
