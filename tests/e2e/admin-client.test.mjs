import assert from "node:assert/strict";
import test from "node:test";
import { createAdminRequest } from "./admin-client.mjs";

for (const remaining of [59, 60]) {
  test(`renew 15 seconds before the reported ${remaining}s expiry and coalesce concurrent grants`, async () => {
    let grants = 0, time = 0;
    const request = createAdminRequest(async () => ({ access_token: String(++grants), expires_in: remaining }),
      async (_, { headers }) => new Response(headers.get("Authorization")), () => time);
    assert.equal(await (await request("/")).text(), "Bearer 1");
    time = (remaining - 15) * 1000 - 1;
    assert.equal(await (await request("/")).text(), "Bearer 1");
    time++;
    await Promise.all(Array.from({ length: 8 }, async () => assert.equal(await (await request("/")).text(), "Bearer 2")));
    assert.equal(grants, 2);
  });
}

test("one retry for 401 with identical payload; never retry 403", async () => {
  for (const code of [401, 403]) {
    let grants = 0, calls = 0;
    const request = createAdminRequest(async () => ({ access_token: String(++grants), expires_in: 60 }),
      async (_, options) => {
        assert.equal(options.method, "PUT");
        assert.equal(options.body, "{}");
        assert.equal(options.headers.get("Authorization"), "Bearer " + ++calls);
        return new Response(null, { status: code });
      });
    assert.equal((await request("/", { method: "PUT", body: "{}" })).status, code);
    assert.equal(calls, code === 401 ? 2 : 1);
    assert.equal(grants, calls);
  }
});
