// Admin API bodies are serialized JSON strings, so an authenticated retry can send the same request once.
export function createAdminRequest(issue, send = fetch, now = () => performance.now()) {
  let cached;
  let pending;

  async function grant() {
    if (cached && now() < cached.refreshAt) return cached;
    if (!pending) {
      const started = now();
      pending = issue().then(({ access_token, expires_in }) => {
        if (!access_token || !Number.isFinite(expires_in) || expires_in <= 0) throw new Error("Invalid admin token grant");
        cached = { token: access_token, refreshAt: started + (expires_in - 15) * 1000 };
        return cached;
      }).finally(() => { pending = undefined; });
    }
    return pending;
  }

  return async function request(url, options = {}) {
    const invoke = credentials => {
      const headers = new Headers(options.headers);
      headers.set("Authorization", "Bearer " + credentials.token);
      return send(url, { ...options, headers });
    };
    const first = await grant();
    const result = await invoke(first);
    if (result.status !== 401) return result;
    await result.body?.cancel();
    if (cached === first) cached = undefined;
    return invoke(await grant());
  };
}
