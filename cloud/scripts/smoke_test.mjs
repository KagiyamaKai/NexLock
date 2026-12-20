// End-to-end HTTP contract smoke test for the NEXLOCK cloud backend.
//
// Usage: node scripts/smoke_test.mjs http://127.0.0.1:8787
//   (run from the cloud/ directory, or pass any base URL)
//
// Uses global fetch (Node 18+, no npm packages). Creates unique throwaway
// accounts named nexlock-e2e-*@example.com per run; remove them afterwards
// with `cargo run --release --example prune_test_users`.

const base = (process.argv[2] || "http://127.0.0.1:8787").replace(/\/$/, "");
const stamp = Date.now().toString(36) + Math.random().toString(36).slice(2, 8);
const email = `nexlock-e2e-${stamp}@example.com`;
const password = `Nx!${stamp}#E2e9`;
let failures = 0;
const uuid = () => crypto.randomUUID();

function check(name, cond, detail) {
  if (cond) {
    console.log(`ok   ${name}`);
  } else {
    failures++;
    console.log(`FAIL ${name} ${detail ?? ""}`);
  }
}

async function req(method, path, { token, body } = {}) {
  const headers = { Accept: "application/json" };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (token) headers.Authorization = `Bearer ${token}`;
  const res = await fetch(base + path, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  let json = null;
  try {
    json = await res.json();
  } catch {
    // ignore non-json
  }
  return { status: res.status, json };
}

async function main() {
  // health
  const health = await req("GET", "/health");
  check("health 200", health.status === 200, JSON.stringify(health));
  check("health db ok", health.json?.database === "ok", JSON.stringify(health.json));

  // unknown route
  const nf = await req("GET", "/nope");
  check("unknown route 404", nf.status === 404, String(nf.status));

  // validation
  const badEmail = await req("POST", "/v1/auth/register", { body: { email: "nope", password } });
  check("register rejects bad email (400)", badEmail.status === 400, String(badEmail.status));
  const badPw = await req("POST", "/v1/auth/register", { body: { email, password: "short" } });
  check("register rejects short password (400)", badPw.status === 400, String(badPw.status));

  // register
  const reg = await req("POST", "/v1/auth/register", { body: { email, password } });
  check("register 201", reg.status === 201, JSON.stringify(reg));
  const a = reg.json || {};
  check("register returns tokens", typeof a.accessToken === "string" && typeof a.refreshToken === "string");
  check("register returns userId/email", typeof a.userId === "string" && a.email === email);
  check("register access != refresh", a.accessToken !== a.refreshToken);

  // duplicate register
  const dup = await req("POST", "/v1/auth/register", { body: { email, password } });
  check("duplicate register 409", dup.status === 409, String(dup.status));

  // wrong login
  const badLogin = await req("POST", "/v1/auth/login", { body: { email, password: "WrongPassword123!" } });
  check("wrong login 401", badLogin.status === 401, String(badLogin.status));
  const unknownLogin = await req("POST", "/v1/auth/login", { body: { email: `nobody-${stamp}@example.com`, password } });
  check("unknown login 401", unknownLogin.status === 401, String(unknownLogin.status));

  // login (case-insensitive email)
  const login = await req("POST", "/v1/auth/login", { body: { email: email.toUpperCase(), password } });
  check("login 200", login.status === 200, JSON.stringify(login));
  const token = login.json?.accessToken;
  check("login returns access token", typeof token === "string");

  // refresh
  const refreshed = await req("POST", "/v1/auth/refresh", { body: { refreshToken: a.refreshToken } });
  check("refresh 200", refreshed.status === 200 && typeof refreshed.json?.accessToken === "string", JSON.stringify(refreshed));
  const refreshWithAccess = await req("POST", "/v1/auth/refresh", { body: { refreshToken: a.accessToken } });
  check("access token rejected as refresh token (401)", refreshWithAccess.status === 401, String(refreshWithAccess.status));

  // auth required
  const noAuth = await req("POST", "/v1/sync/push", { body: { deviceId: "d1", events: [] } });
  check("push without token 401", noAuth.status === 401, String(noAuth.status));
  const withRefresh = await req("POST", "/v1/sync/push", { token: a.refreshToken, body: { deviceId: "d1", events: [] } });
  check("push with refresh token 401", withRefresh.status === 401, String(withRefresh.status));

  // push
  const t0 = new Date(Date.now() - 60000).toISOString();
  const t1 = new Date(Date.now() - 30000).toISOString();
  const t2 = new Date(Date.now() - 10000).toISOString();
  const ev = (i, entityType, entityId, op, payload, ts) => ({
    eventId: i,
    entityType,
    entityId,
    operation: op,
    payload,
    clientUpdatedAt: ts,
  });
  const e1 = uuid(), e2 = uuid(), e3 = uuid(), e4 = uuid(), e5 = uuid();
  const push = await req("POST", "/v1/sync/push", {
    token,
    body: {
      deviceId: "device-a",
      events: [
        ev(e1, "security_event", "1", "create", { eventType: "login_success" }, t1),
        ev(e2, "protected_app", "5", "create", { name: "Notepad" }, t1),
        ev(e3, "account_settings", "1", "update", { theme: "dark" }, t1),
        ev(e4, "security_event", "2", "create", { eventType: "app_unlocked" }, t2),
        ev(e5, "protected_app", "5", "update", { name: "Notepad+" }, t0), // older than e2 for same entity -> conflict
      ],
    },
  });
  check("push 200", push.status === 200, JSON.stringify(push));
  const acks = push.json?.acks || [];
  const ack = (id) => acks.find((x) => x.eventId === id);
  check("push returns 5 acks", acks.length === 5, String(acks.length));
  check("e1 accepted", ack(e1)?.status === "accepted" && ack(e1)?.serverSequence > 0 && ack(e1)?.conflict === false, JSON.stringify(ack(e1)));
  check("e2 accepted", ack(e2)?.status === "accepted", JSON.stringify(ack(e2)));
  check("e3 accepted", ack(e3)?.status === "accepted", JSON.stringify(ack(e3)));
  check("e4 accepted", ack(e4)?.status === "accepted", JSON.stringify(ack(e4)));
  check("e5 older event flagged conflict", ack(e5)?.status === "conflict" && ack(e5)?.conflict === true, JSON.stringify(ack(e5)));
  const seq1 = ack(e1)?.serverSequence;

  // idempotent re-push
  const pushAgain = await req("POST", "/v1/sync/push", {
    token,
    body: {
      deviceId: "device-a",
      events: [
        ev(e1, "security_event", "1", "create", { eventType: "login_success" }, t1),
        ev(e5, "protected_app", "5", "update", { name: "Notepad+" }, t0),
      ],
    },
  });
  const ack2 = (id) => (pushAgain.json?.acks || []).find((x) => x.eventId === id);
  check("re-push e1 duplicate with same sequence", ack2(e1)?.status === "duplicate" && ack2(e1)?.serverSequence === seq1, JSON.stringify(ack2(e1)));
  check("re-push e5 duplicate keeps conflict flag", ack2(e5)?.status === "duplicate" && ack2(e5)?.conflict === true, JSON.stringify(ack2(e5)));

  // malformed event
  const badEv = await req("POST", "/v1/sync/push", {
    token,
    body: { deviceId: "d", events: [{ eventId: "not-a-uuid", entityType: "x", entityId: "y", operation: "create", payload: {}, clientUpdatedAt: t1 }] },
  });
  check("push rejects non-uuid eventId (400)", badEv.status === 400, String(badEv.status));
  const badTs = await req("POST", "/v1/sync/push", {
    token,
    body: { deviceId: "d", events: [{ eventId: uuid(), entityType: "x", entityId: "y", operation: "create", payload: {}, clientUpdatedAt: "yesterday" }] },
  });
  check("push rejects bad timestamp (400)", badTs.status === 400, String(badTs.status));

  // pull all
  const pull = await req("POST", "/v1/sync/pull", { token, body: { deviceId: "device-b", afterSequence: 0, limit: 100 } });
  check("pull 200", pull.status === 200, JSON.stringify(pull));
  const items = pull.json?.items || [];
  check("pull returns 5 stored events", items.length === 5, String(items.length));
  const sequences = items.map((i) => i.serverSequence);
  check("pull sequences ascending", sequences.every((s, i) => i === 0 || s > sequences[i - 1]), JSON.stringify(sequences));
  check("pull nextSequence == max", pull.json?.nextSequence === Math.max(...sequences), JSON.stringify({ next: pull.json?.nextSequence, max: Math.max(...sequences) }));
  check("pull hasMore false", pull.json?.hasMore === false, String(pull.json?.hasMore));
  const pulledE1 = items.find((i) => i.eventId === e1);
  check("pulled e1 payload intact", pulledE1?.payload?.eventType === "login_success" && pulledE1?.operation === "create", JSON.stringify(pulledE1));

  // pagination
  const page1 = await req("POST", "/v1/sync/pull", { token, body: { deviceId: "device-b", afterSequence: 0, limit: 2 } });
  check("pull limit=2 returns 2 + hasMore", (page1.json?.items || []).length === 2 && page1.json?.hasMore === true, JSON.stringify(page1.json));
  const page2 = await req("POST", "/v1/sync/pull", { token, body: { deviceId: "device-b", afterSequence: page1.json?.nextSequence, limit: 2 } });
  const page3 = await req("POST", "/v1/sync/pull", { token, body: { deviceId: "device-b", afterSequence: page2.json?.nextSequence, limit: 2 } });
  const allIds = [...(page1.json?.items || []), ...(page2.json?.items || []), ...(page3.json?.items || [])].map((i) => i.eventId);
  check("pagination covers all 5 without overlap", new Set(allIds).size === 5 && allIds.length === 5, JSON.stringify(allIds));
  check("last page hasMore false", page3.json?.hasMore === false, JSON.stringify(page3.json));

  // after cursor
  const tail = await req("POST", "/v1/sync/pull", { token, body: { deviceId: "device-b", afterSequence: pull.json?.nextSequence, limit: 10 } });
  check("pull after max returns empty", (tail.json?.items || []).length === 0 && tail.json?.hasMore === false, JSON.stringify(tail.json));

  // isolation: second user cannot see first user's events
  const email2 = `nexlock-e2e-${stamp}-b@example.com`;
  const reg2 = await req("POST", "/v1/auth/register", { body: { email: email2, password } });
  check("second user register 201", reg2.status === 201, JSON.stringify(reg2));
  const token2 = reg2.json?.accessToken;
  const pull2 = await req("POST", "/v1/sync/pull", { token: token2, body: { deviceId: "x", afterSequence: 0, limit: 100 } });
  check("second user sees no events from first user", (pull2.json?.items || []).length === 0, JSON.stringify(pull2.json));
  const push2 = await req("POST", "/v1/sync/push", {
    token: token2,
    body: { deviceId: "device-b", events: [ev(uuid(), "security_event", "1", "create", { eventType: "login_success" }, t1)] },
  });
  check("same entity id for other user is accepted", push2.status === 200 && push2.json?.acks?.[0]?.status === "accepted", JSON.stringify(push2.json));
  // same client event id used by user2 also accepted (unique per user)
  const push2b = await req("POST", "/v1/sync/push", {
    token: token2,
    body: { deviceId: "device-b", events: [ev(e1, "security_event", "9", "create", {}, t2)] },
  });
  check("same event id for other user is accepted", push2b.status === 200 && push2b.json?.acks?.[0]?.status === "accepted", JSON.stringify(push2b.json));

  // batch size limit
  const tooMany = Array.from({ length: 101 }, () => ev(uuid(), "security_event", "1", "create", {}, t2));
  const big = await req("POST", "/v1/sync/push", { token, body: { deviceId: "d", events: tooMany } });
  check("push > 100 events rejected (400)", big.status === 400, String(big.status));

  console.log(failures === 0 ? "ALL PASSED" : `${failures} FAILED`);
  console.log(`TEST_USER=${email}`);
  process.exit(failures === 0 ? 0 : 1);
}

main().catch((e) => {
  console.error("E2E error:", e);
  process.exit(1);
});
