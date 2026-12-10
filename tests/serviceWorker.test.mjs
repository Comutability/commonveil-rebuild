// The service worker (public/sw.js), run with stand-ins for the browser: what a notification shows,
// where tapping it leads, quiet hours, and what it does (and doesn't) keep.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

const SOURCE = readFileSync(new URL("../public/sw.js", import.meta.url), "utf8");

const localTime = (hour, minute = 0) => new Date(2026, 11, 2, hour, minute).getTime();

function worker({ prefs = {}, windows = [], now = localTime(12) } = {}) {
  // Give the VM a fixed local clock, independent of the CI runner's time of day.
  class WorkerDate extends Date {
    constructor(...args) { super(...(args.length ? args : [now])); }
    static now() { return now; }
  }
  const handlers = {};
  const shown = [];
  const opened = [];
  const fakeIdb = {
    open() {
      const req = {};
      setTimeout(() => {
        req.result = { createObjectStore() {}, transaction: () => ({ objectStore: () => ({ get() { const g = {}; setTimeout(() => { g.result = prefs; g.onsuccess?.(); }); return g; } }) }) };
        req.onsuccess?.();
      });
      return req;
    },
  };
  const self = {
    location: { origin: "https://commonveil.online" },
    addEventListener: (type, fn) => (handlers[type] = fn),
    registration: {
      showNotification: async (title, options) => shown.push({ title, ...options, closed: false, close() { this.closed = true; } }),
      getNotifications: async ({ tag } = {}) => shown.filter((n) => !n.closed && (!tag || n.tag === tag)),
    },
    clients: { matchAll: async () => windows, openWindow: async (url) => opened.push(url), claim: async () => {} },
    skipWaiting() {},
  };
  const context = vm.createContext({ self, Date: WorkerDate, indexedDB: fakeIdb, caches: { open: async () => ({ addAll: async () => {}, put: async () => {}, keys: async () => [] }), keys: async () => [], match: async () => new Response("kept") }, navigator: {}, URL, Response, fetch: async () => new Response("") , setTimeout, console });
  vm.runInContext(SOURCE, context);
  const fire = async (type, event) => {
    let work = null;
    handlers[type]({ ...event, waitUntil: (p) => (work = p), respondWith: (p) => (event.responded = p) });
    await work;
  };
  return { handlers, shown, opened, fire };
}

const pushOf = (payload) => ({ data: { json: () => payload } });

test("a notification says only that there's something new", async () => {
  const w = worker();
  await w.fire("push", pushOf({ v: 1, k: "message", c: "one-time-code", m: "" }));
  assert.equal(w.shown.length, 1);
  const n = w.shown[0];
  assert.equal(n.title, "Commonveil");
  assert.equal(n.body, "New message");
  assert.equal(n.tag, "commonveil", "each replaces the last, so fewer are kept on the device");
  assert.equal(JSON.stringify(n.data), JSON.stringify({ c: "one-time-code" }), "nothing but the one-time code");
  assert.equal(n.silent, false);
  // Whatever a push might carry, only known words are ever shown.
  await w.fire("push", pushOf({ k: "message", body: "Meet at six", title: "From Ann" }));
  assert.equal(w.shown[1].body, "New message");
  assert.equal(w.shown[1].title, "Commonveil");
  await w.fire("push", { data: { json: () => { throw new Error("not JSON"); } } });
  assert.equal(w.shown[2].body, "New activity", "something unreadable still shows nothing in particular");
});

test("quiet hours and focus keep notifications silent", async () => {
  const cases = [
    ["daytime quiet hours", { quiet: true, quietFrom: 0, quietTo: 1439 }, localTime(12), true],
    ["exclusive quiet-hours end", { quiet: true, quietFrom: 0, quietTo: 1439 }, localTime(23, 59), false],
    ["overnight start", { quiet: true, quietFrom: 1320, quietTo: 420 }, localTime(22), true],
    ["overnight midnight", { quiet: true, quietFrom: 1320, quietTo: 420 }, localTime(0), true],
    ["overnight end", { quiet: true, quietFrom: 1320, quietTo: 420 }, localTime(7), false],
    ["disabled quiet hours", { quiet: false, quietFrom: 0, quietTo: 1439 }, localTime(12), false],
    ["empty quiet period", { quiet: true, quietFrom: 720, quietTo: 720 }, localTime(12), false],
    ["active focus", { focusUntil: localTime(13) }, localTime(12), true],
    ["expired focus", { focusUntil: localTime(12) }, localTime(12), false],
  ];
  for (const [label, prefs, now, expected] of cases) {
    const w = worker({ prefs, now });
    await w.fire("push", pushOf({ k: "message", c: "x" }));
    assert.equal(w.shown[0].silent, expected, label);
  }
});

test("tapping a notification opens the app with its code, or focuses an open window", async () => {
  const w = worker();
  let closed = false;
  await w.fire("notificationclick", { notification: { data: { c: "abc" }, close: () => (closed = true) } });
  assert.ok(closed);
  assert.equal(JSON.stringify(w.opened), JSON.stringify(["/app?push=abc"]));

  const posted = [];
  const open = { url: "https://commonveil.online/app/s/1", focus: async () => {}, postMessage: (m) => posted.push(m) };
  const w2 = worker({ windows: [open] });
  await w2.fire("notificationclick", { notification: { data: { c: "def" }, close() {} } });
  assert.equal(JSON.stringify(posted), JSON.stringify([{ type: "push-open", code: "def" }]));
  assert.equal(w2.opened.length, 0);
});

test("the worker never handles anything from the backend", () => {
  const w = worker();
  for (const path of ["/api/functions/messages", "/api/apps/1/functions/keys", "/cvp/v1/act", "/.well-known/commonveil", "/sw.js"]) {
    const event = { request: { method: "GET", url: `https://commonveil.online${path}`, mode: "cors" } };
    w.handlers.fetch({ ...event, respondWith: () => (event.responded = true) });
    assert.equal(event.responded, undefined, `${path} goes straight to the network, never kept`);
  }
  const post = { request: { method: "POST", url: "https://commonveil.online/assets/x.js", mode: "cors" } };
  w.handlers.fetch({ ...post, respondWith: () => (post.responded = true) });
  assert.equal(post.responded, undefined);
  const asset = { request: { method: "GET", url: "https://commonveil.online/assets/index-abc.js", mode: "cors" } };
  w.handlers.fetch({ ...asset, respondWith: () => (asset.responded = true) });
  assert.equal(asset.responded, true, "the app's own files are kept");
});


test("server activity obeys this browser's opaque channel levels without exposing message contents", async () => {
  const w = worker({ prefs: { pushLevels: { quietChannel: "mentions", ignoredChannel: "none", allChannel: "all" } } });
  await w.fire("push", pushOf({ k: "activity", m: "quietChannel", c: "one" }));
  assert.equal(w.shown[0].closed, true, "ordinary messages are hidden in mention-only channels");
  await w.fire("push", pushOf({ k: "mention", m: "quietChannel", c: "two" }));
  assert.equal(w.shown[1].closed, false, "an actual mention is visible in a mention-only channel");
  assert.equal(w.shown[1].body, "New activity", "the notification cannot expose the decrypted message");
  await w.fire("push", pushOf({ k: "mention", m: "ignoredChannel", c: "three" }));
  assert.equal(w.shown[2].closed, true, "muted channels hide even mention pushes");
  await w.fire("push", pushOf({ k: "activity", m: "allChannel", c: "four" }));
  assert.equal(w.shown[3].closed, false, "all-messages channels receive activity pushes");
  await w.fire("push", pushOf({ k: "mention", m: "unknownChannel", c: "five" }));
  assert.equal(w.shown[4].closed, true, "unknown channels default to quiet");
});
