import test from "node:test";
import assert from "node:assert/strict";
import { FakeWorld } from "./support/fakeBase44.mjs";
import { runAction } from "../base44/shared/http.ts";
import { adminActions } from "../base44/shared/handlers/safety.ts";
import { clearReadOnlyCache, guardWrites } from "../base44/shared/readOnly.ts";
import { runMaintenance } from "../base44/shared/maintenance.ts";

const setup = () => {
  clearReadOnlyCache();
  const world = new FakeWorld();
  const owner = { id: world.newId(), email: "owner@example.test", role: "admin", site_owner: true };
  const admin = { id: world.newId(), email: "admin@example.test", role: "admin", site_owner: false };
  const call = async (user, body) => {
    const res = await runAction(world.clientFor(user), JSON.stringify(body), adminActions, { trustPlatformUser: true });
    return { status: res.status, data: await res.json() };
  };
  return { world, owner, admin, call };
};

test("only the host owner can switch the site to read-only, and the notice is kept short", async () => {
  const { owner, admin, call } = setup();
  assert.equal((await call(admin, { action: "site_read_only_set", on: true })).status, 403);
  assert.equal((await call(owner, { action: "site_read_only_set", on: "yes" })).status, 400);
  assert.equal((await call(owner, { action: "site_read_only_set", on: true, message: "x".repeat(301) })).status, 400);
  const r = await call(owner, { action: "site_read_only_set", on: true, message: "Moving house." });
  assert.equal(r.status, 200, JSON.stringify(r.data));
  const g = await call(admin, { action: "site_read_only_get" });
  assert.equal(g.data.read_only, true);
  assert.equal(g.data.message, "Moving house.");
  clearReadOnlyCache();
});

test("while read-only, writes are refused with the notice, reads work, and the owner can turn it off", async () => {
  const { world, owner, call } = setup();
  await call(owner, { action: "site_read_only_set", on: true, message: "Moving house." });
  // A write through any action fails with READ_ONLY and the notice.
  const write = await call(owner, { action: "site_domain_upsert", rule: { domain: "bad.example", severity: "suspend" } });
  assert.equal(write.status, 503);
  assert.equal(write.data.code, "READ_ONLY");
  assert.equal(write.data.error, "Moving house.");
  assert.equal(world.rows("SiteDomainRule").length, 0);
  // Reads still work.
  assert.equal((await call(owner, { action: "site_policy_get" })).status, 200);
  // Turning it off is the one write allowed.
  assert.equal((await call(owner, { action: "site_read_only_set", on: false })).status, 200);
  assert.equal((await call(owner, { action: "site_domain_upsert", rule: { domain: "bad.example", severity: "suspend" } })).status, 200);
  assert.equal(world.rows("SiteDomainRule").length, 1);
  clearReadOnlyCache();
});

test("the guard refuses every kind of write but leaves reads and the site policy alone", async () => {
  const calls = [];
  const handle = (name) => ({
    filter: async () => { calls.push(`${name}.filter`); return []; },
    create: async () => { calls.push(`${name}.create`); return {}; },
  });
  const client = { entities: { Message: handle("Message"), SitePolicy: handle("SitePolicy") }, auth: { me: async () => null } };
  client.asServiceRole = client;
  const g = guardWrites(client, "Closed.");
  await g.entities.Message.filter({});
  await assert.rejects(g.entities.Message.create({}), (e) => e.code === "READ_ONLY" && e.status === 503 && e.message === "Closed.");
  await assert.rejects(g.asServiceRole.entities.Message.create({}), (e) => e.code === "READ_ONLY");
  for (const m of ["update", "delete", "bulkCreate", "bulkUpdate", "updateMany", "deleteMany", "upsert"]) {
    await assert.rejects(g.entities.Message[m]({}), (e) => e.code === "READ_ONLY");
  }
  await g.entities.SitePolicy.create({});
  assert.deepEqual(calls, ["Message.filter", "SitePolicy.create"]);
  assert.equal(await g.auth.me(), null);
});

test("scheduled maintenance waits while the site is read-only", async () => {
  const { world, owner, call } = setup();
  await call(owner, { action: "site_read_only_set", on: true });
  const res = await runMaintenance(world.clientFor(null).asServiceRole, "expire", new Date());
  assert.equal((await res.json()).skipped, "read-only");
  clearReadOnlyCache();
});
