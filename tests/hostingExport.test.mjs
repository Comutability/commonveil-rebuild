import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { FakeWorld } from "./support/fakeBase44.mjs";
import { runAction } from "../base44/shared/http.ts";
import { adminActions } from "../base44/shared/handlers/safety.ts";
import { clearReadOnlyCache } from "../base44/shared/readOnly.ts";
import { NOT_EXPORTED, exportEntities } from "../base44/shared/handlers/exportData.ts";
import { buildExport, canonical, entityHash, tar } from "../src/lib/hostingExport.js";

// The same records and expected hash are checked by the import's tests
// (rust/commonveil-server/tests/import_base44.rs), so both sides hash alike.
const VECTOR = {
  records: [
    { id: "b2", body: "café ✓", n: 2.0, nested: { z: 1, a: [true, null, 1.5] } },
    { id: "a1", file_uri: "private/one", size: 3, "é": "x", Z: "upper" },
  ],
  files: { "private/one": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08" },
};

test("canonical JSON sorts keys and drops spaces, as the import does", () => {
  assert.equal(canonical({ b: 1, a: [1, { d: "x", c: null }], "é": 2.0, Z: true }), '{"Z":true,"a":[1,{"c":null,"d":"x"}],"b":1,"é":2}');
});

test("the entity hash is the one the import expects", async () => {
  const h = await entityHash("Attachment", VECTOR.records, (u) => VECTOR.files[u]);
  assert.equal(h, "8eda5df938c5280cdfac3fc01b833a6054b0aed99dbd170d400d73ab5ab24963");
});

test("the archive unpacks with tar into the folder the import reads", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "cv-export-"));
  const bytes = new TextEncoder().encode("hello");
  return tar([{ name: "files/abc", bytes }, { name: "manifest.json", bytes: new TextEncoder().encode("{}") }]).arrayBuffer().then((buf) => {
    fs.writeFileSync(path.join(dir, "e.tar"), Buffer.from(buf));
    execFileSync("tar", ["-xf", "e.tar"], { cwd: dir });
    assert.equal(fs.readFileSync(path.join(dir, "files/abc"), "utf8"), "hello");
    assert.equal(fs.readFileSync(path.join(dir, "manifest.json"), "utf8"), "{}");
  });
});

test("only the host owner can export, only while read-only, and sessions are left out", async () => {
  clearReadOnlyCache();
  const world = new FakeWorld();
  const owner = { id: world.newId(), email: "owner@example.test", role: "admin", site_owner: true };
  const admin = { id: world.newId(), email: "admin@example.test", role: "admin", site_owner: false };
  const call = async (user, body) => {
    const res = await runAction(world.clientFor(user), JSON.stringify(body), adminActions, { trustPlatformUser: true });
    return { status: res.status, data: await res.json() };
  };
  assert.equal((await call(owner, { action: "site_export_list" })).data.code, "NOT_READ_ONLY");
  await call(owner, { action: "site_read_only_set", on: true });
  assert.equal((await call(admin, { action: "site_export_list" })).status, 403);
  for (const name of ["CvRefresh", "CvChallenge"]) assert.ok(NOT_EXPORTED.includes(name) && !exportEntities().includes(name));
  assert.equal((await call(owner, { action: "site_export_page", entity: "CvRefresh", skip: 0 })).status, 400);
  assert.equal((await call(owner, { action: "site_export_page", entity: "SitePolicy", skip: -1 })).status, 400);

  // The whole export, through the same actions the browser uses.
  const owned = async (action, body) => {
    const r = await call(owner, { action, ...body });
    if (r.status !== 200) throw new Error(JSON.stringify(r.data));
    return r.data;
  };
  const { manifest } = await buildExport(owned, async () => new ArrayBuffer(0));
  assert.equal(manifest.SitePolicy.count, 1);
  assert.ok(!("CvRefresh" in manifest));
  clearReadOnlyCache();
});
