import test from "node:test";
import assert from "node:assert/strict";
import { closeSnipPanel, observeSnipPanel, readSnipPanel } from "../src/lib/secure/snipPanel.js";

const report = (...ids) => ({ enabled: true, manager: true, stale: false, snips: ids.map((id) => ({ id })) });
const baseline = () => observeSnipPanel(readSnipPanel(null), report("SNIP-0007", "SNIP-0008"));

test("close hides only the panel; unchanged snapshots and existing proposal updates do not reopen", () => {
  const closed = closeSnipPanel(baseline());
  assert.equal(closed.closed, true);
  const updated = report("SNIP-0008", "SNIP-0007");
  updated.snips[0].closed = true;
  assert.equal(observeSnipPanel(closed, updated), closed);
  assert.equal(observeSnipPanel(closed, report("SNIP-0008")), closed);
  assert.equal(observeSnipPanel(closed, report("SNIP-0007", "SNIP-0008")), closed);
});

test("a new ID reopens even at the same proposal count, once per new ID", () => {
  const closed = closeSnipPanel(baseline());
  const opened = observeSnipPanel(closed, report("SNIP-0008", "SNIP-0009"));
  assert.equal(opened.closed, false);
  assert.deepEqual(opened.seen, ["SNIP-0007", "SNIP-0008", "SNIP-0009"]);
  const closedAgain = closeSnipPanel(opened);
  assert.equal(observeSnipPanel(closedAgain, report("SNIP-0009")), closedAgain);
});

test("closing before the initial snapshot stays closed until a genuinely new proposal arrives", () => {
  const closed = closeSnipPanel(readSnipPanel(null));
  const initial = observeSnipPanel(closed, report("SNIP-0007"));
  assert.equal(initial.closed, true);
  assert.equal(observeSnipPanel(initial, report("SNIP-0007", "SNIP-0008")).closed, false);
});

test("cached, invalid and unauthorised reports never reopen the panel", () => {
  const closed = closeSnipPanel(baseline());
  const fresh = report("SNIP-0009");
  for (const invalid of [null, { ...fresh, stale: true }, { ...fresh, manager: false }, { ...fresh, enabled: false }, { ...fresh, snips: null }]) {
    assert.equal(observeSnipPanel(closed, invalid), closed);
  }
  assert.equal(observeSnipPanel(closed, fresh).closed, false);
});

test("closing survives reload; malformed storage falls back to the visible panel", () => {
  const closed = closeSnipPanel(baseline());
  assert.deepEqual(readSnipPanel(JSON.stringify(closed)), closed);
  assert.deepEqual(readSnipPanel("invalid"), { closed: false, seen: null });
  assert.deepEqual(readSnipPanel('{"closed":true,"seen":[1]}'), { closed: false, seen: null });
});
