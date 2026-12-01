// Temporary backport of CVE-2026-138148.
// Upstream: https://github.com/micromatch/picomatch/commit/838c9d791cbd0e7c92e858f71ae38f6597416c09
// Keep version-based advisory reporting enabled. Remove when compatible fixed releases exist.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../", import.meta.url));
const checkOnly = process.argv.includes("--check");
const sha = (data) => createHash("sha256").update(data).digest("hex");
const known = {
  "2.3.2": ["3a91656f440069aa8f8e15c9d695b9f6b2209df1eab2be8127c72cbcca45ff5f", "df51de0d36e9d496da43f32dedc118a324adcc4b7f8378fae25cfee18a45fa43"],
  "4.0.4": ["ce57c04e04994b83e2ca566170fa192e6fe19d710bea6da00ce2f76d01c0dea4", "8b0c4651e6b32720f099fe20a6a2fd75e92a2cb8a42cedfa4d447429d713f724"],
  "4.0.7": ["4e1e05447668aa1e94366c5516a2bcd8f5fff800cc92b1d0cd7d77703b8618c4", "a5f011fa9ee59a952c7bc7f2849e0daf6a0e6c2427ad8316c725a4a725022e69"],
};
const before = 'DOTS_SLASH : DOT_LITERAL}).)*?)';
const after = 'DOTS_SLASH : DOT_LITERAL})[\\\\s\\\\S])*?)';
const lock = JSON.parse(readFileSync(resolve(root, "package-lock.json"), "utf8"));
const packages = Object.entries(lock.packages).filter(([path]) => path.endsWith("/picomatch"));
assert.ok(packages.length > 0, "Review the temporary patch when Picomatch is removed");
const require = createRequire(import.meta.url);
for (const [path, entry] of packages) {
  assert.match(path, /^node_modules\/(?:@?[\w.-]+\/)*picomatch$/);
  const hashes = known[entry.version];
  assert.ok(hashes, "Review new Picomatch version " + entry.version + " before building");
  const dir = resolve(root, path);
  const installed = JSON.parse(readFileSync(resolve(dir, "package.json"), "utf8"));
  assert.equal(installed.name, "picomatch");
  assert.equal(installed.version, entry.version);
  const file = resolve(dir, "lib/parse.js");
  const source = readFileSync(file, "utf8");
  const hash = sha(source);
  if (hash !== hashes[1]) {
    assert.equal(hash, hashes[0], "Unexpected Picomatch source: " + path);
    assert.ok(!checkOnly, "Picomatch backport missing: " + path);
    assert.equal(source.split(before).length, 3);
    const patched = source.replaceAll(before, after);
    assert.equal(sha(patched), hashes[1]);
    writeFileSync(file, patched);
  }
  const pm = require(dir);
  const cases = [
    ["hello\nworld", "**"], ["foo/hello\nworld", "**/*"],
    ["foo\nbar/bar", "**/bar"], ["foo\nbar/baz\nqux", "**/**"],
    ["hello\rworld", "**"], ["foo/hello\r\nworld", "**/*"],
    ["foo\rbar/bar", "**/bar"], ["hello\u2028world", "**"], ["hello\u2029world", "**"],
  ];
  for (const fastpaths of [true, false]) {
    for (const [input, pattern] of cases) assert.ok(pm.isMatch(input, pattern, { fastpaths }), path + ": globstar regression");
    assert.ok(pm.isMatch("normal/file", "**", { fastpaths }));
    assert.ok(!pm.isMatch(".hidden/file", "**", { fastpaths }));
    assert.ok(pm.isMatch(".hidden/file", "**", { fastpaths, dot: true }));
    assert.ok(!pm.isMatch("normal/file", "**/other", { fastpaths }));
  }
  console.log("Verified Picomatch backport " + path + " (" + entry.version + ")");
}
