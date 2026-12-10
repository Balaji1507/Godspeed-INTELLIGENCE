import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import test from "node:test";

const cliPath = fileURLToPath(new URL("../bin/godspeed.js", import.meta.url));

function runCli(...args) {
  return spawnSync(process.execPath, [cliPath, ...args], { encoding: "utf8" });
}

test("prints help without requiring a target", () => {
  const result = runCli("--help");

  assert.equal(result.status, 0);
  assert.match(result.stdout, /authorized passive domain lookup/);
});

test("requires explicit authorization before looking up a target", () => {
  const result = runCli("investigate", "--target", "example.com");

  assert.equal(result.status, 1);
  assert.match(result.stderr, /Authorization confirmation required/);
});

test("rejects localhost before making network requests", () => {
  const result = runCli(
    "investigate",
    "--target",
    "localhost",
    "--authorized",
  );

  assert.equal(result.status, 1);
  assert.match(result.stderr, /Localhost targets are not allowed/);
});
