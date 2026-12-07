import ts from "typescript";

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

const libDir = path.dirname(fileURLToPath(import.meta.url));
function loadNavigation(initialHref = "https://artex.local/function/tasks?tab=current") {
  const output = ts.transpileModule(fs.readFileSync(path.join(libDir, "navigation.ts"), "utf8"), {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
  }).outputText;
  const pushed = [];
  const replaced = [];
  const events = [];
  const win = {
    location: new URL(initialHref),
    history: {
      pushState(_state, _title, url) {
        const next = new URL(String(url), win.location.href);
        pushed.push(next.href);
        win.location = next;
      },
      replaceState(_state, _title, url) {
        const next = new URL(String(url), win.location.href);
        replaced.push(next.href);
        win.location = next;
      },
    },
    dispatchEvent(ev) {
      events.push(ev.type);
    },
  };
  const exports = {};
  vm.runInNewContext(output, { exports, window: win, URL, URLSearchParams, Event });
  return { mod: exports, win, pushed, replaced, events };
}

test("readQuery respects fallback and allowed whitelist", () => {
  const { mod } = loadNavigation();
  assert.equal(mod.readQuery("?tab=findings", "tab", "sessions", ["sessions", "findings"]), "findings");
  assert.equal(mod.readQuery("?tab=invalid", "tab", "sessions", ["sessions", "findings"]), "sessions");
  assert.equal(mod.readQuery("", "tab", "sessions", ["sessions", "findings"]), "sessions");
  assert.equal(mod.readQuery("?q=foo", "q", ""), "foo");
});

test("updateQuery pushes/replaces history and skips no-op updates", () => {
  const { mod, win, pushed, replaced, events } = loadNavigation();
  mod.updateQuery({ tab: "current" });
  assert.equal(pushed.length, 0);
  assert.equal(events.length, 0);

  mod.updateQuery({ tab: "archived" });
  assert.equal(pushed.length, 1);
  assert.equal(win.location.search, "?tab=archived");
  assert.deepEqual(events, [mod.NAVIGATION_EVENT]);

  mod.updateQuery({ tab: null }, "replace");
  assert.equal(replaced.length, 1);
  assert.equal(win.location.search, "");
});

test("findingReturnHref encodes task id or falls back to findings list", () => {
  const { mod } = loadNavigation();
  assert.equal(mod.findingReturnHref("42"), "/function/tasks/detail?id=42&tab=findings");
  assert.equal(mod.findingReturnHref(null), "/function/findings");
});
