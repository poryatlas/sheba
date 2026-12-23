// Drive the exact fixture without a host. Deliberately return "Allow once" even
// when the UI has been cancelled, so a stale authorization cannot hide behind it.
import assert from "node:assert/strict";
import * as fs from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";
import { register } from "./pi-manual.mjs";

const root = fs.mkdtempSync(join(tmpdir(), "pi-manual-"));
after(() => fs.rmdirSync(root));
const name = "fixture-effect.txt";
const file = join(root, name);
const writeFactory = (cwd, { operations } = {}) => ({
  execute(id, args) { return operations.writeFile(join(cwd, args.path), args.content); },
});

function fixture(t, deadline) {
  fs.writeFileSync(file, "before", {flag: "wx"});
  t.after(() => fs.unlinkSync(file));
  const events = new Map(), tools = new Map(), prompts = [];
  register({
    on(event, fn) { events.set(event, fn); },
    registerTool(tool) { tools.set(tool.name, tool); },
  }, {
    createReadToolDefinition: writeFactory,
    createWriteToolDefinition: writeFactory,
    createEditToolDefinition: writeFactory,
  }, root, false, deadline);
  const ctx = {
    cwd: root, hasUI: true, mode: "tui",
    sessionManager: { getSessionId: () => "synthetic" },
    hasPendingMessages: () => false,
    ui: {
      select(title, choices, { signal }) {
        assert.deepEqual(choices, ["Deny", "Allow once"]);
        return new Promise(resolve => prompts.push({ signal, resolve }));
      },
    },
  };
  const event = name => events.get(name)({}, ctx);
  event("session_start");
  const call = (input, signal) => tools.get("approved_write")
    .execute(String(prompts.length), input, signal, undefined, ctx);
  return { ctx, prompts, call, event };
}

for (const change of [
  "session_shutdown", "session_before_switch", "session_before_fork", "session_before_tree",
  "model_select", "session_start", "session id", "cwd", "new intent", "cancel", "replace",
  "arguments", "expired", "lost UI",
]) {
  test("ignore late approval after " + change, async t => {
    const { ctx, prompts, call, event } = fixture(t, change === "expired" ? 10 : 2500);
    const input = {path: name, content: "after"};
    const controller = new AbortController();
    const result = call(input, controller.signal);
    assert.equal(prompts.length, 1);
    switch (change) {
      case "session id": ctx.sessionManager.getSessionId = () => "new"; break;
      case "cwd": ctx.cwd = join(root, "other"); break;
      case "new intent": ctx.hasPendingMessages = () => true; break;
      case "lost UI": ctx.hasUI = false; break;
      case "cancel": controller.abort(); break;
      case "replace":
        fs.writeFileSync(file + ".new", "before", {flag: "wx"});
        fs.renameSync(file + ".new", file);
        break;
      case "arguments": input.content = "different"; break;
      case "expired": await new Promise(resolve => setTimeout(resolve, 25)); break;
      default: event(change);
    }
    prompts[0].resolve("Allow once");
    await assert.rejects(result, /refused/);
    assert.equal(fs.readFileSync(file, "utf8"), "before");
  });
}

test("one outstanding decision, no transfer to a concurrent or repeated call", async t => {
  const { prompts, call } = fixture(t);
  const args = { path: name, content: "after" };
  const first = call(args);
  await assert.rejects(call(args), /refused/);
  assert.equal(prompts.length, 1);
  prompts[0].resolve("Allow once");
  await first;
  assert.equal(fs.readFileSync(file, "utf8"), "after");
  const next = call(args);
  assert.equal(prompts.length, 2);
  prompts[1].resolve("Deny");
  await assert.rejects(next, /refused/);
});

test("refuse links and undeclared paths before an approval dialog", async t => {
  const { prompts, call } = fixture(t);
  fs.renameSync(file, file + ".old");
  t.after(() => fs.unlinkSync(file + ".old"));
  fs.symlinkSync(file + ".old", file);
  for (const path of [name, "./" + name, "fixture.env", "../" + name]) {
    await assert.rejects(call({path, content:"after"}), /refused/);
  }
  assert.equal(prompts.length, 0);
  assert.equal(fs.readFileSync(file, "utf8"), "before");
});
