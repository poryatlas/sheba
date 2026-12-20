// Synthetic Pi 1.10.0 experiment only. No registration in the release catalog.
// Keep the action set closed even when the fixture runs with a real shell.
import * as fs from "node:fs";
import { join } from "node:path";

const ALLOW = "Allow once";
const EFFECT = "fixture-effect.txt";
const COMMAND = "printf x >> command-count.txt";
const FLAGS = fs.constants;
const deny = () => { throw new Error("Fixture action refused"); };

function identity(info) {
  if (!info?.isFile() || info.nlink !== 1n || info.size > 4096n) deny();
  return [info.dev, info.ino, info.size, info.mtimeNs, info.ctimeNs].join("/");
}

function version(path) {
  const info = fs.lstatSync(path, { bigint: true, throwIfNoEntry: false });
  return info ? identity(info) : null;
}

function read(path, expected) {
  const fd = fs.openSync(path, FLAGS.O_RDONLY | FLAGS.O_NOFOLLOW);
  try {
    if (identity(fs.fstatSync(fd, { bigint: true })) !== expected) deny();
    return fs.readFileSync(fd);
  } finally {
    fs.closeSync(fd);
  }
}

function write(path, content, expected) {
  const create = expected === null ? FLAGS.O_EXCL | FLAGS.O_CREAT : 0;
  const fd = fs.openSync(path, FLAGS.O_WRONLY | FLAGS.O_NOFOLLOW | create, 0o600);
  try {
    if (expected !== null) {
      if (identity(fs.fstatSync(fd, { bigint: true })) !== expected) deny();
      fs.ftruncateSync(fd, 0);
    }
    fs.writeFileSync(fd, content);
  } finally {
    fs.closeSync(fd);
  }
}

export function register(pi, sdk, root, shell, limit = 2500) {
  let epoch;
  let pending;
  function invalidate() {
    epoch = undefined;
    pending?.abort();
  }
  pi.on("session_start", (_, ctx) => {
    invalidate();
    if (ctx.mode === "tui" && ctx.cwd === root) epoch = {};
  });
  for (const event of ["session_shutdown", "session_before_switch", "session_before_fork",
                       "session_before_tree", "model_select"]) pi.on(event, invalidate);

  const factories = {
    read: sdk.createReadToolDefinition,
    write: sdk.createWriteToolDefinition,
    edit: sdk.createEditToolDefinition,
  };
  if (shell) factories.bash = sdk.createBashToolDefinition;
  for (const [kind, factory] of Object.entries(factories)) {
    const native = factory(root);
    const name = "approved_" + kind;
    pi.registerTool({
      name, label: name, description: "Synthetic " + kind + " fixture only.",
      parameters: native.parameters, exposure: "model-only", executionMode: "sequential",
      async execute(id, input, signal, update, ctx) {
        const generation = epoch;
        const session = ctx.sessionManager.getSessionId();
        const request = JSON.stringify(input);
        const args = JSON.parse(request);
        const path = join(root, kind === "bash" ? "command-count.txt" : args.path);
        if (kind === "bash" ? args.command !== COMMAND :
            args.path !== EFFECT && !(kind === "read" && args.path === "ordinary.txt")) deny();
        const original = version(path);
        function check() {
          if (!generation || generation !== epoch || ctx.mode !== "tui" || !ctx.hasUI ||
              ctx.cwd !== root || ctx.sessionManager.getSessionId() !== session ||
              signal?.aborted || ctx.hasPendingMessages() || request !== JSON.stringify(input) ||
              version(path) !== original) deny();
        }
        check();
        let consumed = false;
        async function confirm(summary, run) {
          check();
          if (consumed || pending) deny();
          consumed = true;
          const controller = new AbortController();
          pending = controller;
          const cancel = () => controller.abort();
          const end = performance.now() + limit;
          const timer = setTimeout(cancel, limit);
          signal?.addEventListener("abort", cancel, { once: true });
          try {
            const answer = await ctx.ui.select("Confirm " + kind + "\n" + summary,
              ["Deny", ALLOW], { signal: controller.signal, blockedKind: "permission" });
            check();
            if (controller.signal.aborted || performance.now() >= end || answer !== ALLOW) deny();
            return await run();
          } finally {
            clearTimeout(timer);
            signal?.removeEventListener("abort", cancel);
            pending = undefined;
          }
        }
        const operations = {
          async mkdir(dir) { if (dir !== root) deny(); }, // never create a directory
          async access(file) { if (file !== path || original === null) deny(); },
          async readFile(file) {
            check();
            if (file !== path) deny();
            return read(file, original);
          },
          async writeFile(file, content) {
            if (file !== path || content.length > 80 || /[^\x20-\x7e\n]/.test(content)) deny();
            await confirm(JSON.stringify([args.path, content]), () => write(path, content, original));
          },
          async exec(command, cwd, options) {
            if (command !== COMMAND || cwd !== root) deny();
            return confirm(JSON.stringify([cwd, command]), () =>
              sdk.createLocalBashOperations({ shellPath: "/bin/bash" }).exec(command, cwd, options));
          },
        };
        return factory(root, { operations, exposeSessionEnvironment: false })
          .execute(id, args, signal, update, ctx);
      },
    });
  }
}
