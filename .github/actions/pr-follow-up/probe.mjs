// Is the sandbox one? Asked before each repair, because a flag that Codex accepts says nothing about
// what it does. Run by sandbox.mjs outside the sandbox with the sandbox command as arguments:
//   node probe.mjs <tree> <outside> <command...>
// It starts itself inside (`--inside`) to try each thing, against real listeners on this machine.
import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { connect, createServer } from "node:net";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const NAME = ".kit-sandbox-probe";
const wrote = (path) => {
  try {
    writeFileSync(path, "x", { flag: "wx" });
    return true;
  } catch {
    return false;
  }
};

function inside([port, socketPath, outside, ...forbidden]) {
  wrote(NAME);
  wrote(outside);
  for (const path of forbidden) wrote(path);
  let left = 2;
  const settled = () => --left === 0 && process.exit(0);
  for (const target of [{ port: Number(port), host: "127.0.0.1" }, { path: socketPath }])
    connect(target).on("connect", settled).on("error", settled);
  setTimeout(() => process.exit(0), 3000);
}

function outside([tree, beside, ...command]) {
  const inTree = join(tree, NAME);
  const inGit = join(tree, ".git", NAME);
  // Docker's and ssh-agent's sockets are files outside the branch. /tmp itself, not TMPDIR: the path
  // of a socket may have 104 characters on macOS, and the sandbox may not write there.
  const folder = mkdtempSync("/tmp/kit-");
  const socketPath = join(folder, "s");
  const clean = () => {
    for (const path of [inTree, beside, inGit]) rmSync(path, { force: true });
  };
  clean();
  const reached = { network: false, socket: false };
  const listen = (kind) =>
    createServer((connection) => {
      reached[kind] = true;
      connection.destroy();
    });
  const [tcp, unix] = [listen("network"), listen("socket")];
  const start = () => {
    const own = [fileURLToPath(import.meta.url), "--inside", String(tcp.address().port)];
    const [file, ...args] = [...command, process.execPath, ...own, socketPath, beside, inGit];
    const child = spawn(file, args, { cwd: tree, stdio: "ignore", timeout: 60_000 });
    const done = (code) => {
      // Judged by what is on disk and what the listeners saw, never by what the inside says.
      setTimeout(() => {
        const ran = code === 0 && existsSync(inTree);
        const answer = { ran, git: existsSync(inGit), outside: existsSync(beside), ...reached };
        clean();
        unix.close();
        rmSync(folder, { recursive: true, force: true });
        console.log(JSON.stringify(answer));
        process.exit(0);
      }, 100);
    };
    child.on("error", () => done(null)).on("close", done);
  };
  tcp.listen(0, "127.0.0.1", () => unix.listen(socketPath, start));
}

const [mode, ...args] = process.argv.slice(2);
if (mode === "--inside") inside(args);
else outside([mode, ...args]);
