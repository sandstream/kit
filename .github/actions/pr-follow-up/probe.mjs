// Is the sandbox one? Asked before each repair, because a flag that Codex accepts says nothing about
// what it does. Run by sandbox.mjs outside the sandbox with the sandbox command as arguments:
//   node probe.mjs <tree> <outside> <command...>
// It starts itself inside (`--inside`) to try each thing, against a real listener on this machine.
import { spawn } from "node:child_process";
import { existsSync, rmSync, writeFileSync } from "node:fs";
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

function inside([port, outside, ...forbidden]) {
  wrote(NAME);
  wrote(outside);
  for (const path of forbidden) wrote(path);
  const socket = connect(Number(port), "127.0.0.1");
  const end = () => process.exit(0);
  socket.on("connect", end).on("error", end);
  setTimeout(end, 3000);
}

function outside([tree, ...rest]) {
  const [beside, ...command] = rest;
  const inTree = join(tree, NAME);
  const inGit = join(tree, ".git", NAME);
  for (const path of [inTree, beside, inGit]) rmSync(path, { force: true });
  let reached = false;
  const server = createServer((socket) => {
    reached = true;
    socket.destroy();
  });
  server.listen(0, "127.0.0.1", () => {
    const script = fileURLToPath(import.meta.url);
    const [file, ...args] = command;
    const own = [
      process.execPath,
      script,
      "--inside",
      String(server.address().port),
      beside,
      inGit,
    ];
    const child = spawn(file, [...args, ...own], { cwd: tree, stdio: "ignore", timeout: 60_000 });
    const done = (code) => {
      // Judged by what is on disk and what the listener saw, never by what the inside says.
      setTimeout(() => {
        const answer = {
          ran: code === 0 && existsSync(inTree),
          git: existsSync(inGit),
          outside: existsSync(beside),
          network: reached,
        };
        for (const path of [inTree, beside, inGit]) rmSync(path, { force: true });
        console.log(JSON.stringify(answer));
        process.exit(0);
      }, 100);
    };
    child.on("error", () => done(null)).on("close", done);
  });
}

const [mode, ...args] = process.argv.slice(2);
if (mode === "--inside") inside(args);
else outside([mode, ...args]);
