#!/usr/bin/env node

const { spawn } = require("node:child_process");
const path = require("node:path");

const platform = process.platform;
const arch = process.arch;
const exe = platform === "win32" ? "gohere.exe" : "gohere";
const binary = path.join(__dirname, "..", "vendor", `${platform}-${arch}`, exe);

const child = spawn(binary, process.argv.slice(2), { stdio: "inherit" });

// Windows delivers console Ctrl+C to the child directly, and child.kill there terminates it abruptly:
// https://nodejs.org/api/child_process.html#subprocesskillsignal
const forwardedSignals = platform === "win32" ? [] : ["SIGINT", "SIGTERM", "SIGHUP"];
for (const signal of forwardedSignals) {
  process.on(signal, () => child.kill(signal));
}

child.on("error", (error) => {
  console.error(`gohere binary not available for ${platform}-${arch}`);
  console.error(error.message);
  process.exit(1);
});

child.on("exit", (code, signal) => {
  if (signal) {
    process.removeAllListeners(signal);
    process.kill(process.pid, signal);
    return;
  }
  process.exit(code ?? 1);
});
