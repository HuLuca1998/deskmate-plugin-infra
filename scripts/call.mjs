#!/usr/bin/env node
/**
 * 不经 Deskmate 直接调一个工具（adr-032 §10 第 3 层）：看 AI 拿到的到底是什么。
 *
 *   node scripts/call.mjs <连接文件.json> <工具名> '<参数 JSON>'
 *   node scripts/call.mjs fixture/connections.json db_status '{"connection":"db"}'
 *
 * 连接文件：{ "connections": [ {kind,name,host,...,"password":"…","opPassword":"…"} ] }，里面的都当本项目勾了。
 * 加 --docker：服务器连接的 host 当容器名，用 docker exec 代替 ssh（靶场里没有 sshd）。
 * 密码只在内存里，不落盘；调用记录写到临时目录。
 */
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Audit } from "../src/audit.ts";
import { readExit } from "../src/shell.ts";
import { sshRun, sshTunnel, tcpConnect } from "../src/ssh.ts";
import { ConnStore } from "../src/store.ts";
import { allTools } from "../src/tools.ts";

const args = process.argv.slice(2).filter((a) => a !== "--docker");
const docker = process.argv.includes("--docker");
const [file, name, json = "{}"] = args;
if (!file || !name) {
  console.error("用法：node scripts/call.mjs <连接文件.json> <工具名> '<参数 JSON>' [--docker]");
  process.exit(2);
}

const m = new Map();
const store = new ConnStore(
  { write: async () => {} },
  { get: async (k) => m.get(k) ?? null, set: async (k, v) => (v === null ? m.delete(k) : m.set(k, v)), keys: async () => [...m.keys()] },
);
const ids = [];
for (const raw of JSON.parse(fs.readFileSync(file, "utf8")).connections ?? []) {
  const { password, opPassword, ...conn } = raw;
  const c = await store.save(conn, { ...(password ? { read: password } : {}), ...(opPassword ? { op: opPassword } : {}) });
  ids.push(c.id);
}

/** --docker：同一条包好的命令经 docker exec 跑 */
function dockerExec(t, command, o) {
  const started = Date.now();
  return new Promise((resolve) => {
    const child = spawn("docker", ["exec", "-i", t.host, "sh", "-c", command], { stdio: ["ignore", "pipe", "pipe"] });
    const out = [];
    let err = "";
    child.stdout.on("data", (d) => out.push(d));
    child.stderr.on("data", (d) => (err += d));
    child.on("close", () => {
      const all = Buffer.concat(out);
      const { code, rest } = readExit(err);
      resolve({ out: all.subarray(0, o.maxBytes), truncated: all.length > o.maxBytes, code, sshError: rest, timedOut: false, ms: Date.now() - started });
    });
  });
}

const env = {
  store,
  audit: new Audit(fs.mkdtempSync(path.join(os.tmpdir(), "infra-call-"))),
  ssh: docker ? dockerExec : sshRun,
  tunnel: sshTunnel,
  tcp: tcpConnect,
};
const tool = allTools(env).find((t) => t.name === name);
if (!tool) {
  console.error(`没有这个工具：${name}。有：${allTools(env).map((t) => t.name).join(" ")}`);
  process.exit(2);
}
const r = await tool.run(JSON.parse(json), { origin: { project: "cli", session: "cli", resources: ids } });
for (const c of r.content) console.log(c.text);
process.exit(r.isError ? 1 : 0);
