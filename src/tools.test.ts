/**
 * 工具这一层的测试：清单合不合宿主的规矩、只看得见本项目勾了的连接、只读连接调不了操作工具、
 * 远程命令里主人和 AI 给的值都被引号包住、每次调用记一行、连接清单和密码怎么存。
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { Audit } from "./audit.ts";
import type { Env, ToolSpec } from "./kit.ts";
import type { RunResult, SshTarget } from "./ssh.ts";
import { ConnStore, secretKey } from "./store.ts";
import { wrapRemote } from "./shell.ts";
import { sh } from "./testing/unwrap.ts";
import { allTools, contextFor } from "./tools.ts";

const HOST = { tools: 32, name: /^[a-z][a-z0-9_]{0,47}$/, description: 1000, title: 40, schema: 8000 };
const MANIFEST = JSON.parse(fs.readFileSync(new URL("../deskmate-plugin.json", import.meta.url), "utf8"));

function memSecrets() {
  const m = new Map<string, string>();
  return {
    map: m,
    get: async (k: string) => m.get(k) ?? null,
    set: async (k: string, v: string | null) => {
      if (v === null) m.delete(k);
      else m.set(k, v);
    },
    keys: async () => [...m.keys()],
  };
}

interface Fake {
  env: Env;
  calls: { target: SshTarget; command: string }[];
  secrets: ReturnType<typeof memSecrets>;
  dir: string;
  reply: (out: string, code?: number) => void;
}

function fake(): Fake {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "infra-test-"));
  const secrets = memSecrets();
  const store = new ConnStore({ write: async () => {} }, secrets);
  const calls: Fake["calls"] = [];
  let next = { out: "ok", code: 0 };
  const env: Env = {
    store,
    audit: new Audit(dir),
    ssh: async (target, command): Promise<RunResult> => {
      calls.push({ target, command });
      return { out: Buffer.from(next.out), truncated: false, code: next.code, sshError: "", timedOut: false, ms: 1 };
    },
    tunnel: () => {
      throw new Error("no tunnel in tests");
    },
    tcp: async () => {
      throw new Error("no tcp in tests");
    },
  };
  return { env, calls, secrets, dir, reply: (out, code = 0) => (next = { out, code }) };
}

const byName = (tools: ToolSpec[], n: string) => tools.find((t) => t.name === n) as ToolSpec;
const text = (r: { content: { text: string }[] }) => r.content.map((c) => c.text).join("");

/** 管连接的工具（product.md 第 151 条）：读的 infra_test 也不免问 */
const MANAGE = ["infra_add", "infra_update", "infra_remove", "infra_test"];

test("工具清单合宿主的规矩；免问和永远问的名字都在清单里，读的都免问（管连接的除外）、操作的都不免问", () => {
  const f = fake();
  const tools = allTools(f.env);
  assert.equal(tools.length, 29);
  assert.ok(tools.length <= HOST.tools);
  const names = new Set(tools.map((t) => t.name));
  assert.equal(names.size, tools.length);
  for (const t of tools) {
    assert.match(t.name, HOST.name);
    assert.ok(t.description.length > 0 && t.description.length <= HOST.description, `${t.name} 说明 ${t.description.length} 字`);
    assert.ok(t.title.length <= HOST.title);
    assert.ok(JSON.stringify(t.inputSchema).length <= HOST.schema, t.name);
  }
  const free: string[] = MANIFEST.permissions.freeTools;
  const always: string[] = MANIFEST.permissions.alwaysAsk;
  for (const n of [...free, ...always]) assert.ok(names.has(n), n);
  for (const t of tools) {
    if (MANAGE.includes(t.name)) assert.ok(!free.includes(t.name), `${t.name} 管连接，每次都要问主人`);
    else if (t.effect === "read") assert.ok(free.includes(t.name), `${t.name} 是读的，应该免问`);
    else assert.ok(!free.includes(t.name), `${t.name} 能改东西，不该免问`);
  }
  for (const n of ["infra_add", "infra_update", "infra_remove"]) assert.notEqual(tools.find((t) => t.name === n)?.effect, "read", n);
  assert.deepEqual([...always].sort(), ["db_execute", "infra_remove", "infra_update", "server_exec"]);
});

async function seed(f: Fake) {
  const web = await f.env.store.save({ kind: "server", name: "web", host: "10.0.0.5", user: "deploy", note: "nginx + app" });
  const ops = await f.env.store.save({ kind: "server", name: "ops", host: "10.0.0.6", user: "reader", opUser: "admin", mode: "operate" });
  const db = await f.env.store.save({ kind: "mysql", name: "orders", host: "db", user: "ro", database: "orders", via: web.id }, { read: "s3cret" });
  return { web, ops, db };
}

test("只看得见本项目勾了的：没勾的按名字点也说没有，不透露它存在；没来处的什么都没有", async () => {
  const f = fake();
  const { web, ops } = await seed(f);
  const tools = allTools(f.env);
  const list = byName(tools, "infra_list");
  const none = await list.run({}, {});
  assert.match(text(none), /No connections are enabled for this project/);
  const only = text(await list.run({}, { origin: { project: "p1", resources: [web.id] } }));
  assert.match(only, /web/);
  assert.doesNotMatch(only, /ops/);
  const info = byName(tools, "server_info");
  const r = await info.run({ connection: "ops" }, { origin: { project: "p1", resources: [web.id] } });
  assert.equal(r.isError, true);
  assert.match(text(r), /No connection named "ops" here\. Available: web/);
  assert.equal(f.calls.length, 0, "没勾的连接一次 ssh 都不该发");
  // 只有一台时可以不说名字
  f.reply("## system");
  await info.run({}, { origin: { project: "p1", resources: [web.id] } });
  assert.equal(f.calls[0]?.target.host, "10.0.0.5");
  assert.equal(f.calls[0]?.target.user, "deploy");
  void ops;
});

test("只读连接调不了操作工具；可操作的用操作账号；停用的谁都调不了", async () => {
  const f = fake();
  const { web, ops } = await seed(f);
  const tools = allTools(f.env);
  const exec = byName(tools, "server_exec");
  const origin = { origin: { project: "p", resources: [web.id, ops.id] } };
  const ro = await exec.run({ connection: "web", command: "id" }, origin);
  assert.equal(ro.isError, true);
  assert.match(text(ro), /read-only/);
  assert.equal(f.calls.length, 0);
  f.reply("uid=0(root)", 0);
  const ok = await exec.run({ connection: "ops", command: "systemctl restart app" }, origin);
  assert.equal(ok.isError, undefined, text(ok));
  assert.equal(f.calls[0]?.target.user, "admin", "操作走操作账号");
  assert.match(f.calls[0]?.command ?? "", /systemctl restart app/);
  assert.match(text(ok), /\[exit 0\]/);
  await f.env.store.patch(ops.id, { disabled: true });
  const off = await exec.run({ connection: "ops", command: "id" }, origin);
  assert.match(text(off), /disabled/);
});

test("远程命令里 AI 给的值都只是字面：发出去的命令在本机 sh 里真跑一遍，夹带的 $()、反引号、分号、换行都没被执行", async () => {
  const f = fake();
  const { web } = await seed(f);
  const tools = allTools(f.env);
  const origin = { origin: { project: "p", resources: [web.id] } };
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "infra-inject-"));
  const marker = path.join(dir, "PWNED");
  // 命令都在 dir 里跑，记号用相对路径（有的参数限长）
  const evils = ["$(touch PWNED)", "`touch PWNED`", "'; touch PWNED; '", '"; touch PWNED; "', "x\ntouch PWNED\n", "-x; touch PWNED"];
  for (const evil of evils) {
    await byName(tools, "server_read").run({ path: `/nonexistent/${evil}.log`, tail: 5 }, origin);
    await byName(tools, "server_read").run({ path: `/nonexistent/${evil}.gz` }, origin);
    // 这两个要目录真的在才会走到 find：在 dir 里建一个名字就是那段坏东西的目录
    fs.mkdirSync(path.join(dir, evil));
    await byName(tools, "server_ls").run({ path: `./${evil}` }, origin);
    await byName(tools, "server_find").run({ path: `./${evil}`, name: evil }, origin);
    await byName(tools, "server_grep").run({ pattern: evil, path: `/nonexistent/${evil}`, include: evil }, origin);
    await byName(tools, "server_grep").run({ pattern: evil, path: ".", include: evil }, origin);
    await byName(tools, "server_ps").run({ filter: evil }, origin);
    await byName(tools, "server_journal").run({ unit: evil, grep: evil, since: evil, until: evil }, origin);
    await byName(tools, "docker_logs").run({ container: evil, since: evil, until: evil, grep: evil }, origin);
    await byName(tools, "docker_stats").run({ containers: [evil] }, origin);
    await byName(tools, "docker_inspect").run({ container: evil }, origin);
    await byName(tools, "server_query").run({ argv: ["cat", evil, `/nonexistent/${evil}`] }, origin);
  }
  assert.equal(f.calls.length, evils.length * 12, "每次调用都发出了一条命令");
  // docker、sudo、journalctl 换成什么都不干的假程序：不在开发机上真调它们
  const bin = fs.mkdtempSync(path.join(os.tmpdir(), "infra-bin-"));
  for (const c of ["docker", "sudo", "journalctl"]) fs.writeFileSync(path.join(bin, c), "#!/bin/sh\nexit 0\n", { mode: 0o755 });
  const PATH = `${bin}:${process.env.PATH ?? ""}`;
  for (const c of f.calls) sh(c.command, { PATH }, dir);
  assert.equal(fs.existsSync(marker), false, "夹带的命令被执行了");
  // 对照：同一种跑法，脚本里真有没引起来的 $() 时确实看得出来
  sh(wrapRemote("echo $(touch PWNED)", { timeout: 5, maxBytes: 100 }), { PATH }, dir);
  assert.equal(fs.existsSync(marker), true, "对照组应该被执行");
  const q = await byName(tools, "server_query").run({ argv: ["sh", "-c", "id"] }, origin);
  assert.equal(q.isError, true);
  assert.equal(f.calls.length, evils.length * 12, "白名单外的命令不发出去");
});

test("db_query 的闸门接在连库之前：写语句、钉了库还查别的库，一个连接都不开就拒绝", async () => {
  const f = fake();
  const { db } = await seed(f);
  const q = byName(allTools(f.env), "db_query");
  const origin = { origin: { project: "p", resources: [db.id] } };
  const w = await q.run({ sql: "select 1; delete from t" }, origin);
  assert.equal(w.isError, true);
  assert.match(text(w), /DELETE is not a read-only statement/);
  const x = await q.run({ sql: "select * from t, billing.invoices" }, origin);
  assert.equal(x.isError, true);
  assert.match(text(x), /bound to database "orders"; "billing\." is not allowed/);
  const many = await q.run({ sql: Array.from({ length: 11 }, () => "select 1").join(";") }, origin);
  assert.match(text(many), /at most 10 statements/);
});

test("server_query 读文件的程序：发出去的命令带着类型检查；/proc/kmsg 一条 ssh 都不发", async () => {
  const f = fake();
  const { web } = await seed(f);
  const q = byName(allTools(f.env), "server_query");
  const origin = { origin: { project: "p", resources: [web.id] } };
  await q.run({ argv: ["cat", "/etc/hosts"] }, origin);
  assert.match(f.calls[0]?.command ?? "", /only regular files can be read/);
  await q.run({ argv: ["uptime"] }, origin);
  assert.doesNotMatch(f.calls[1]?.command ?? "", /only regular files can be read/);
  const k = await q.run({ argv: ["cat", "/proc/kmsg"] }, origin);
  assert.equal(k.isError, true);
  assert.equal(f.calls.length, 2);
});

test("当路径用的参数以 - 开头：不能被 find / ls / grep 当成选项或表达式（find -delete）", async () => {
  const f = fake();
  const { web } = await seed(f);
  const tools = allTools(f.env);
  const origin = { origin: { project: "p", resources: [web.id] } };
  await byName(tools, "server_find").run({ path: "-delete" }, origin);
  await byName(tools, "server_ls").run({ path: "-la" }, origin);
  await byName(tools, "server_grep").run({ pattern: "x", path: "-rf" }, origin);
  await byName(tools, "server_read").run({ path: "--help" }, origin);
  assert.equal(f.calls.length, 4);
  for (const c of f.calls) {
    assert.doesNotMatch(c.command, /'\\?'?-(delete|la|rf|-help)/, c.command);
    assert.match(c.command, /\.\/-(delete|la|rf|-help)/, c.command);
  }
});

test("每次调用记一行：成功的、失败的都有，参数和结果能点开", async () => {
  const f = fake();
  const { web } = await seed(f);
  const tools = allTools(f.env);
  const origin = { origin: { project: "p", session: "s1", resources: [web.id] } };
  f.reply("hello");
  await byName(tools, "server_ls").run({ path: "/srv" }, origin);
  await byName(tools, "server_ls").run({}, origin);
  const day = f.env.audit.days()[0] as string;
  const lines = f.env.audit.list(day);
  assert.equal(lines.length, 2);
  assert.equal(lines[0]?.ok, false, "新的在前：缺 path 的那次失败");
  assert.equal(lines[1]?.summary, "/srv");
  assert.equal(lines[1]?.connName, "web");
  assert.equal(lines[1]?.session, "s1");
  const d = f.env.audit.detail(day, lines[1]?.id as string);
  assert.deepEqual(d?.args, { path: "/srv" });
  assert.match(d?.output ?? "", /hello/);
  assert.equal(f.env.audit.list(day, { failedOnly: true }).length, 1);
});

test("开场带入：本项目有启用的连接才带，带名字和模式", async () => {
  const f = fake();
  const { web, ops } = await seed(f);
  assert.equal(contextFor(f.env, { resources: [] }), undefined);
  const c = contextFor(f.env, { project: "p", resources: [web.id, ops.id] });
  assert.match(c?.text ?? "", /web \(服务器, read-only\)/);
  assert.match(c?.text ?? "", /ops \(服务器, operate\)/);
  await f.env.store.patch(web.id, { disabled: true });
  await f.env.store.patch(ops.id, { disabled: true });
  assert.equal(contextFor(f.env, { project: "p", resources: [web.id, ops.id] }), undefined);
});

test("连接清单：名字规矩、重名、种类不能改；经过的服务器要在；密码进密钥、删了一起删", async () => {
  const f = fake();
  const s = f.env.store;
  await assert.rejects(s.save({ kind: "server", name: "Bad Name", host: "h" }), /名字只用小写/);
  await assert.rejects(s.save({ kind: "server", name: "a", host: "-oProxyCommand=x" }), /不能以 - 开头/);
  await assert.rejects(s.save({ kind: "mysql", name: "m", host: "h", user: "u", via: "cdeadbeef0000" }), /经过的服务器不在了/);
  const web = await s.save({ kind: "server", name: "web", host: "h" });
  await assert.rejects(s.save({ kind: "redis", name: "web", host: "h" }), /已经有叫 web/);
  await assert.rejects(s.save({ id: web.id, kind: "redis", name: "web", host: "h" }), /种类不能改/);
  const db = await s.save({ kind: "mysql", name: "db", host: "h", user: "u", via: web.id }, { read: "pw1", op: "pw2" });
  assert.equal(f.secrets.map.get(secretKey(db.id, "read")), "pw1");
  assert.deepEqual((await s.stored())[db.id]?.sort(), ["op", "read"]);
  assert.ok(!JSON.stringify(s.list()).includes("pw1"), "密码不进连接清单");
  await assert.rejects(s.remove(web.id), /经过这台服务器/);
  await s.save({ id: db.id, kind: "mysql", name: "db", host: "h", user: "u" }, { op: null });
  assert.equal(f.secrets.map.has(secretKey(db.id, "op")), false, "给 null 删掉");
  assert.equal(f.secrets.map.get(secretKey(db.id, "read")), "pw1", "不给不动");
  await s.remove(db.id);
  assert.equal(f.secrets.map.size, 0);
  // 读存盘：坏条目丢掉
  s.load({ connections: [{ id: "nope", kind: "server", name: "x", host: "h" }, { id: web.id, kind: "server", name: "web", host: "h", mode: "operate" }, 42] });
  assert.equal(s.list().length, 1);
  assert.equal(s.list()[0]?.mode, "operate");
});
