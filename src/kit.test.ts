/**
 * 工具外面那一圈：留痕（动手前先记一行）、记录里不留密码、读回记录时逐项检查、经过停用的服务器不放、
 * 连接清单和密码的先后、管连接的工具几处说法。
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { Audit, LIST_LIMIT, readEntry } from "./audit.ts";
import { type Env, linkTo, redact, type ToolSpec } from "./kit.ts";
import { ConnStore, secretKey } from "./store.ts";
import { fakeHost } from "./testing/fake-host.ts";
import { allTools } from "./tools.ts";
import type { MysqlConn } from "./types.ts";

const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), "infra-kit-"));
const text = (r: unknown) => (r as { content: { text: string }[] }).content.map((c) => c.text).join("");
const logLines = (dir: string) =>
  fs
    .readdirSync(path.join(dir, "log"))
    .flatMap((f) => fs.readFileSync(path.join(dir, "log", f), "utf8").split("\n"))
    .filter(Boolean)
    .map((l) => JSON.parse(l) as Record<string, unknown>);

function memSecrets() {
  const m = new Map<string, string>();
  return { map: m, get: async (k: string) => m.get(k) ?? null, set: async (k: string, v: string | null) => void (v === null ? m.delete(k) : m.set(k, v)), keys: async () => [...m.keys()] };
}

test("能改东西的工具动手前先记一行：这头被掐掉、没等到结果，记录里也查得到这次调用", async () => {
  const dir = tmp();
  const store = new ConnStore({ write: async () => {} }, memSecrets());
  let release: (() => void) | undefined;
  const env: Env = {
    store,
    audit: new Audit(dir),
    // 命令发出去了，结果一直不回来（宿主到点把进程收掉就是这个样子）
    ssh: () =>
      new Promise((resolve) => {
        release = () => resolve({ out: Buffer.from("restarted"), truncated: false, code: 0, sshError: "", timedOut: false, ms: 5 });
      }),
    tunnel: () => {
      throw new Error("no tunnel");
    },
    tcp: async () => {
      throw new Error("no tcp");
    },
  };
  const ops = await store.save({ kind: "server", name: "ops", host: "10.0.0.6", mode: "operate" });
  const origin = { origin: { project: "p", session: "s1", resources: [ops.id] } };
  const exec = allTools(env).find((t) => t.name === "server_exec") as ToolSpec;
  const running = exec.run({ connection: "ops", command: "systemctl restart app" }, origin);
  await new Promise((r) => setTimeout(r, 20));
  const day = env.audit.days()[0] as string;
  const [first] = env.audit.list(day);
  assert.equal(env.audit.list(day).length, 1);
  assert.equal(first?.pending, true);
  assert.equal(first?.ok, false, "没等到结果的算在「出错」里，筛得出来");
  assert.equal(first?.tool, "server_exec");
  assert.equal(first?.summary, "systemctl restart app");
  assert.equal(first?.connName, "ops");
  assert.equal(first?.session, "s1");
  assert.deepEqual(env.audit.detail(day, first?.id as string)?.args, { connection: "ops", command: "systemctl restart app" });
  assert.equal(env.audit.list(day, { failedOnly: true }).length, 1);
  // 结果回来了：还是同一条，变成成功
  release?.();
  await running;
  const after = env.audit.list(day);
  assert.equal(after.length, 1, "两行合成一条");
  assert.equal(after[0]?.id, first?.id);
  assert.equal(after[0]?.pending, undefined);
  assert.equal(after[0]?.ok, true);
  assert.match(env.audit.detail(day, first?.id as string)?.output ?? "", /restarted/);
  assert.equal(logLines(dir).length, 2, "文件里是两行");
  // 读的工具只记做完的那一行
  const before = logLines(dir).length;
  const info = allTools(env).find((t) => t.name === "server_info") as ToolSpec;
  const p = info.run({}, origin);
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(logLines(dir).length, before, "读的工具不先记");
  release?.();
  await p;
  assert.equal(logLines(dir).length, before + 1);
});

test("记录里不留密码：名字像密码的打码；工具不认的参数（把 password 错写成 pwd）只记名字不记值", async () => {
  assert.deepEqual(redact({ password: "a", op_password: "b", token: "c", pwd: "d", host: "h", empty_password: "" }), { password: "***", op_password: "***", token: "***", pwd: "***", host: "h", empty_password: "" });
  assert.deepEqual(redact({ host: "h", auth: "hunter2", credential: "c", password: "p" }, new Set(["host", "password"])), {
    host: "h",
    auth: "(not a parameter of this tool; value not recorded)",
    credential: "(not a parameter of this tool; value not recorded)",
    password: "***",
  });
  // 审查里的原样：infra_add 带一个它不认的键，被拒，但参数照样进了失败记录
  const h = fakeHost();
  const r = await h.run("infra_add", { kind: "mysql", name: "db", host: "10.0.0.6", user: "ro", pwd: "hunter2-pwd", auth: "hunter2-auth", credential: "hunter2-cred" }, { project: "p", resources: [] });
  assert.equal((r as { isError?: boolean }).isError, true);
  const all = JSON.stringify(logLines(h.dataDir));
  for (const s of ["hunter2-pwd", "hunter2-auth", "hunter2-cred"]) assert.ok(!all.includes(s), `记录里有 ${s}`);
  assert.match(all, /"auth":"\(not a parameter/);
});

test("读回记录：每一行当不可信的数据逐项查；坏的行丢掉，id 只认字母数字；超过上限的说有多少条没给", () => {
  assert.equal(readEntry(null), undefined);
  assert.equal(readEntry({ id: 5, at: 1, tool: "x" }), undefined);
  assert.equal(readEntry({ id: 'x" onmouseover="alert(1)', at: 1, tool: "x" }), undefined, "id 会写进页面的属性");
  assert.equal(readEntry({ id: "abc", at: "yesterday", tool: "x" }), undefined);
  assert.equal(readEntry({ id: "abc", at: 1 }), undefined);
  assert.deepEqual(readEntry({ id: "abc1", at: 5, tool: "db_query", ok: "yes", ms: "fast", args: [1, 2], output: 7, summary: 9, conn: 3, truncated: 1, extra: "x" }), {
    id: "abc1",
    at: 5,
    tool: "db_query",
    summary: "",
    args: {},
    ok: false,
    ms: 0,
    size: 0,
    truncated: false,
    output: "",
  });
  const dir = tmp();
  const audit = new Audit(dir);
  const day = new Date();
  const file = path.join(dir, "log", `${day.getFullYear()}-${String(day.getMonth() + 1).padStart(2, "0")}-${String(day.getDate()).padStart(2, "0")}.jsonl`);
  const line = (i: number, more: Record<string, unknown> = {}) => JSON.stringify({ id: `e${i}`, at: Date.now(), tool: "server_ls", summary: `/srv/${i}`, args: {}, ok: true, ms: 1, size: 1, truncated: false, output: "", ...more });
  fs.writeFileSync(file, ["not json", "42", '{"id":7}', line(1), line(2, { ok: false }), ""].join("\n"));
  const d = audit.days()[0] as string;
  assert.deepEqual(audit.list(d).map((e) => e.id), ["e2", "e1"]);
  assert.equal(audit.page(d).more, 0);
  fs.writeFileSync(file, `${Array.from({ length: LIST_LIMIT + 7 }, (_, i) => line(i)).join("\n")}\n`);
  const page = audit.page(d);
  assert.equal(page.entries.length, LIST_LIMIT);
  assert.equal(page.more, 7);
  assert.equal(page.entries[0]?.id, `e${LIST_LIMIT + 6}`, "新的在前");
});

test("经过的服务器被主人停用了：数据库、Redis 不能再从它身上打隧道", async () => {
  const store = new ConnStore({ write: async () => {} }, memSecrets());
  let tunnels = 0;
  const env: Env = {
    store,
    audit: new Audit(tmp()),
    ssh: async () => {
      throw new Error("no ssh");
    },
    tunnel: () => {
      tunnels++;
      throw new Error("tunnel opened");
    },
    tcp: async () => {
      throw new Error("no tcp");
    },
  };
  const jump = await store.save({ kind: "server", name: "jump", host: "10.0.0.5" });
  const db = (await store.save({ kind: "mysql", name: "db", host: "127.0.0.1", user: "ro", via: jump.id })) as MysqlConn;
  await assert.rejects(linkTo(env, db), /tunnel opened/, "没停用时照常去打隧道");
  await store.patch(jump.id, { disabled: true });
  await assert.rejects(linkTo(env, db), /goes through a server connection the owner has disabled/);
  assert.equal(tunnels, 1, "停用之后一条 ssh 都不起");
  // 经工具走一遍：库勾了、服务器没勾也一样
  const q = allTools(env).find((t) => t.name === "db_query") as ToolSpec;
  assert.match(text(await q.run({ sql: "select 1" }, { origin: { resources: [db.id] } })), /disabled/);
});

test("存连接：清单没写成时密码不落下；换密码、清密码的中途失败，不会让旧密码配着新地址", async () => {
  // 新建时清单写失败（配额、磁盘满）：密码不能成了没主的
  const secrets = memSecrets();
  const failing = new ConnStore({ write: async () => Promise.reject(new Error("disk full")) }, secrets);
  await assert.rejects(failing.save({ kind: "mysql", name: "db", host: "h", user: "u" }, { read: "pw" }), /disk full/);
  assert.equal(secrets.map.size, 0, "清单没写成，密码却存下了");
  // 改连接：存清单那一步失败时，要换的那份旧密码已经删了（宁可丢，不能错配）
  let fail = false;
  const s2 = memSecrets();
  const store = new ConnStore({ write: async () => (fail ? Promise.reject(new Error("disk full")) : undefined) }, s2);
  const c = await store.save({ kind: "mysql", name: "db", host: "old.internal", user: "u" }, { read: "old-pw", op: "op-pw" });
  assert.equal(s2.map.get(secretKey(c.id, "read")), "old-pw");
  fail = true;
  await assert.rejects(store.save({ id: c.id, kind: "mysql", name: "db", host: "new.example", user: "u" }, { read: "new-pw" }), /disk full/);
  assert.equal(s2.map.has(secretKey(c.id, "read")), false, "旧密码不能留着（地址这边可能已经变了）");
  assert.equal(s2.map.get(secretKey(c.id, "op")), "op-pw", "没动的那份不受影响");
  // 正常的：换、清、不动
  fail = false;
  await store.save({ id: c.id, kind: "mysql", name: "db", host: "new.example", user: "u" }, { read: "new-pw", op: null });
  assert.equal(s2.map.get(secretKey(c.id, "read")), "new-pw");
  assert.equal(s2.map.has(secretKey(c.id, "op")), false);
  await store.save({ id: c.id, kind: "mysql", name: "db", host: "new.example", user: "u", note: "x" });
  assert.equal(s2.map.get(secretKey(c.id, "read")), "new-pw");
});

test("infra_list 不带主人 ~/.ssh/config 里的别名（它免问、哪个项目都能调）；加服务器没加成时才给", async () => {
  const home = tmp();
  fs.mkdirSync(path.join(home, ".ssh"));
  fs.writeFileSync(path.join(home, ".ssh", "config"), "Host acme-prod bastion-xx\n  HostName 10.0.0.1\nHost *\n  User me\n");
  const old = process.env.HOME;
  process.env.HOME = home;
  try {
    const h = fakeHost();
    const none = text(await h.run("infra_list", {}, { project: "p", resources: [] }));
    assert.doesNotMatch(none, /acme-prod|bastion-xx|ssh\/config/);
    await h.run("infra.save", { connection: { kind: "server", name: "web", host: "10.0.0.5" } });
    const id = (h.data.connections as { id: string }[])[0]?.id as string;
    const some = text(await h.run("infra_list", {}, { project: "p", resources: [id] }));
    assert.match(some, /web\tserver/);
    assert.doesNotMatch(some, /acme-prod|bastion-xx|ssh\/config/);
    // 加服务器没加成（名字不合规矩）：这时把别名告诉它
    const bad = text(await h.run("infra_add", { kind: "server", name: "Bad Name", host: "acme-prod" }, { project: "p", resources: [] }));
    assert.match(bad, /名字只用小写/);
    assert.match(bad, /~\/\.ssh\/config hosts usable as "host" for infra_add: acme-prod, bastion-xx/);
    // 加数据库没加成：和 ssh 别名没关系，不给
    assert.doesNotMatch(text(await h.run("infra_add", { kind: "mysql", name: "Bad Name", host: "h", user: "u" }, { project: "p", resources: [] })), /acme-prod/);
  } finally {
    process.env.HOME = old;
  }
});

test("infra_update：把原来的值照抄一遍不算改地址，存着的密码不清；真改了才清", async () => {
  const h = fakeHost();
  const picked: string[] = [];
  const call = (name: string, args: Record<string, unknown>) => h.run(name, args, { project: "p", resources: picked });
  await call("infra_add", { kind: "mysql", name: "orders", host: "10.0.0.5", port: 3306, user: "ro", password: "pw-read" });
  const id = (h.data.connections as { id: string }[])[0]?.id as string;
  picked.push(id);
  const key = `pw.${id}.read`;
  // 审查里的两种：端口写成字符串、主机前后带空格
  const same = await call("infra_update", { connection: "orders", port: "3306", host: " 10.0.0.5 ", user: "ro", tls: "off", note: "same place" });
  assert.equal((same as { isError?: boolean }).isError, undefined, text(same));
  assert.equal(h.secrets.get(key), "pw-read", "没改地址，密码不该清");
  assert.doesNotMatch(text(same), /was removed/);
  const moved = await call("infra_update", { connection: "orders", port: "3307" });
  assert.equal(h.secrets.has(key), false);
  assert.match(text(moved), /Because port changed, the stored password/);
});

test("页面存连接：密码框留空（空串）是不改，null 才是清掉；没起名字的草稿也能先测", async () => {
  const h = fakeHost();
  const r = (await h.run("infra.save", { connection: { kind: "mysql", name: "db", host: "127.0.0.1", port: 1, user: "ro" }, passwords: { read: "pw1", op: "pw2" } })) as { connection: { id: string } };
  const id = r.connection.id;
  await h.run("infra.save", { connection: { id, kind: "mysql", name: "db", host: "127.0.0.1", port: 1, user: "ro" }, passwords: { read: "", op: 42 } });
  assert.equal(h.secrets.get(`pw.${id}.read`), "pw1", "空串不改");
  assert.equal(h.secrets.get(`pw.${id}.op`), "pw2", "不是字符串的不当密码存");
  await h.run("infra.save", { connection: { id, kind: "mysql", name: "db", host: "127.0.0.1", port: 1, user: "ro" }, passwords: { read: null } });
  assert.equal(h.secrets.has(`pw.${id}.read`), false);
  // 草稿没填名字：照样去连（这里连不上是另一回事），不是报「名字不能空」
  const t = (await h.run("infra.test", { draft: { kind: "mysql", name: "", host: "127.0.0.1", port: 1, user: "ro" }, passwords: {} })) as { ok: boolean; error?: string };
  assert.equal(t.ok, false);
  assert.doesNotMatch(t.error ?? "", /名字/);
  assert.match(t.error ?? "", /连不上/);
  await assert.rejects(h.run("infra.test", { draft: { kind: "mysql", name: "", host: "", user: "ro" }, passwords: {} }), /主机不能空/);
});

test("连接改了但没报给宿主：管连接的工具在结果里说一声；页面读记录带上没给的条数", async () => {
  const h = fakeHost();
  const broken = { ...(await import("./main.ts")).commands };
  const ctx = (origin: unknown) => ({
    dataDir: h.dataDir,
    origin,
    data: { get: async () => structuredClone(h.data), write: async (k: string, v: unknown) => void (h.data[k] = structuredClone(v)) },
    secrets: { get: async () => null, set: async () => {}, keys: async () => [] },
    resources: { provide: async () => Promise.reject(new Error("host is busy")) },
    emit: async () => {},
  });
  const add = text(await broken.infra_add?.({ kind: "server", name: "web", host: "10.0.0.5" }, ctx({ project: "p", resources: [] })));
  assert.match(add, /Added 服务器 connection "web"/);
  assert.match(add, /reporting the updated list to Deskmate failed/);
  const fine = text(await h.run("infra_add", { kind: "server", name: "web2", host: "10.0.0.6" }, { project: "p", resources: [] }));
  assert.doesNotMatch(fine, /failed/);
  const days = (await h.run("infra.logDays")) as { days: string[] };
  const log = (await h.run("infra.log", { day: days.days[0] })) as { entries: unknown[]; more: number };
  assert.equal(log.more, 0);
  assert.equal(log.entries.length, 2);
});
