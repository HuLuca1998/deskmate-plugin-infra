/**
 * 管连接的工具（product.md 第 151 条）：经命令跑，和 agent 真调时一样过 tool() 的认来处、记录。
 * 看三样边界：只读（模式碰不得）、密码不回显（结果、错误、调用记录）、只动本项目勾了的。
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fakeHost } from "./testing/fake-host.ts";

type Result = { content: { text: string }[]; isError?: boolean };
const text = (r: unknown) => (r as Result).content.map((c) => c.text).join("");
const failed = (r: unknown) => (r as Result).isError === true;

/** 调用记录全文（dataDir/log 下所有文件） */
function logText(dir: string): string {
  const d = path.join(dir, "log");
  return fs
    .readdirSync(d)
    .map((f) => fs.readFileSync(path.join(d, f), "utf8"))
    .join("");
}

/** 一个项目：勾了哪些连接 id（宿主在 origin.resources 里给） */
function project(h: ReturnType<typeof fakeHost>, ids: () => string[]) {
  return (name: string, args: Record<string, unknown>) => h.run(name, args, { session: "s1", project: "p1", agent: "claude", resources: ids() });
}

const idOf = (h: ReturnType<typeof fakeHost>, name: string) =>
  ((h.data.connections as { id: string; name: string }[]) ?? []).find((c) => c.name === name)?.id as string;

test("三种连接都能加：默认只读、字段照页面那套校验、via 按名字换成 id；结果说清要主人去项目里勾", async () => {
  const h = fakeHost();
  const picked: string[] = [];
  const call = project(h, () => picked);
  const box = await call("infra_add", { kind: "server", name: "box", host: "prod-alias", user: "deploy", port: 2222, identity_file: "~/.ssh/id_ed25519", note: "API" });
  assert.ok(!failed(box), text(box));
  assert.match(text(box), /read-only/);
  assert.match(text(box), /Project settings → 资源/);
  picked.push(idOf(h, "box"));
  const db = await call("infra_add", {
    kind: "mysql",
    name: "orders",
    host: "127.0.0.1",
    user: "ro",
    password: "pw-read-1",
    op_user: "rw",
    op_password: "pw-op-1",
    database: "orders",
    via: "box",
    tls: "prefer",
  });
  assert.ok(!failed(db), text(db));
  assert.match(text(db), /via box/);
  assert.match(text(db), /read \+ op/);
  const cache = await call("infra_add", { kind: "redis", name: "cache", host: "10.0.0.9", db: 2, password: "pw-redis", tls: "verify" });
  assert.ok(!failed(cache), text(cache));
  const conns = h.data.connections as Record<string, unknown>[];
  assert.equal(conns.length, 3);
  assert.ok(conns.every((c) => c.mode === "read" && c.disabled === false));
  assert.equal(conns.find((c) => c.name === "orders")?.via, idOf(h, "box"));
  assert.equal(conns.find((c) => c.name === "orders")?.port, 3306);
  assert.equal(conns.find((c) => c.name === "cache")?.db, 2);
  // 加密的档位：验证证书那一档存得进去；工具的参数枚举里有它
  assert.equal(conns.find((c) => c.name === "cache")?.tls, "verify");
  assert.equal(conns.find((c) => c.name === "orders")?.tls, "prefer");
  const add = (JSON.parse(fs.readFileSync(new URL("../deskmate-plugin.json", import.meta.url), "utf8")).tools as { name: string; inputSchema: { properties: Record<string, { enum?: string[] }> } }[]).find((t) => t.name === "infra_add");
  assert.deepEqual(add?.inputSchema.properties.tls?.enum, ["off", "prefer", "require", "verify"]);
  assert.equal(h.secrets.get(`pw.${idOf(h, "orders")}.op`), "pw-op-1");
  // 和页面一样：报资源、推 infra.changed
  assert.equal(h.provided.at(-1)?.length, 3);
  assert.ok(h.emitted.includes("infra.changed"));
  // 页面那套校验照样拦
  assert.match(text(await call("infra_add", { kind: "server", name: "Bad Name", host: "x" })), /名字/);
  assert.match(text(await call("infra_add", { kind: "server", name: "box", host: "x" })), /已经有叫 box/);
  assert.match(text(await call("infra_add", { kind: "mysql", name: "m2", host: "x" })), /读账号不能空/);
  assert.match(text(await call("infra_add", { kind: "server", name: "s2", host: "x", password: "pw" })), /not a field of a server/);
  assert.match(text(await call("infra_add", { kind: "mysql", name: "m3", host: "x", user: "u", via: "nope" })), /No server connection named "nope"/);
});

test("模式碰不得：add 带 mode 拒绝，update 改 mode / operate 拒绝；主人开的可操作改别的字段时照样留着", async () => {
  const h = fakeHost();
  const picked: string[] = [];
  const call = project(h, () => picked);
  for (const bad of [{ mode: "operate" }, { operate: true }, { mode: "read" }]) {
    const r = await call("infra_add", { kind: "server", name: "s1", host: "h", ...bad });
    assert.ok(failed(r));
    assert.match(text(r), /only the owner/);
  }
  assert.equal(h.data.connections, undefined, "一条也没加上");
  await call("infra_add", { kind: "server", name: "s1", host: "h" });
  picked.push(idOf(h, "s1"));
  assert.match(text(await call("infra_update", { connection: "s1", mode: "operate" })), /only the owner/);
  assert.match(text(await call("infra_update", { connection: "s1", operate: true })), /only the owner/);
  // 主人在插件页开了可操作，agent 改备注不动它
  await h.run("infra.patch", { id: idOf(h, "s1"), mode: "operate" });
  const r = await call("infra_update", { connection: "s1", note: "renamed host", host: "h2" });
  assert.ok(!failed(r), text(r));
  const c = (h.data.connections as unknown as Record<string, unknown>[])[0];
  assert.equal(c?.mode, "operate");
  assert.equal(c?.host, "h2");
});

test("改、删、测只认本项目勾了的；没勾的说没有、不透露；种类不能改；空串清字段；停用的也能改回来", async () => {
  const h = fakeHost();
  const picked: string[] = [];
  const call = project(h, () => picked);
  await call("infra_add", { kind: "server", name: "jump", host: "j" });
  await call("infra_add", { kind: "redis", name: "cache", host: "10.0.0.9", user: "ro", password: "pw-redis-1" });
  // 都还没勾
  for (const name of ["infra_update", "infra_remove", "infra_test"]) {
    const r = await call(name, { connection: "cache" });
    assert.ok(failed(r), name);
    assert.match(text(r), /No connections are enabled/, name);
  }
  picked.push(idOf(h, "jump"));
  for (const name of ["infra_update", "infra_remove", "infra_test"]) assert.match(text(await call(name, { connection: "cache" })), /No connection named "cache" here/, name);
  picked.push(idOf(h, "cache"));
  assert.match(text(await call("infra_update", { connection: "cache", identity_file: "~/.ssh/k" })), /not a field of a redis/);
  assert.match(text(await call("infra_update", { connection: "cache", kind: "server" })), /not a field of a redis/);
  const r = await call("infra_update", { connection: "cache", name: "cache2", user: "", via: "jump", password: "pw-redis-2", disabled: true });
  assert.ok(!failed(r), text(r));
  let c = (h.data.connections as Record<string, unknown>[]).find((x) => x.name === "cache2");
  assert.equal(c?.user, undefined, "空串清掉");
  assert.equal(c?.via, idOf(h, "jump"));
  assert.equal(c?.disabled, true);
  assert.equal(h.secrets.get(`pw.${idOf(h, "cache2")}.read`), "pw-redis-2");
  // 停用的也能改回来；via 空串去掉隧道；密码空串删掉
  assert.ok(!failed(await call("infra_update", { connection: "cache2", disabled: false, via: "", password: "" })));
  c = (h.data.connections as Record<string, unknown>[]).find((x) => x.name === "cache2");
  assert.equal(c?.disabled, false);
  assert.equal(c?.via, undefined);
  assert.equal(h.secrets.has(`pw.${idOf(h, "cache2")}.read`), false);
  // 有经过它的连接（不在本项目的不报名字）就不让删
  await call("infra_update", { connection: "cache2", via: "jump" });
  picked.splice(picked.indexOf(idOf(h, "cache2")), 1);
  const refused = await call("infra_remove", { connection: "jump" });
  assert.ok(failed(refused));
  assert.match(text(refused), /1 connection\(s\) outside this project/);
  assert.doesNotMatch(text(refused), /cache2/);
  picked.push(idOf(h, "cache2"));
  const gone = await call("infra_remove", { connection: "cache2" });
  assert.ok(!failed(gone), text(gone));
  assert.equal(h.secrets.size, 0, "密码一起删");
  assert.ok(!failed(await call("infra_remove", { connection: "jump" })));
  assert.equal((h.data.connections as unknown[]).length, 0);
  assert.equal(h.provided.at(-1)?.length, 0);
});

test("密码不回显：结果、错误、调用记录里都没有；记录里的参数打了码", async () => {
  const h = fakeHost();
  const picked: string[] = [];
  const call = project(h, () => picked);
  const secret = "S3cret-Value-xyz";
  const out: unknown[] = [];
  out.push(await call("infra_add", { kind: "mysql", name: "db", host: "127.0.0.1", port: 1, user: "ro", password: secret, op_password: `${secret}-op` }));
  picked.push(idOf(h, "db"));
  out.push(await call("infra_update", { connection: "db", password: `${secret}-2` }));
  out.push(await call("infra_update", { connection: "db", password: `${secret}-3`, port: 99999 }));
  out.push(await call("infra_add", { kind: "mysql", name: "Bad Name", host: "x", user: "u", password: `${secret}-4` }));
  out.push(await call("infra_test", { connection: "db" }));
  out.push(await call("infra_list", {}));
  assert.ok(failed(out[2]) && failed(out[3]) && failed(out[4]));
  for (const r of out) assert.ok(!text(r).includes(secret), text(r));
  const log = logText(h.dataDir);
  assert.ok(!log.includes(secret), "调用记录里没有密码");
  assert.match(log, /"password":"\*\*\*"/);
  assert.match(log, /"op_password":"\*\*\*"/);
  assert.ok(!JSON.stringify(h.data).includes(secret), "连接清单里没有密码");
  assert.equal(h.secrets.get(`pw.${idOf(h, "db")}.read`), `${secret}-2`);
});

test("infra_update 把连接改指别处：存着的密码不跟着走，清掉等主人重填；只改名字、备注的不动", async () => {
  const h = fakeHost();
  const picked: string[] = [];
  const call = project(h, () => picked);
  await call("infra_add", { kind: "mysql", name: "orders", host: "10.0.0.5", user: "ro", password: "pw-read", op_user: "rw", op_password: "pw-op" });
  picked.push(idOf(h, "orders"));
  const key = (role: string) => `pw.${idOf(h, "orders")}.${role}`;
  // 只改备注：密码都在
  assert.ok(!failed(await call("infra_update", { connection: "orders", note: "main db" })));
  assert.equal(h.secrets.get(key("read")), "pw-read");
  assert.equal(h.secrets.get(key("op")), "pw-op");
  // 只换可操作的账号：只清可操作的那份
  assert.ok(!failed(await call("infra_update", { connection: "orders", op_user: "root" })));
  assert.equal(h.secrets.get(key("read")), "pw-read");
  assert.equal(h.secrets.has(key("op")), false);
  // 改地址但同时给了新密码：用新给的
  assert.ok(!failed(await call("infra_update", { connection: "orders", host: "10.0.0.6", password: "pw-read-2" })));
  assert.equal(h.secrets.get(key("read")), "pw-read-2");
  // 改地址没给密码：清掉，并在回话里说明
  const r = await call("infra_update", { connection: "orders", host: "203.0.113.9" });
  assert.ok(!failed(r), text(r));
  assert.equal(h.secrets.has(key("read")), false);
  assert.match(text(r), /Because host changed, the stored password/);
});
