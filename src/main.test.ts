/**
 * 命令接线（插件接口 3.0）：用一个假宿主逐条跑命令。每条命令拿一份新的 ctx，像宿主每次可能起新进程那样，
 * 连接清单、密码、记录都只在宿主的存储和 dataDir 里。
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { commands } from "./main.ts";
import { fakeHost } from "./testing/fake-host.ts";
import { manifestTools, TOOL_TIMEOUTS } from "./tools.ts";

const MANIFEST = JSON.parse(fs.readFileSync(new URL("../deskmate-plugin.json", import.meta.url), "utf8"));

test("清单：tools 就是源码里的 29 个，每个都有同名命令；要更久的写了超时；清日志走 6 小时的触发器；接口 ^3.0", () => {
  assert.equal(MANIFEST.engines.deskmate, "^3.0");
  assert.equal(MANIFEST.permissions.tools, true);
  assert.deepEqual(MANIFEST.tools, JSON.parse(JSON.stringify(manifestTools())), "清单 tools 过期了：npm run build");
  assert.equal(MANIFEST.tools.length, 29);
  for (const t of MANIFEST.tools) assert.equal(typeof commands[t.name], "function", t.name);
  for (const [name, timeout] of Object.entries(TOOL_TIMEOUTS)) assert.deepEqual(MANIFEST.commands[name], { timeout }, name);
  assert.ok(Object.values(MANIFEST.commands).every((c) => (c as { timeout: number }).timeout > 60), "宿主默认 60 秒够的不写");
  for (const name of Object.keys(MANIFEST.commands)) assert.equal(typeof commands[name], "function", name);
  assert.deepEqual(MANIFEST.on, [{ command: "prune", every: "6h" }]);
  for (const name of ["context", "resources", "prune", "infra.list", "infra.save", "infra.test", "infra.log"])
    assert.equal(typeof commands[name], "function", name);
});

test("页面调的命令出错直接抛那句话（宿主原样带给页面）", async () => {
  const h = fakeHost();
  await assert.rejects(h.run("infra.save", { connection: { kind: "mysql", name: "" }, passwords: {} }), /名字/);
  await assert.rejects(h.run("infra.test", { id: "c000000000001" }), /不在/);
  await assert.rejects(h.run("infra.logDetail", { day: "2026-01-01", id: "x" }), /不在/);
});

test("存连接：密码进 secrets、不进数据和清单；报给宿主的资源跟着变；下一条命令（新进程）读得到；删掉密码一起删", async () => {
  const h = fakeHost();
  const r = (await h.run("infra.save", {
    connection: { kind: "mysql", name: "orders-db", host: "10.0.0.5", user: "ro", database: "app", mode: "operate", opUser: "rw" },
    passwords: { read: "s3cret-read", op: "s3cret-op" },
  })) as { connection: { id: string } };
  const id = r.connection.id;
  assert.match(id, /^c[0-9a-f]{12}$/);
  assert.equal(h.secrets.get(`pw.${id}.read`), "s3cret-read");
  assert.equal(h.secrets.get(`pw.${id}.op`), "s3cret-op");
  const list = (await h.run("infra.list")) as { connections: Record<string, unknown>[] };
  assert.equal(list.connections.length, 1);
  const text = JSON.stringify([h.data, list]);
  assert.ok(!text.includes("s3cret"), "数据和清单里没有密码");
  assert.deepEqual(list.connections[0]?.passwords, ["read", "op"]);
  const last = h.provided.at(-1) ?? [];
  assert.equal(last.length, 1);
  assert.equal(last[0]?.name, "orders-db");
  assert.match(String(last[0]?.note), /可操作/);
  assert.ok(h.emitted.includes("infra.changed"));
  // 编辑时密码框留空 = 不改；点了清除 = null
  await h.run("infra.save", { connection: { id, kind: "mysql", name: "orders-db", host: "10.0.0.5", user: "ro" }, passwords: { op: null } });
  assert.equal(h.secrets.get(`pw.${id}.read`), "s3cret-read");
  assert.equal(h.secrets.has(`pw.${id}.op`), false);
  await h.run("infra.patch", { id, disabled: true });
  assert.match(String(h.provided.at(-1)?.[0]?.note), /已停用/);
  await h.run("infra.remove", { id });
  assert.equal(h.secrets.size, 0);
  assert.equal((h.provided.at(-1) ?? []).length, 0);
  assert.equal(((await h.run("resources")) as { count: number }).count, 0);
});

test("工具命令：认来处里勾了的连接、回 MCP 结果、记一行并推 infra.logged；没勾的看不见", async () => {
  const h = fakeHost();
  const { connection } = (await h.run("infra.save", { connection: { kind: "server", name: "web", host: "10.0.0.5", user: "deploy" } })) as {
    connection: { id: string };
  };
  h.emitted.length = 0;
  const seen = (await h.run("infra_list", {}, { session: "s1", project: "p1", agent: "codex", resources: [connection.id] })) as {
    content: { text: string }[];
    isError?: boolean;
  };
  assert.equal(seen.isError, undefined);
  assert.match(seen.content[0]?.text ?? "", /web\tserver\tread-only/);
  assert.deepEqual(h.emitted, ["infra.logged"]);
  const days = (await h.run("infra.logDays")) as { days: string[] };
  const entries = (await h.run("infra.log", { day: days.days[0] })) as { entries: { tool: string; session?: string }[] };
  assert.equal(entries.entries[0]?.tool, "infra_list");
  assert.equal(entries.entries[0]?.session, "s1");
  const hidden = (await h.run("infra_list", {}, { session: "s2", project: "p2", resources: [] })) as { content: { text: string }[] };
  assert.match(hidden.content[0]?.text ?? "", /No connections are enabled/);
  const bad = (await h.run("server_health", { connection: "nope" }, { resources: [connection.id] })) as { isError?: boolean };
  assert.equal(bad.isError, true, "工具出错回 isError，不抛");
  await h.run("infra.logClear");
  assert.deepEqual(((await h.run("infra.logDays")) as { days: string[] }).days, []);
});

test("开场带入：请求里的 resources 有启用的连接才带；prune 清掉 30 天前的记录", async () => {
  const h = fakeHost();
  const { connection } = (await h.run("infra.save", { connection: { kind: "redis", name: "cache", host: "10.0.0.7" } })) as {
    connection: { id: string };
  };
  const req = { session: "s", project: "p", agent: "claude", audience: "owner" };
  const got = (await h.run("context", { ...req, resources: [connection.id] })) as { text: string; items: { id: string }[] };
  assert.match(got.text, /cache \(Redis, read-only\)/);
  assert.deepEqual(
    got.items.map((i) => i.id),
    [connection.id],
  );
  assert.equal(await h.run("context", { ...req, resources: [] }), null);
  const old = path.join(h.dataDir, "log", "2001-01-01.jsonl");
  fs.writeFileSync(old, "");
  await h.run("prune");
  assert.equal(fs.existsSync(old), false);
});

test("两条改连接的命令同时跑：都落得下，后写的不把先写的整张清单盖掉", async () => {
  const h = fakeHost();
  await Promise.all([
    h.run("infra.save", { connection: { kind: "server", name: "web", host: "10.0.0.5", user: "deploy" } }),
    h.run("infra.save", { connection: { kind: "server", name: "db", host: "10.0.0.6", user: "deploy" } }),
    h.run("infra.save", { connection: { kind: "server", name: "cache", host: "10.0.0.7", user: "deploy" } }),
  ]);
  const names = (h.data.connections as { name: string }[]).map((c) => c.name).sort();
  assert.deepEqual(names, ["cache", "db", "web"]);
  // agent 的工具和页面的操作混着同时来（先加服务器再加库、主人同时在页面上停用另一条）：一条都不丢，密码也都在
  const web = (h.data.connections as { id: string; name: string }[]).find((c) => c.name === "web")?.id as string;
  const origin = { project: "p", resources: [web] };
  await Promise.all([
    h.run("infra_add", { kind: "server", name: "jump", host: "10.0.0.8" }, origin),
    h.run("infra_add", { kind: "mysql", name: "orders", host: "10.0.0.9", user: "ro", password: "pw-orders" }, origin),
    h.run("infra.patch", { id: web, disabled: true }),
    h.run("infra_add", { kind: "redis", name: "sessions", host: "10.0.0.10", password: "pw-redis" }, origin),
    h.run("infra_update", { connection: "web", note: "edited while others were added" }, origin),
  ]);
  const after = h.data.connections as { id: string; name: string; disabled: boolean; note: string }[];
  assert.deepEqual(after.map((c) => c.name).sort(), ["cache", "db", "jump", "orders", "sessions", "web"]);
  assert.equal(after.find((c) => c.name === "web")?.disabled, true, "页面的停用没被后来的写盖掉");
  assert.equal(after.find((c) => c.name === "web")?.note, "edited while others were added");
  assert.equal(h.secrets.get(`pw.${after.find((c) => c.name === "orders")?.id}.read`), "pw-orders");
  assert.equal(h.secrets.get(`pw.${after.find((c) => c.name === "sessions")?.id}.read`), "pw-redis");
  assert.equal(h.secrets.size, 2, "没有没主的密码");
});
