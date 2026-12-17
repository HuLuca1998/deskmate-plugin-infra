/** 后台接线：用一个假宿主跑 activate，看页面调得到的方法、报给宿主的资源、密码去哪儿了 */
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { activate } from "./main.ts";

function fakeHost() {
  const handlers = new Map<string, (p: unknown) => unknown>();
  const data: Record<string, unknown> = {};
  const secrets = new Map<string, string>();
  const provided: { id: string; kind: string; name: string; note?: string }[][] = [];
  const broadcasts: string[] = [];
  let tools: { name: string }[] = [];
  const ctx = {
    dataDir: fs.mkdtempSync(path.join(os.tmpdir(), "infra-main-")),
    broadcast: async (topic: string) => void broadcasts.push(topic),
    handle: (m: string, fn: (p: unknown) => unknown) => {
      handlers.set(m, fn);
      return () => handlers.delete(m);
    },
    data: { get: async () => ({ ...data }), write: async (k: string, v: unknown) => void (data[k] = v) },
    secrets: {
      get: async (k: string) => secrets.get(k) ?? null,
      set: async (k: string, v: string | null) => void (v === null ? secrets.delete(k) : secrets.set(k, v)),
      keys: async () => [...secrets.keys()],
    },
    resources: { provide: async (items: never[]) => void provided.push(items) },
    tools: { register: async (t: { name: string }[]) => void (tools = t) },
    context: { provide: () => () => {} },
  };
  const call = (m: string, p: unknown = {}) => (handlers.get(`infra.${m}`) as (p: unknown) => Promise<Record<string, unknown>>)(p);
  return { ctx, call, data, secrets, provided, broadcasts, tools: () => tools };
}

test("页面调得到的方法：出错回 { failed: 原因 }（宿主会把抛出的错吞成 err.internal）", async () => {
  const h = fakeHost();
  await activate(h.ctx as never);
  assert.equal(h.tools().length, 25);
  const bad = await h.call("save", { connection: { kind: "mysql", name: "" }, passwords: {} });
  assert.match(String(bad.failed), /名字/);
  const gone = await h.call("test", { id: "c000000000001" });
  assert.match(String(gone.failed), /不在/);
});

test("存连接：密码进 secrets、不进数据和清单；报给宿主的资源跟着变；删掉密码一起删", async () => {
  const h = fakeHost();
  await activate(h.ctx as never);
  const r = (await h.call("save", {
    connection: { kind: "mysql", name: "orders-db", host: "10.0.0.5", user: "ro", database: "app", mode: "operate", opUser: "rw" },
    passwords: { read: "s3cret-read", op: "s3cret-op" },
  })) as { connection: { id: string } };
  const id = r.connection.id;
  assert.match(id, /^c[0-9a-f]{12}$/);
  assert.equal(h.secrets.get(`pw.${id}.read`), "s3cret-read");
  assert.equal(h.secrets.get(`pw.${id}.op`), "s3cret-op");
  const list = (await h.call("list")) as { connections: Record<string, unknown>[] };
  const text = JSON.stringify([h.data, list]);
  assert.ok(!text.includes("s3cret"), "数据和清单里没有密码");
  assert.deepEqual(list.connections[0]?.passwords, ["read", "op"]);
  const last = h.provided.at(-1) ?? [];
  assert.equal(last.length, 1);
  assert.equal(last[0]?.name, "orders-db");
  assert.match(String(last[0]?.note), /可操作/);
  assert.ok(h.broadcasts.includes("infra.changed"));
  // 编辑时密码框留空 = 不改；点了清除 = null
  await h.call("save", { connection: { id, kind: "mysql", name: "orders-db", host: "10.0.0.5", user: "ro" }, passwords: { op: null } });
  assert.equal(h.secrets.get(`pw.${id}.read`), "s3cret-read");
  assert.equal(h.secrets.has(`pw.${id}.op`), false);
  await h.call("remove", { id });
  assert.equal(h.secrets.size, 0);
  assert.equal((h.provided.at(-1) ?? []).length, 0);
});
