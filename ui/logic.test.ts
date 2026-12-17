import assert from "node:assert/strict";
import test from "node:test";
import { type ConnView, connOf, draftOf, esc, fieldsFor, groupByKind, probeLine, slugName } from "./logic.ts";

const conn = (o: Partial<ConnView>): ConnView =>
  ({ id: "c1", kind: "server", kindLabel: "", name: "a", note: "", mode: "read", disabled: false, address: "", passwords: [], host: "h", updatedAt: 0, ...o }) as ConnView;

test("表单：可操作的字段只在可操作时出现；经过的服务器不列自己", () => {
  const f = fieldsFor("mysql", [{ id: "s1", name: "web" }]);
  assert.ok(f.some((x) => x.key === "opUser" && x.operate));
  const via = f.find((x) => x.key === "via");
  assert.deepEqual(via?.options?.map((o) => o[0]), ["", "s1"]);
  assert.deepEqual(fieldsFor("redis", [{ id: "s1", name: "web" }], "s1").find((x) => x.key === "via")?.options?.length, 1);
});

test("表单进出：数字转数字、空的不发、密码不进连接；只读时留着已填的操作账号", () => {
  const fields = fieldsFor("mysql", []);
  const d = draftOf(conn({ kind: "mysql", host: "db", port: 3306, user: "ro", opUser: "rw" }), "mysql");
  assert.equal(d.port, "3306");
  const out = connOf({ ...d, password: "x", database: "" }, fields);
  assert.equal(out.port, 3306);
  assert.equal(out.opUser, "rw");
  assert.equal("password" in out, false);
  assert.equal("database" in out, false);
  assert.equal(draftOf(undefined, "mysql").tls, "prefer");
});

test("名字、分组、转义、测试结果的一句话", () => {
  assert.equal(slugName("  Prod Web #1 "), "prod-web-1");
  assert.equal(slugName("--x"), "x");
  assert.deepEqual(
    groupByKind([conn({ id: "1", kind: "redis", name: "b" }), conn({ id: "2", name: "z" }), conn({ id: "3", name: "c" })]).map((g) => [g.kind, g.items.map((i) => i.name)]),
    [
      ["server", ["c", "z"]],
      ["redis", ["b"]],
    ],
  );
  assert.equal(esc(`<b a="1">'&`), "&lt;b a=&quot;1&quot;&gt;&#39;&amp;");
  assert.equal(probeLine({ ok: false, ms: 1, facts: [], warnings: [], error: "连不上" }).level, "error");
  assert.equal(probeLine({ ok: true, ms: 1, facts: [], warnings: ["x"] }).level, "warn");
  assert.equal(probeLine({ ok: true, ms: 1200, facts: [], warnings: [] }).text, "连通 · 1.2s");
});
