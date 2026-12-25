import assert from "node:assert/strict";
import test from "node:test";
import { type ConnView, connOf, debounce, dialogTitle, draftOf, esc, fieldsFor, type FormState, groupByKind, isDirty, latest, logState, probeLine, slugName, switchKind, toastPolicy } from "./logic.ts";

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

test("加密的选项：MySQL 四档、Redis 三档，都有「验证证书」；新建时的默认值不变", () => {
  const opts = (kind: "mysql" | "redis") => fieldsFor(kind, []).find((x) => x.key === "tls")?.options?.map((o) => o[0]);
  assert.deepEqual(opts("mysql"), ["off", "prefer", "require", "verify"]);
  assert.deepEqual(opts("redis"), ["off", "require", "verify"]);
  assert.match(fieldsFor("mysql", []).find((x) => x.key === "tls")?.hint ?? "", /验证证书/);
  assert.equal(draftOf(undefined, "mysql").tls, "prefer");
  assert.equal(draftOf(undefined, "redis").tls, undefined);
  const out = connOf({ ...draftOf(conn({ kind: "redis", host: "r", tls: "verify" }), "redis") }, fieldsFor("redis", []));
  assert.equal(out.tls, "verify");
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

const form = (kind: ConnView["kind"], draft: Record<string, string> = {}, pw = { read: "", op: "" }): FormState => ({
  kind,
  draft: { ...draftOf(undefined, kind), ...draft },
  pw,
  clear: { read: false, op: false },
});

test("弹窗里切种类：名字、备注、主机、账号留着，端口和加密按新种类重来；换到服务器丢掉填的密码", () => {
  const f = form("mysql", { name: "orders", note: "主库", host: "db", user: "ro", port: "3307", database: "app" }, { read: "pw", op: "pw2" });
  const r = switchKind(f, "redis");
  assert.equal(r.kind, "redis");
  assert.equal(r.draft.kind, "redis");
  assert.deepEqual([r.draft.name, r.draft.note, r.draft.host, r.draft.user], ["orders", "主库", "db", "ro"]);
  assert.equal(r.draft.port, undefined);
  assert.equal(r.draft.database, undefined);
  assert.equal(r.draft.tls, undefined, "MySQL 的 prefer 不带到 Redis");
  assert.deepEqual(r.pw, { read: "pw", op: "pw2" });
  const s = switchKind(r, "server");
  assert.deepEqual(s.pw, { read: "", op: "" });
  assert.equal(switchKind(s, "mysql").draft.tls, "prefer");
});

test("改没改过：空串等于没有；填了密码、点了清除都算；切种类后跟着新的初值比", () => {
  const initial = draftOf(undefined, "server");
  assert.equal(isDirty(form("server"), initial), false);
  assert.equal(isDirty(form("server", { port: "" }), initial), false);
  assert.equal(isDirty(form("server", { host: "h" }), initial), true);
  assert.equal(isDirty(form("server", { note: "  " }), initial), false);
  assert.equal(isDirty(form("server", {}, { read: "x", op: "" }), initial), true);
  assert.equal(isDirty({ ...form("server"), clear: { read: false, op: true } }, initial), true);
  // 新建什么都没填就切种类：不算改过
  const f = switchKind(form("server"), "mysql");
  assert.equal(isDirty(f, switchKind({ ...form("server"), draft: initial }, "mysql").draft), false);
  const saved = draftOf(conn({ kind: "redis", host: "r", db: 2 }), "redis");
  assert.equal(isDirty({ ...form("redis"), draft: { ...saved } }, saved), false);
  assert.equal(isDirty({ ...form("redis"), draft: { ...saved, disabled: "1" } }, saved), true);
});

test("弹窗标题：添加按种类，编辑写名字", () => {
  assert.equal(dialogTitle(true, "server", ""), "添加服务器");
  assert.equal(dialogTitle(true, "redis", "x"), "添加 Redis");
  assert.equal(dialogTitle(false, "mysql", "orders-db"), "编辑 orders-db");
});

test("端口、库号填的不是整数：原样发给后台（让它报错），不悄悄变成默认值", () => {
  const out = connOf({ ...draftOf(undefined, "mysql"), name: "db", host: "h", user: "u", port: "33o6" }, fieldsFor("mysql", []));
  assert.equal(out.port, "33o6");
  // 过一遍 JSON 也还在（NaN 会变成 null，后台就当没填、用了 3306）
  assert.equal(JSON.parse(JSON.stringify(out)).port, "33o6");
  assert.equal(connOf({ ...draftOf(undefined, "mysql"), port: "3307" }, fieldsFor("mysql", [])).port, 3307);
  assert.equal(connOf({ ...draftOf(undefined, "redis"), db: "abc" }, fieldsFor("redis", [])).db, "abc");
  assert.equal(connOf({ ...draftOf(undefined, "redis"), db: " 2 " }, fieldsFor("redis", [])).db, 2);
  assert.equal(connOf({ ...draftOf(undefined, "mysql"), port: "1e3" }, fieldsFor("mysql", [])).port, "1e3");
});

test("提示：出错的不自动消失、按 alert 报；别的 3 秒多收起", () => {
  assert.deepEqual(toastPolicy("danger"), { sticky: true, role: "alert" });
  for (const level of ["ok", "warn", "info"] as const) assert.deepEqual(toastPolicy(level), { sticky: false, role: "status" });
});

test("只认最后一次加载：先发的后回来不算数", () => {
  const loads = latest();
  const a = loads.next();
  const b = loads.next();
  assert.equal(loads.isCurrent(a), false);
  assert.equal(loads.isCurrent(b), true);
  const c = loads.next();
  assert.equal(loads.isCurrent(b), false);
  assert.equal(loads.isCurrent(c), true);
});

test("一串紧挨着的触发合成一次", (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  let runs = 0;
  const poke = debounce(() => runs++, 300);
  for (let i = 0; i < 10; i++) {
    poke();
    t.mock.timers.tick(100);
  }
  assert.equal(runs, 0, "一直有新的来，还没跑");
  t.mock.timers.tick(300);
  assert.equal(runs, 1);
  poke();
  t.mock.timers.tick(300);
  assert.equal(runs, 2);
});

test("记录的状态：还没有回音的不算成功也不算普通的出错", () => {
  assert.equal(logState({ ok: true }), "ok");
  assert.equal(logState({ ok: false }), "failed");
  assert.equal(logState({ ok: false, pending: true }), "pending");
});
