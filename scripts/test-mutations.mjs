import { spawnSync } from "node:child_process";
import fs from "node:fs";

/**
 * 变异验证（09-testing §2）：每次改坏一处，对应的测试必须失败；无论结果都还原源码。
 * 加 --it 把靶场测试也算上（要先 npm run fixture）。
 */
const files = ["src/*.test.ts", "ui/*.test.ts", ...(process.argv.includes("--it") ? ["src/it/*.it.ts"] : [])];
const run = () => spawnSync(process.execPath, ["--test", "--test-timeout=60000", ...files], { encoding: "utf8" });
if (run().status !== 0) throw new Error("基础测试没过，不做变异");
const it = process.argv.includes("--it");
const mutations = [
  ["只读判定放过写", "src/sql.ts", "  } else if (!READ_HEADS.has(head)) {", "  } else if (false) {"],
  ["放过 INTO OUTFILE", "src/sql.ts", 'if (hasWord(bare, "into")) return', "if (false) return"],
  ["引号不转义", "src/shell.ts", "return `'${s.replaceAll(\"'\", `'\\\\''`)}'`;", "return `'${s}'`;"],
  ["标准输入没接 /dev/null", "src/shell.ts", "</dev/null 2>&1;", "2>&1;"],
  ["白名单放过 find -exec", "src/query-rules.ts", '"-delete", "-exec", ', '"-delete", '],
  ["白名单认路径里的程序", "src/query-rules.ts", 'const rule = prog && /^[a-z0-9_-]+$/.test(prog) ? RULES[prog] : undefined;', "const rule = prog ? RULES[prog.split(\"/\").pop() ?? \"\"] : undefined;"],
  ["curl 不限协议", "src/query-rules.ts", '"--proto", "=http,https", ', ""],
  ["没勾的项目也看得见", "src/kit.ts", ".filter((c) => ids.has(c.id))", ".filter(() => true)"],
  ["只读连接能操作", "src/kit.ts", '  if (c.mode !== "operate")\n', "  if (false)\n"],
  ["停用的照样能调", "src/kit.ts", "  if (c.disabled) throw", "  if (false) throw"],
  ["操作不换操作账号", "src/kit.ts", "const user = op ? (c.opUser ?? c.user) : c.user;", "const user = c.user;"],
  ["Redis 不拦 FLUSHALL", "src/redis.ts", '"FLUSHALL", "FLUSHDB", ', ""],
  ["密码写进连接清单", "src/store.ts", "    this.conns = before ? this.conns.map((x) => (x.id === c.id ? c : x)) : [...this.conns, c];", "    this.conns = before ? this.conns.map((x) => (x.id === c.id ? c : x)) : [...this.conns, { ...c, pw: passwords.read } as Conn];"],
  ["删连接不删密码", "src/store.ts", '    await this.secrets.set(secretKey(id, "read"), null);\n', ""],
  ["失败不记录", "src/kit.ts", "        log(env, spec.name, args, o, at, { ok: false,", "        void (env, spec.name, args, o, at, { ok: false,"],
  ["开场带入不看停用", "src/tools.ts", "const mine = visible(env, o).filter((c) => !c.disabled);", "const mine = visible(env, o);"],
  ["切到服务器还带着密码", "ui/logic.ts", 'pw: { read: roles.has("read") ? f.pw.read : "", op: roles.has("op") ? f.pw.op : "" },', "pw: { read: f.pw.read, op: f.pw.op },"],
  ["切种类丢了名字", "ui/logic.ts", 'const CARRY = ["name", "note", "mode", "host", "user"];', 'const CARRY = ["note", "mode", "host", "user"];'],
  ["切种类带着旧端口", "ui/logic.ts", "  const draft = draftOf(undefined, to);\n  for (const k of CARRY)", "  const draft = { ...f.draft, kind: to };\n  for (const k of CARRY)"],
  ["改没改过不看密码", "ui/logic.ts", "  if (f.pw.read || f.pw.op || f.clear.read || f.clear.op) return true;\n", ""],
  ["改没改过不去空白", "ui/logic.ts", '(f.draft[k] ?? "").trim() !== (initial[k] ?? "").trim()', '(f.draft[k] ?? "") !== (initial[k] ?? "")'],
  ["标题不按新建 / 编辑分", "ui/logic.ts", "  return isNew ? `添加", "  return true ? `添加"],
  ["名字不规整", "ui/logic.ts", '.replace(/^[-_]+|[-_]+$/g, "")', ""],
  ["工具调用不推 infra.logged", "src/main.ts", '    await emit(ctx, "infra.logged");\n    return r;', "    return r;"],
  ["改了连接不报资源", "src/main.ts", "async function changed(ctx: CommandContext, store: ConnStore) {\n  await provide(ctx, store);", "async function changed(ctx: CommandContext, store: ConnStore) {\n  void store;"],
  ["工具不带来处", "src/main.ts", "{ origin: ctx.origin }", "{}"],
  ["开场带入不认请求里的资源", "src/main.ts", "originOf({ origin: params })", "originOf({ origin: null })"],
  ["agent 能碰模式", "src/tools-manage.ts", "    if (MODE_KEYS.includes(k)) throw new InputError(MODE_REFUSED);", "    if (false) throw new InputError(MODE_REFUSED);"],
  ["agent 加的连接是可操作", "src/tools-manage.ts", '{ ...conn, kind, mode: "read",', '{ ...conn, kind, mode: "operate",'],
  ["记录里的密码不打码", "src/kit.ts", "    args: redact(args),", "    args,"],
  ["管连接动得了没勾的", "src/tools-manage.ts", "function mine(env: Env, o: Origin, name: unknown): Conn {\n  const list = visible(env, o);", "function mine(env: Env, o: Origin, name: unknown): Conn {\n  const list = env.store.list();"],
  ["删不掉时报出别的项目的名字", "src/tools-manage.ts", "users.filter((u) => ids.has(u.id)).map", "users.map"],
  ["管连接改了不报资源", "src/tools-manage.ts", "const changed = () => env.changed?.() ?? Promise.resolve();", "const changed = () => Promise.resolve();"],
  ["删除不在永远问里", "deskmate-plugin.json", '"db_execute",\n      "infra_remove"', '"db_execute"'],
  ["管连接的免问", "deskmate-plugin.json", '"freeTools": [\n      "infra_list",', '"freeTools": [\n      "infra_list",\n      "infra_test",'],
  ["少一个工具的命令", "src/main.ts", "toolNames().map((n) => [n, toolCommand(n)])", "toolNames().slice(1).map((n) => [n, toolCommand(n)])"],
  ...(it
    ? [
        ["不开只读事务", "src/tools-db.ts", '  await s.query("START TRANSACTION READ ONLY", limitsOf(1, 1000));', ""],
        ["超时不杀查询", "src/tools-db.ts", "    void killQuery(env, c, role, s.connectionId).finally(() => s.destroy());", "    s.destroy();"],
        ["读满不停", "src/mysql.ts", "        if (set.rows.length >= limits.maxRows || budget <= 0) {", "        if (false) {"],
        ["大键整取", "src/tools-redis.ts", '"GETRANGE", key, "0", "4095"', '"GETRANGE", key, "0", "-1"'],
        ["打断后回了结果当成查到了", "src/tools-db.ts", "    if (timedOut) throw tooSlow();\n    return result;", "    return result;"],
        ["看不了 ACL 就当没开 ACL", "src/probe.ts", "!/NOPERM/i.test(who.message)", "true"],
        ["看不了 ACL 不实测写", "src/probe.ts", "    if (rules === undefined) {\n", "    if (false) {\n"],
        ["绑库不拦别的库", "src/tools-db.ts", "readOnlyProblem(st) ?? crossDatabaseProblem(st, c.database)", "readOnlyProblem(st)"],
      ]
    : []),
];
let bad = 0;
for (const [name, file, from, to] of mutations) {
  const src = fs.readFileSync(file, "utf8");
  if (src.split(from).length !== 2) throw new Error(`找不到变异点：${name}`);
  fs.writeFileSync(file, src.replace(from, to));
  try {
    const r = run();
    if (r.status === 0) {
      bad++;
      console.log(`FAIL ${name}：改坏了测试还是过`);
    } else console.log(`PASS ${name}`);
  } finally {
    fs.writeFileSync(file, src);
  }
}
if (bad) process.exit(1);
