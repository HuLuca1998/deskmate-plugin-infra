/**
 * 「服务器与数据」插件的命令（Deskmate 插件接口 3.0，adr-034）：没有常驻进程，有调用时宿主才起进程跑一条命令。
 * 每条命令都按「全新进程」来写：连接清单每次从 ctx.data 读，调用记录在 dataDir 的文件里，模块里不留要跨调用的东西。
 * - 29 个工具写在清单 tools 里（构建时由 tools.ts 生成），被调时跑同名命令；读的在 freeTools 里免问，
 *   server_exec / db_execute / infra_update / infra_remove 在 alwaysAsk 里每次问；管连接的 infra_add / update / remove / test 都不免问；
 * - 连接经 ctx.resources.provide 报给宿主（宿主存着），主人在项目设置里勾哪个项目能用（product.md 第 148 条）；
 * - context：对话开场带一小段；prune：清单触发器每 6 小时清一次旧记录；
 * - 插件页 ctx.call("infra.<方法>")；改了推 "infra.changed"，有新调用推 "infra.logged"。
 */
import { Audit } from "./audit.ts";
import type { Env } from "./kit.ts";
import { originOf } from "./kit.ts";
import { probe } from "./probe.ts";
import { sshConfigHosts, sshRun, sshTunnel, tcpConnect } from "./ssh.ts";
import { ConnStore, readConn, type Role, type SecretsApi } from "./store.ts";
import { addressOf, allTools, contextFor, toolNames } from "./tools.ts";
import { type Conn, InputError, KIND_LABEL } from "./types.ts";

/** 宿主给每条命令的 ctx 里这里用到的那些（宿主 server/src/plugins/runner.ts 的 buildContext） */
export interface CommandContext {
  dataDir: string;
  /** 工具调用方：对话、项目、勾了的资源；别的调用是 null */
  origin: unknown;
  data: { get(): Promise<Record<string, unknown>>; write(key: string, value: unknown): Promise<void> };
  secrets: SecretsApi;
  resources: { provide(items: { id: string; kind: string; name: string; note?: string }[]): Promise<void> };
  emit(topic: string, data?: unknown): Promise<void>;
  /** 宿主不等这条命令了（超时、页面关了）：尽快停（16-plugins §2.1） */
  signal?: AbortSignal;
}

export type Command = (params: unknown, ctx: CommandContext) => Promise<unknown>;

const rec = (v: unknown): Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Record<string, unknown>) : {};

/** 这条命令用的环境：连接清单现读，调用记录是 dataDir 下的文件 */
async function envOf(ctx: CommandContext): Promise<Env> {
  const store = new ConnStore(ctx.data, ctx.secrets);
  store.load(await ctx.data.get());
  return { store, audit: new Audit(ctx.dataDir), ssh: sshRun, tunnel: sshTunnel, tcp: tcpConnect, ...(ctx.signal ? { signal: ctx.signal } : {}) };
}

/** 页面开着时刷新；推不到不算出错 */
const emit = (ctx: CommandContext, topic: string) => ctx.emit(topic, {}).catch(() => {});

/** 把整张连接清单报给宿主（宿主存盘，插件进程退了也在；没变宿主不重写）。回报没报上 */
function provide(ctx: CommandContext, store: ConnStore): Promise<boolean> {
  const all = store.list();
  return ctx.resources
    .provide(
      all.map((c) => ({
        id: c.id,
        kind: c.kind,
        name: c.name,
        note: `${addressOf(c, all)} · ${c.disabled ? "已停用" : c.mode === "operate" ? "可操作" : "只读"}${c.note ? ` · ${c.note}` : ""}`.slice(0, 200),
      })),
    )
    .then(
      () => true,
      () => false,
    );
}

async function changed(ctx: CommandContext, store: ConnStore): Promise<boolean> {
  const reported = await provide(ctx, store);
  await emit(ctx, "infra.changed");
  return reported;
}

/** 给页面的一条连接：带地址、存了哪些密码（只说有没有，不回值） */
function view(c: Conn, all: Conn[], stored: Record<string, Role[]>) {
  return { ...c, address: addressOf(c, all), kindLabel: KIND_LABEL[c.kind], passwords: stored[c.id] ?? [] };
}

/** 一个工具一条命令：认来处、干活、记一行；记了就告诉开着的插件页。回 MCP 的结果（出错是 isError，不抛） */
function toolCommand(name: string): Command {
  return async (params, ctx) => {
    const env = await envOf(ctx);
    // 管连接的工具改了清单：和插件页一样报资源、推 infra.changed
    env.changed = () => changed(ctx, env.store);
    const spec = allTools(env).find((t) => t.name === name);
    if (!spec) throw new Error(`no tool: ${name}`);
    const r = await spec.run(rec(params), { origin: ctx.origin });
    await emit(ctx, "infra.logged");
    return r;
  };
}

/** 插件页调的；出错直接抛，宿主把这句话原样带给页面（50214） */
const page: Record<string, Command> = {
  "infra.list": async (_p, ctx) => {
    const { store } = await envOf(ctx);
    // 顺手再报一次资源：宿主那边没变就不动（升级后第一次打开页面就补齐）
    await provide(ctx, store);
    const stored = await store.stored();
    const all = store.list();
    return { connections: all.map((c) => view(c, all, stored)) };
  },
  "infra.sshHosts": async () => ({ hosts: sshConfigHosts() }),
  "infra.save": async (p, ctx) => {
    const a = rec(p);
    const { store } = await envOf(ctx);
    const pw = rec(a.passwords);
    // 密码：null 是清掉；非空的字符串是换成它；空串、不给、别的类型都是不动（编辑时密码框留空 = 不改）
    const passwords: { read?: string | null; op?: string | null } = {};
    for (const role of ["read", "op"] as const) {
      const v = pw[role];
      if (v === null) passwords[role] = null;
      else if (typeof v === "string" && v !== "") passwords[role] = v;
    }
    const c = await store.save(a.connection, passwords);
    await changed(ctx, store);
    return { connection: c };
  },
  "infra.patch": async (p, ctx) => {
    const a = rec(p);
    if (typeof a.id !== "string") throw new InputError("连接不对");
    const { store } = await envOf(ctx);
    const c = await store.patch(a.id, {
      ...(a.mode === "read" || a.mode === "operate" ? { mode: a.mode } : {}),
      ...(typeof a.disabled === "boolean" ? { disabled: a.disabled } : {}),
    });
    await changed(ctx, store);
    return { connection: c };
  },
  "infra.remove": async (p, ctx) => {
    const a = rec(p);
    if (typeof a.id !== "string") throw new InputError("连接不对");
    const { store } = await envOf(ctx);
    await store.remove(a.id);
    await changed(ctx, store);
    return { removed: a.id };
  },
  /** 测已存的（id），或还没存的草稿（draft + 填了的密码；没填的用已存的） */
  "infra.test": async (p, ctx) => {
    const a = rec(p);
    const env = await envOf(ctx);
    const { store } = env;
    if (typeof a.id === "string" && !a.draft) {
      const c = store.get(a.id);
      if (!c) throw new InputError("这个连接已经不在了");
      return probe(env, c);
    }
    const d = rec(a.draft);
    const id = typeof d.id === "string" && store.get(d.id) ? d.id : "c000000000000";
    // 还没起名字也能先测通：草稿缺名字时给个占位的（不存盘）
    const named = typeof d.name === "string" && d.name.trim() ? d : { ...d, name: "draft" };
    const draft = readConn(named, { id, createdAt: 0, now: 0 });
    const pw = rec(a.passwords);
    const scratch = new ConnStore(
      { write: async () => {} },
      {
        get: async (key) => {
          const role = key.endsWith(".op") ? "op" : "read";
          if (typeof pw[role] === "string" && pw[role]) return pw[role] as string;
          if (pw[role] === null) return null; // 编辑框里点了「清除已存的密码」
          return id === "c000000000000" ? null : store.password(id, role);
        },
        set: async () => {},
        keys: async () => [],
      },
    );
    scratch.load({ connections: [...store.list().filter((c) => c.id !== id), draft] });
    return probe({ ...env, store: scratch }, draft);
  },
  "infra.logDays": async (_p, ctx) => ({ days: new Audit(ctx.dataDir).days() }),
  "infra.log": async (p, ctx) => {
    const a = rec(p);
    // { entries, more }：more 是这一天超过上限、没给页面的更早的条数
    return new Audit(ctx.dataDir).page(typeof a.day === "string" ? a.day : "", {
      ...(typeof a.conn === "string" ? { conn: a.conn } : {}),
      failedOnly: a.failedOnly === true,
    });
  },
  "infra.logDetail": async (p, ctx) => {
    const a = rec(p);
    const e = new Audit(ctx.dataDir).detail(String(a.day ?? ""), String(a.id ?? ""));
    if (!e) throw new InputError("这条记录已经不在了");
    return { entry: e };
  },
  "infra.logClear": async (_p, ctx) => {
    new Audit(ctx.dataDir).clear();
    await emit(ctx, "infra.logged");
    return { cleared: true };
  },
};

export const commands: Record<string, Command> = {
  ...Object.fromEntries(toolNames().map((n) => [n, toolCommand(n)])),
  ...page,
  /** 对话开场带入（限时 800 毫秒）：params 是宿主的请求，resources 是本项目勾了的连接；没有启用的连接就不带 */
  context: async (params, ctx) => {
    const env = await envOf(ctx);
    return contextFor(env, originOf({ origin: params })) ?? null;
  },
  /** 重报一次资源清单 */
  resources: async (_p, ctx) => {
    const { store } = await envOf(ctx);
    await provide(ctx, store);
    return { count: store.list().length };
  },
  /** 清单触发器每 6 小时跑一次：记录只留 30 天（宿主的定时从插件开起算，所以每次打开记录时 Audit 也顺手清） */
  prune: async (_p, ctx) => {
    new Audit(ctx.dataDir).prune();
    return null;
  },
};
