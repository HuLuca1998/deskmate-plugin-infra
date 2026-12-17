/**
 * 「服务器与数据」插件的后台（Deskmate Node runner 调 activate；adr-032）：
 * - 25 个工具经 ctx.tools 交给 agent；读的在清单 freeTools 里免问，server_exec / db_execute 在 alwaysAsk 里每次问；
 * - 连接经 ctx.resources.provide 报给宿主，主人在项目设置里勾哪个项目能用（product.md 第 148 条）；
 * - ctx.context.provide 在对话开场带一小段；
 * - 插件页经 ctx.call 调这里登记的方法，改了推 "infra.changed"，有新调用推 "infra.logged"。
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Audit, type LogEntry } from "./audit.ts";
import type { Env, ToolSpec } from "./kit.ts";
import { originOf } from "./kit.ts";
import { probe } from "./probe.ts";
import { sshRun, sshTunnel, tcpConnect } from "./ssh.ts";
import { ConnStore, readConn, type Role, type SecretsApi } from "./store.ts";
import { addressOf, allTools, contextFor } from "./tools.ts";
import { type Conn, InputError, KIND_LABEL } from "./types.ts";

interface HostContext {
  dataDir: string;
  broadcast(topic: string, data: unknown): Promise<void>;
  handle(method: string, fn: (params: unknown) => unknown): () => boolean;
  data: { get(): Promise<Record<string, unknown>>; write(key: string, value: unknown): Promise<void> };
  secrets: SecretsApi;
  resources: { provide(items: { id: string; kind: string; name: string; note?: string }[]): Promise<void> };
  tools: { register(tools: ToolSpec[]): Promise<void> };
  context: { provide(fn: (req: Record<string, unknown>) => unknown): () => void };
}

const rec = (v: unknown): Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Record<string, unknown>) : {};

/** 给页面的一条连接：带地址、存了哪些密码（只说有没有，不回值） */
function view(c: Conn, all: Conn[], stored: Record<string, Role[]>) {
  return { ...c, address: addressOf(c, all), kindLabel: KIND_LABEL[c.kind], passwords: stored[c.id] ?? [] };
}

/** ~/.ssh/config 里的 Host 别名（不含通配），新建服务器时给主人挑 */
function sshHosts(): string[] {
  try {
    const text = fs.readFileSync(path.join(os.homedir(), ".ssh", "config"), "utf8");
    const out = new Set<string>();
    for (const line of text.split("\n")) {
      const m = /^\s*Host\s+(.+)$/i.exec(line);
      if (!m) continue;
      for (const h of (m[1] as string).split(/\s+/)) if (h && !/[*?!]/.test(h)) out.add(h);
    }
    return [...out].slice(0, 200);
  } catch {
    return [];
  }
}

export async function activate(ctx: HostContext): Promise<void> {
  const store = new ConnStore(ctx.data, ctx.secrets);
  store.load(await ctx.data.get());
  const audit = new Audit(ctx.dataDir);
  let logTimer: ReturnType<typeof setTimeout> | undefined;
  const write = audit.write.bind(audit);
  audit.write = (e: LogEntry) => {
    write(e);
    // 页面开着时实时刷新；连着调用的合成一次
    if (!logTimer)
      logTimer = setTimeout(() => {
        logTimer = undefined;
        void ctx.broadcast("infra.logged", {}).catch(() => {});
      }, 300);
  };
  const env: Env = { store, audit, ssh: sshRun, tunnel: sshTunnel, tcp: tcpConnect };

  const provide = () =>
    ctx.resources
      .provide(
        store.list().map((c) => ({
          id: c.id,
          kind: c.kind,
          name: c.name,
          note: `${addressOf(c, store.list())} · ${c.disabled ? "已停用" : c.mode === "operate" ? "可操作" : "只读"}${c.note ? ` · ${c.note}` : ""}`.slice(0, 200),
        })),
      )
      .catch(() => {});
  const changed = () => {
    void provide();
    void ctx.broadcast("infra.changed", {}).catch(() => {});
  };

  await ctx.tools.register(allTools(env));
  await provide();
  ctx.context.provide((req) => contextFor(env, originOf({ origin: req })));

  const listAll = async () => {
    const stored = await store.stored();
    const all = store.list();
    return { connections: all.map((c) => view(c, all, stored)) };
  };

  const ops: Record<string, (a: Record<string, unknown>) => unknown> = {
    list: () => listAll(),
    sshHosts: () => ({ hosts: sshHosts() }),
    save: async (a) => {
      const pw = rec(a.passwords);
      const passwords: { read?: string | null; op?: string | null } = {};
      for (const role of ["read", "op"] as const) if (role in pw) passwords[role] = pw[role] === null ? null : String(pw[role] ?? "");
      const c = await store.save(a.connection, passwords);
      changed();
      return { connection: c };
    },
    patch: async (a) => {
      if (typeof a.id !== "string") throw new InputError("连接不对");
      const c = await store.patch(a.id, {
        ...(a.mode === "read" || a.mode === "operate" ? { mode: a.mode } : {}),
        ...(typeof a.disabled === "boolean" ? { disabled: a.disabled } : {}),
      });
      changed();
      return { connection: c };
    },
    remove: async (a) => {
      if (typeof a.id !== "string") throw new InputError("连接不对");
      await store.remove(a.id);
      changed();
      return { removed: a.id };
    },
    /** 测已存的（id），或还没存的草稿（draft + 填了的密码；没填的用已存的） */
    test: async (a) => {
      if (typeof a.id === "string" && !a.draft) {
        const c = store.get(a.id);
        if (!c) throw new InputError("这个连接已经不在了");
        return probe(env, c);
      }
      const d = rec(a.draft);
      const id = typeof d.id === "string" && store.get(d.id) ? d.id : "c000000000000";
      const draft = readConn(d, { id, createdAt: 0, now: 0 });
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
    logDays: () => ({ days: audit.days() }),
    log: (a) => ({
      entries: audit.list(typeof a.day === "string" ? a.day : "", {
        ...(typeof a.conn === "string" ? { conn: a.conn } : {}),
        failedOnly: a.failedOnly === true,
      }),
    }),
    logDetail: (a) => {
      const e = audit.detail(String(a.day ?? ""), String(a.id ?? ""));
      if (!e) throw new InputError("这条记录已经不在了");
      return { entry: e };
    },
    logClear: () => {
      audit.clear();
      void ctx.broadcast("infra.logged", {}).catch(() => {});
      return { cleared: true };
    },
  };

  // 宿主把处理函数抛的错一律转成 err.internal，主人看不到原因：错误改成回一个 { failed: 原因 }，页面那头再抛出来
  for (const [op, fn] of Object.entries(ops))
    ctx.handle(`infra.${op}`, async (params) => {
      try {
        return await fn(rec(params));
      } catch (e) {
        return { failed: e instanceof Error ? e.message : String(e) };
      }
    });

  const prune = setInterval(() => audit.prune(), 6 * 3600_000);
  prune.unref?.();
  void ctx.broadcast("infra.ready", {}).catch(() => {});
}
