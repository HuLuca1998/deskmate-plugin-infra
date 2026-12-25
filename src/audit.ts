/**
 * 调用记录（adr-032 §7）：每次工具调用一行 JSON，按天一个文件，存在插件 dataDir/log/，留 30 天。
 * 连接自己的密码不进记录（参数里的 password 由 kit.ts 打码）；AI 从服务器上读到的内容原样记，所以文件只有主人读得到。
 * 能改东西的工具记两行、同一个 id：动手前一行（pending），做完一行。只有前一行的，就是发出去了却没等到结果。
 */
import fs from "node:fs";
import path from "node:path";

export interface LogEntry {
  id: string;
  at: number;
  tool: string;
  /** 连接 id 和名字（infra_list 没有） */
  conn?: string;
  connName?: string;
  session?: string;
  project?: string;
  /** 主要的参数：命令、SQL、键；给列表一眼看 */
  summary: string;
  args: Record<string, unknown>;
  ok: boolean;
  error?: string;
  ms: number;
  /** 回给 AI 的字数 */
  size: number;
  truncated: boolean;
  /** 回给 AI 的结果，记录里最多留 16KB */
  output: string;
  /** 动手前记的那一行，还没有结果：正在跑，或者这头被宿主收掉、崩了（命令可能已经在服务器上执行了） */
  pending?: boolean;
}

export type LogLine = Omit<LogEntry, "args" | "output">;

const KEEP_DAYS = 30;
const KEEP_OUTPUT = 16 * 1024;
const DAY = /^\d{4}-\d{2}-\d{2}$/;

/** 一天最多给页面这么多条（新的在前） */
export const LIST_LIMIT = 2000;

const rec = (v: unknown): Record<string, unknown> | undefined =>
  typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Record<string, unknown>) : undefined;
const text = (v: unknown, max: number): string | undefined => (typeof v === "string" ? v.slice(0, max) : undefined);
const num = (v: unknown): number => (typeof v === "number" && Number.isFinite(v) ? v : 0);

/** 文件里读回来的一行当 unknown：逐项查类型，不对的行丢掉、不对的字段补默认值（id 会进页面的属性，只认字母数字） */
export function readEntry(v: unknown): LogEntry | undefined {
  const r = rec(v);
  if (!r || typeof r.id !== "string" || !/^[a-z0-9]{1,32}$/i.test(r.id)) return undefined;
  if (typeof r.at !== "number" || !Number.isFinite(r.at) || typeof r.tool !== "string") return undefined;
  const opt = (k: string, max: number) => {
    const s = text(r[k], max);
    return s ? { [k]: s } : {};
  };
  return {
    id: r.id,
    at: r.at,
    tool: r.tool.slice(0, 64),
    ...opt("conn", 64),
    ...opt("connName", 64),
    ...opt("session", 200),
    ...opt("project", 200),
    summary: text(r.summary, 400) ?? "",
    args: rec(r.args) ?? {},
    ok: r.ok === true,
    ...opt("error", 600),
    ms: num(r.ms),
    size: num(r.size),
    truncated: r.truncated === true,
    output: typeof r.output === "string" ? r.output : "",
    ...(r.pending === true ? { pending: true } : {}),
  };
}

const dayOf = (t: number) => {
  const d = new Date(t);
  const p = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`;
};

export class Audit {
  private readonly dir: string;
  /** 每条命令可能是新进程、新的 Audit：序号从随机处起，同一毫秒的两次调用不撞号 */
  private seq = Math.floor(Math.random() * 1000);

  constructor(dataDir: string) {
    this.dir = path.join(dataDir, "log");
    // 记录里有 SQL、命令原文和读到的文件内容（.env 之类）：只有主人自己读得到
    fs.mkdirSync(this.dir, { recursive: true, mode: 0o700 });
    try {
      fs.chmodSync(this.dir, 0o700);
      for (const f of fs.readdirSync(this.dir)) if (f.endsWith(".jsonl")) fs.chmodSync(path.join(this.dir, f), 0o600);
    } catch {}
    this.prune();
  }

  newId(at: number) {
    this.seq = (this.seq + 1) % 1000;
    return `${at.toString(36)}${this.seq.toString(36).padStart(2, "0")}`;
  }

  write(e: LogEntry) {
    const line = { ...e, output: e.output.length > KEEP_OUTPUT ? `${e.output.slice(0, KEEP_OUTPUT)}\n…（记录里只留前 16KB）` : e.output };
    try {
      fs.appendFileSync(path.join(this.dir, `${dayOf(e.at)}.jsonl`), `${JSON.stringify(line)}\n`, { mode: 0o600 });
    } catch (err) {
      // 留痕没留下（磁盘满、没权限）不该拦着工具干活，但得有个地方看得到
      console.error(`[infra] 调用记录没写进去：${err instanceof Error ? err.message : String(err)}`);
    }
  }

  /** 有记录的日子，新的在前 */
  days(): string[] {
    try {
      return fs
        .readdirSync(this.dir)
        .map((f) => f.replace(/\.jsonl$/, ""))
        .filter((d) => DAY.test(d))
        .sort()
        .reverse();
    } catch {
      return [];
    }
  }

  /** 一天的记录，按第一次出现的先后；同一个 id 的两行（动手前、做完）合成一条，后写的为准 */
  private read(day: string): LogEntry[] {
    if (!DAY.test(day)) return [];
    let raw: string;
    try {
      raw = fs.readFileSync(path.join(this.dir, `${day}.jsonl`), "utf8");
    } catch {
      return [];
    }
    const byId = new Map<string, LogEntry>();
    for (const l of raw.split("\n")) {
      if (!l) continue;
      let v: unknown;
      try {
        v = JSON.parse(l);
      } catch {
        continue;
      }
      const e = readEntry(v);
      if (e) byId.set(e.id, e);
    }
    return [...byId.values()];
  }

  /** 一天的记录（新的在前），不带参数和结果全文；more 是超过上限没给的条数 */
  page(day: string, filter?: { conn?: string; failedOnly?: boolean }): { entries: LogLine[]; more: number } {
    const all = this.read(day)
      .filter((e) => (!filter?.conn || e.conn === filter.conn) && (!filter?.failedOnly || !e.ok))
      .reverse();
    return { entries: all.slice(0, LIST_LIMIT).map(({ args: _a, output: _o, ...rest }) => rest), more: Math.max(0, all.length - LIST_LIMIT) };
  }

  list(day: string, filter?: { conn?: string; failedOnly?: boolean }): LogLine[] {
    return this.page(day, filter).entries;
  }

  detail(day: string, id: string): LogEntry | undefined {
    return this.read(day).find((e) => e.id === id);
  }

  clear() {
    for (const d of this.days()) fs.rmSync(path.join(this.dir, `${d}.jsonl`), { force: true });
  }

  prune(now = Date.now()) {
    const cut = dayOf(now - KEEP_DAYS * 86400_000);
    for (const d of this.days()) if (d < cut) fs.rmSync(path.join(this.dir, `${d}.jsonl`), { force: true });
  }
}
