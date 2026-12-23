/**
 * 调用记录（adr-032 §7）：每次工具调用一行 JSON，按天一个文件，存在插件 dataDir/log/，留 30 天。
 * 密码从来不进参数，也就不会进记录。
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
}

export type LogLine = Omit<LogEntry, "args" | "output">;

const KEEP_DAYS = 30;
const KEEP_OUTPUT = 16 * 1024;
const DAY = /^\d{4}-\d{2}-\d{2}$/;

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
    } catch {}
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

  private read(day: string): LogEntry[] {
    if (!DAY.test(day)) return [];
    try {
      return fs
        .readFileSync(path.join(this.dir, `${day}.jsonl`), "utf8")
        .split("\n")
        .flatMap((l) => {
          try {
            const v = JSON.parse(l) as LogEntry;
            return v && typeof v.id === "string" ? [v] : [];
          } catch {
            return [];
          }
        });
    } catch {
      return [];
    }
  }

  /** 一天的记录（新的在前），不带参数和结果全文 */
  list(day: string, filter?: { conn?: string; failedOnly?: boolean }): LogLine[] {
    return this.read(day)
      .filter((e) => (!filter?.conn || e.conn === filter.conn) && (!filter?.failedOnly || !e.ok))
      .reverse()
      .slice(0, 2000)
      .map(({ args: _a, output: _o, ...rest }) => rest);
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
