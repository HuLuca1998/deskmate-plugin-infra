/**
 * 页面的纯逻辑（有测试）：表单长什么样、分组、时间和大小的写法。不碰 DOM。
 */

export type Kind = "server" | "mysql" | "redis";
export type Mode = "read" | "operate";

export interface ConnView {
  id: string;
  kind: Kind;
  kindLabel: string;
  name: string;
  note: string;
  mode: Mode;
  disabled: boolean;
  address: string;
  passwords: ("read" | "op")[];
  host: string;
  port?: number;
  user?: string;
  identityFile?: string;
  opUser?: string;
  opIdentityFile?: string;
  database?: string;
  db?: number;
  via?: string;
  tls?: "off" | "prefer" | "require" | "verify";
  updatedAt: number;
}

export interface ProbeResult {
  ok: boolean;
  ms: number;
  facts: string[];
  warnings: string[];
  error?: string;
}

export interface LogLine {
  id: string;
  at: number;
  tool: string;
  conn?: string;
  connName?: string;
  session?: string;
  project?: string;
  summary: string;
  ok: boolean;
  error?: string;
  ms: number;
  size: number;
  truncated: boolean;
  /** 动手前记的那一行，还没有结果：正在跑，或者这次调用中途被打断了 */
  pending?: boolean;
}

export interface LogEntry extends LogLine {
  args: Record<string, unknown>;
  output: string;
}

export const esc = (s: unknown): string =>
  String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c] as string);

export const KINDS: { kind: Kind; label: string; hint: string }[] = [
  { kind: "server", label: "服务器", hint: "经 SSH 读日志、进程、容器" },
  { kind: "mysql", label: "MySQL", hint: "查表、跑只读 SQL、看锁和慢查询" },
  { kind: "redis", label: "Redis", hint: "看内存、慢日志、按模式找键" },
];

export const GROUP_LABEL: Record<Kind, string> = { server: "服务器", mysql: "数据库", redis: "Redis" };

/** 工具名 → 给主人看的名字（和后台登记的 title 一致） */
export const TOOL_TITLE: Record<string, string> = {
  infra_list: "列连接",
  infra_add: "添加连接",
  infra_update: "修改连接",
  infra_remove: "删除连接",
  infra_test: "测试连接",
  server_info: "服务器概况",
  server_health: "服务器体检",
  server_ps: "进程",
  server_ports: "端口与连接",
  server_ls: "列目录",
  server_read: "读文件",
  server_grep: "搜内容",
  server_find: "找文件",
  server_journal: "系统日志",
  docker_ps: "容器",
  docker_logs: "容器日志",
  docker_inspect: "容器详情",
  docker_stats: "容器资源",
  server_query: "只读命令",
  server_exec: "执行命令",
  db_tables: "表清单",
  db_schema: "表结构",
  db_query: "查询",
  db_status: "数据库现场",
  db_execute: "执行 SQL",
  redis_info: "Redis 现场",
  redis_scan: "找键",
  redis_get: "看一个键",
  redis_command: "Redis 命令",
};

export const OPERATE_TOOLS = new Set(["server_exec", "db_execute", "redis_command"]);

/** 按种类分组，组内按名字；没有的组不出现 */
export function groupByKind(list: ConnView[]): { kind: Kind; items: ConnView[] }[] {
  return (["server", "mysql", "redis"] as Kind[])
    .map((kind) => ({ kind, items: list.filter((c) => c.kind === kind).sort((a, b) => a.name.localeCompare(b.name)) }))
    .filter((g) => g.items.length > 0);
}

export interface Field {
  key: string;
  label: string;
  type: "text" | "number" | "password" | "select" | "textarea";
  placeholder?: string;
  hint?: string;
  options?: [string, string][];
  /** 只在「可操作」时出现 */
  operate?: boolean;
  mono?: boolean;
  required?: boolean;
  /** 密码框：存到哪一份 */
  role?: "read" | "op";
  /** 两个并排（宽的时候） */
  half?: boolean;
  list?: string;
}

const TLS_HINT = "「验证证书」要服务器的证书是本机信任的 CA 签的、名字对得上主机；自签证书选不验证的那一档";

/** 每种连接的表单：名字、备注、模式在外面统一画 */
export function fieldsFor(kind: Kind, servers: { id: string; name: string }[], selfId?: string): Field[] {
  const via: Field = {
    key: "via",
    label: "经过的服务器",
    type: "select",
    options: [["", "直连"], ...servers.filter((s) => s.id !== selfId).map((s): [string, string] => [s.id, `经 ${s.name} 的 SSH 隧道`])],
    hint: "库只在内网能连时选一台服务器，插件用 ssh -W 打隧道",
  };
  if (kind === "server")
    return [
      { key: "host", label: "主机", type: "text", required: true, mono: true, placeholder: "10.0.0.5，或 ~/.ssh/config 里的别名", list: "ssh-hosts" },
      { key: "port", label: "端口", type: "number", placeholder: "22", half: true },
      { key: "user", label: "账号", type: "text", mono: true, placeholder: "不填按 ssh 配置", half: true },
      { key: "identityFile", label: "私钥", type: "text", mono: true, placeholder: "~/.ssh/id_ed25519（不填用 ssh-agent）" },
      { key: "opUser", label: "操作账号", type: "text", mono: true, operate: true, placeholder: "不填用上面的账号", half: true },
      { key: "opIdentityFile", label: "操作私钥", type: "text", mono: true, operate: true, placeholder: "不填用上面的私钥", half: true },
    ];
  if (kind === "mysql")
    return [
      { key: "host", label: "主机", type: "text", required: true, mono: true, placeholder: "db.internal 或 127.0.0.1", half: true },
      { key: "port", label: "端口", type: "number", placeholder: "3306", half: true },
      { key: "database", label: "库名", type: "text", mono: true, placeholder: "填了就只能查这个库", hint: "绑定一个库：SQL 里明写别的库会被拒绝" },
      { key: "user", label: "读账号", type: "text", required: true, mono: true, half: true },
      { key: "password", label: "读账号密码", type: "password", role: "read", half: true },
      {
        key: "tls",
        label: "加密",
        type: "select",
        options: [["off", "不加密"], ["prefer", "服务器支持就加密"], ["require", "必须加密（不验证证书）"], ["verify", "必须加密并验证证书"]],
        hint: TLS_HINT,
      },
      via,
      { key: "opUser", label: "操作账号", type: "text", mono: true, operate: true, placeholder: "不填用读账号", half: true },
      { key: "opPassword", label: "操作账号密码", type: "password", role: "op", operate: true, half: true },
    ];
  return [
    { key: "host", label: "主机", type: "text", required: true, mono: true, placeholder: "redis.internal 或 127.0.0.1", half: true },
    { key: "port", label: "端口", type: "number", placeholder: "6379", half: true },
    { key: "db", label: "库号", type: "number", placeholder: "0", half: true },
    { key: "tls", label: "加密", type: "select", options: [["off", "不加密"], ["require", "TLS（不验证证书）"], ["verify", "TLS 并验证证书"]], half: true, hint: TLS_HINT },
    { key: "user", label: "ACL 用户", type: "text", mono: true, placeholder: "不填是 default", half: true },
    { key: "password", label: "密码", type: "password", role: "read", half: true },
    via,
    { key: "opUser", label: "操作用户", type: "text", mono: true, operate: true, placeholder: "不填用上面的用户", half: true },
    { key: "opPassword", label: "操作用户密码", type: "password", role: "op", operate: true, half: true },
  ];
}

/** 连接 → 表单初值（字符串） */
export function draftOf(c: ConnView | undefined, kind: Kind): Record<string, string> {
  const d: Record<string, string> = { kind, name: "", note: "", mode: "read", disabled: "" };
  if (!c) return { ...d, ...(kind === "mysql" ? { tls: "prefer" } : {}) };
  for (const [k, v] of Object.entries(c)) if (typeof v === "string" || typeof v === "number") d[k] = String(v);
  d.disabled = c.disabled ? "1" : "";
  return d;
}

/**
 * 表单 → 发给后台的连接（空串不发；端口、库号转数字）。
 * 填的不是整数（33o6）时原样发过去，让后台说哪里不对——转成 NaN 的话过一遍 JSON 变成 null，后台就悄悄用默认端口存了。
 */
export function connOf(d: Record<string, string>, fields: Field[]): Record<string, unknown> {
  const out: Record<string, unknown> = { kind: d.kind, name: (d.name ?? "").trim(), note: d.note ?? "", mode: d.mode === "operate" ? "operate" : "read", disabled: d.disabled === "1" };
  if (d.id) out.id = d.id;
  for (const f of fields) {
    if (f.type === "password") continue;
    if (f.operate && out.mode !== "operate" && !d[f.key]) continue;
    const v = (d[f.key] ?? "").trim();
    if (!v) continue;
    out[f.key] = f.type === "number" && /^\d+$/.test(v) ? Number(v) : v;
  }
  return out;
}

/** 弹窗里的表单：种类、填的字段、新填的密码、点了「清除已存的密码」的 */
export interface FormState {
  kind: Kind;
  draft: Record<string, string>;
  pw: { read: string; op: string };
  clear: { read: boolean; op: boolean };
}

/** 换种类时留下的：哪种连接都有、意思也一样的几项；端口、库号、加密这些按新种类的默认重来 */
const CARRY = ["name", "note", "mode", "host", "user"];

/**
 * 新建时在弹窗里切种类：留下通用的几项，其余换成新种类的默认。
 * 新种类没有密码框（服务器）时填的密码一并丢掉，免得保存时带上去。
 */
export function switchKind(f: FormState, to: Kind): FormState {
  const draft = draftOf(undefined, to);
  for (const k of CARRY) if (f.draft[k]) draft[k] = f.draft[k] as string;
  const roles = new Set(fieldsFor(to, []).flatMap((x) => (x.type === "password" ? [x.role ?? "read"] : [])));
  return {
    kind: to,
    draft,
    pw: { read: roles.has("read") ? f.pw.read : "", op: roles.has("op") ? f.pw.op : "" },
    clear: { read: false, op: false },
  };
}

/** 和打开时比改过没有：空串和没有算一样；填了密码、点了清除密码都算改过 */
export function isDirty(f: FormState, initial: Record<string, string>): boolean {
  if (f.pw.read || f.pw.op || f.clear.read || f.clear.op) return true;
  const keys = new Set([...Object.keys(f.draft), ...Object.keys(initial)]);
  for (const k of keys) if ((f.draft[k] ?? "").trim() !== (initial[k] ?? "").trim()) return true;
  return false;
}

/** 弹窗标题：「添加服务器」「编辑 prod-web」 */
export function dialogTitle(isNew: boolean, kind: Kind, name: string): string {
  const label = KINDS.find((k) => k.kind === kind)?.label ?? "";
  // 中文接西文中间留一个空格：「添加 MySQL」「添加服务器」
  return isNew ? `添加${/^[A-Za-z]/.test(label) ? " " : ""}${label}` : `编辑 ${name || label}`;
}

/** 把名字改成后台认的样子：小写、空格变 - 、去掉别的 */
export function slugName(s: string): string {
  return s
    .trim()
    .toLowerCase()
    .replace(/\s+/g, "-")
    .replace(/[^a-z0-9_-]/g, "")
    .replace(/-{2,}/g, "-")
    .replace(/^[-_]+|[-_]+$/g, "")
    .slice(0, 40);
}

const pad = (n: number) => String(n).padStart(2, "0");
export const clock = (t: number) => {
  const d = new Date(t);
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
};

export function dayLabel(day: string, now = new Date()): string {
  const today = `${now.getFullYear()}-${pad(now.getMonth() + 1)}-${pad(now.getDate())}`;
  const y = new Date(now.getTime() - 86400_000);
  const yesterday = `${y.getFullYear()}-${pad(y.getMonth() + 1)}-${pad(y.getDate())}`;
  if (day === today) return "今天";
  if (day === yesterday) return "昨天";
  return day;
}

export const todayKey = (now = new Date()) => `${now.getFullYear()}-${pad(now.getMonth() + 1)}-${pad(now.getDate())}`;

export function fmtMs(ms: number): string {
  if (ms < 1000) return `${ms}ms`;
  return `${(ms / 1000).toFixed(ms < 10000 ? 1 : 0)}s`;
}

export function fmtSize(chars: number): string {
  if (chars < 1024) return `${chars} 字`;
  return `${(chars / 1024).toFixed(chars < 10240 ? 1 : 0)}K 字`;
}

/** 测试结果一句话 */
export function probeLine(r: ProbeResult): { level: "ok" | "warn" | "error"; text: string } {
  if (!r.ok) return { level: "error", text: r.error ?? "连不上" };
  if (r.warnings.length) return { level: "warn", text: `连通 · ${fmtMs(r.ms)} · ${r.warnings.length} 条要留意` };
  return { level: "ok", text: `连通 · ${fmtMs(r.ms)}` };
}

/** 记录的一行是什么状态：还没有回音的归在出错一边，但说法不同 */
export function logState(e: { ok: boolean; pending?: boolean }): "ok" | "failed" | "pending" {
  return e.pending ? "pending" : e.ok ? "ok" : "failed";
}

export const PENDING_TEXT = "还没有回音：正在跑，或者这次调用中途被打断了（命令可能已经在服务器上执行）";

/** 提示怎么显示：出错的不自动消失（句子长、3 秒读不完、过后无处可查），要主人自己关；别的 3.2 秒后收起 */
export function toastPolicy(level: "ok" | "warn" | "danger" | "info"): { sticky: boolean; role: "alert" | "status" } {
  return level === "danger" ? { sticky: true, role: "alert" } : { sticky: false, role: "status" };
}

/** 只认最后一次：几次加载先后发出去，先发的后回来时不能盖掉新的 */
export function latest(): { next(): number; isCurrent(ticket: number): boolean } {
  let n = 0;
  return { next: () => ++n, isCurrent: (ticket) => ticket === n };
}

/** 把一串紧挨着的触发合成一次：安静了 ms 毫秒才跑 */
export function debounce(fn: () => void, ms: number): () => void {
  let timer: ReturnType<typeof setTimeout> | undefined;
  return () => {
    clearTimeout(timer);
    timer = setTimeout(fn, ms);
  };
}
