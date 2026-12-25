/**
 * 页面怎么画：全是返回 HTML 字符串的纯函数，状态在 app.ts。插件给的、主人填的字一律 esc。
 */
import { ICONS, KIND_ICON, KIND_ICON_LG } from "./icons.ts";
import {
  type ConnView,
  clock,
  dayLabel,
  dialogTitle,
  esc,
  type Field,
  fieldsFor,
  fmtMs,
  fmtSize,
  GROUP_LABEL,
  KINDS,
  type Kind,
  type LogEntry,
  type LogLine,
  logState,
  OPERATE_TOOLS,
  PENDING_TEXT,
  type ProbeResult,
  probeLine,
  TOOL_TITLE,
} from "./logic.ts";

export interface Editor {
  isNew: boolean;
  kind: Kind;
  draft: Record<string, string>;
  pw: { read: string; op: string };
  clear: { read: boolean; op: boolean };
  /** 打开时（或新建时切种类后）的字段：判断改没改过，改过的点遮罩不关、Esc 先问 */
  initial: Record<string, string>;
  probe?: ProbeResult;
  testing: boolean;
  saving: boolean;
  error?: string;
}

export interface LogState {
  days: string[];
  day: string;
  conn: string;
  failedOnly: boolean;
  entries: LogLine[];
  loaded: boolean;
  detail: LogEntry | null;
  /** 这一天超过上限、没给的更早的条数 */
  more?: number;
  /** 最近一次加载没成的原因；下一次成了清掉 */
  error?: string;
}

export interface State {
  tab: "conns" | "log";
  conns: ConnView[];
  loaded: boolean;
  loadError?: string;
  probes: Record<string, ProbeResult>;
  testing: Record<string, boolean>;
  expanded: Record<string, boolean>;
  editor: Editor | null;
  sshHosts: string[];
  log: LogState;
}

const iconBtn = (act: string, icon: string, label: string, extra = "", cls = "") =>
  `<button type="button" class="icon-btn ${cls}" data-act="${act}" ${extra} title="${esc(label)}" aria-label="${esc(label)}">${icon}</button>`;

/** 整页（不含添加 / 编辑弹窗：弹窗在自己的层里，见 renderEditor） */
export function renderApp(s: State): string {
  const side = s.tab === "log" && s.log.detail ? renderLogDetail(s.log.detail) : "";
  return `
  <header class="top">
    <div class="seg" role="tablist" aria-label="视图">
      <button type="button" role="tab" data-act="tab" data-tab="conns" aria-selected="${s.tab === "conns"}">连接${s.conns.length ? `<span class="count num">${s.conns.length}</span>` : ""}</button>
      <button type="button" role="tab" data-act="tab" data-tab="log" aria-selected="${s.tab === "log"}">调用记录</button>
    </div>
    <div class="top-actions">${s.tab === "conns" ? iconBtn("new", ICONS.plus, "添加连接", 'data-kind="server" aria-haspopup="dialog"') : renderLogTools(s.log, s.conns)}</div>
  </header>
  <div class="body${side ? " has-side" : ""}">
    <main class="main">${s.tab === "conns" ? renderConns(s) : renderLog(s.log)}</main>
    ${side ? `<aside class="side">${side}</aside>` : ""}
  </div>
  <datalist id="ssh-hosts">${s.sshHosts.map((h) => `<option value="${esc(h)}"></option>`).join("")}</datalist>`;
}

/* ───────── 连接 ───────── */

/** 加载没成的那一条：留到下一次成了为止，带一个重试（列表可能是旧的） */
const loadError = (text: string | undefined, act: string) =>
  text ? `<p class="load-error" role="alert">${ICONS.error}<span>${esc(text)}</span>${iconBtn(act, ICONS.refresh, "重试", "", "xs")}</p>` : "";

function renderConns(s: State): string {
  if (!s.loaded) return s.loadError ? `<div class="empty"><p class="muted">${esc(s.loadError)}</p>${iconBtn("reload", ICONS.refresh, "重试")}</div>` : `<div class="skel-list">${'<div class="skel-row"></div>'.repeat(3)}</div>`;
  if (!s.conns.length)
    return `${loadError(s.loadError, "reload")}<div class="empty">
      <div class="empty-mark">${ICONS.serverLg}</div>
      <h2>还没有连接</h2>
      <p class="muted">加一台服务器、一个库或一个 Redis，再到项目设置的「资源」里勾上，那个项目里的 AI 就能查了。默认只读；要让 AI 改东西，单独给连接打开「可操作」，每次都会先问你。</p>
      <div class="kind-tiles">${KINDS.map((k) => `<button type="button" class="kind-tile" data-act="new" data-kind="${k.kind}" aria-haspopup="dialog">${KIND_ICON_LG[k.kind]}<b>${k.label}</b><small>${k.hint}</small></button>`).join("")}</div>
    </div>`;
  const groups = (["server", "mysql", "redis"] as Kind[])
    .map((kind) => ({ kind, items: s.conns.filter((c) => c.kind === kind).sort((a, b) => a.name.localeCompare(b.name)) }))
    .filter((g) => g.items.length);
  return `${loadError(s.loadError, "reload")}<p class="banner">${ICONS.info}<span>连接要在<b>项目设置 → 资源</b>里勾选，那个项目的对话才用得上；没勾的项目里，AI 看不到它。</span></p>
  ${groups
    .map(
      (g) => `<section class="group">
      <h3 class="group-title">${GROUP_LABEL[g.kind]}<span class="num">${g.items.length}</span></h3>
      <ul class="rows">${g.items.map((c) => renderRow(s, c)).join("")}</ul>
    </section>`,
    )
    .join("")}`;
}

function modeBadge(c: { mode: string; disabled: boolean }): string {
  if (c.disabled) return `<span class="badge off">${ICONS.pause}已停用</span>`;
  return c.mode === "operate" ? `<span class="badge op" title="AI 可以改东西，每次先问你">${ICONS.unlock}可操作</span>` : `<span class="badge ro">${ICONS.lock}只读</span>`;
}

function renderRow(s: State, c: ConnView): string {
  const p = s.probes[c.id];
  const testing = s.testing[c.id];
  const selected = s.editor && !s.editor.isNew && s.editor.draft.id === c.id;
  const line = p ? probeLine(p) : undefined;
  const open = s.expanded[c.id];
  return `<li class="row${selected ? " selected" : ""}${c.disabled ? " disabled" : ""}">
    <button type="button" class="row-main" data-act="edit" data-id="${esc(c.id)}" aria-label="编辑 ${esc(c.name)}">
      <span class="row-icon">${KIND_ICON[c.kind]}</span>
      <span class="row-text">
        <span class="row-name"><b class="mono">${esc(c.name)}</b>${modeBadge(c)}</span>
        <span class="row-addr mono">${esc(c.address)}</span>
        ${c.note ? `<span class="row-note">${esc(c.note)}</span>` : ""}
      </span>
    </button>
    <span class="row-actions">
      ${iconBtn("test", testing ? `<span class="spin">${ICONS.refresh}</span>` : ICONS.plug, "测试连接", `data-id="${esc(c.id)}"${testing ? " disabled" : ""}`)}
      ${iconBtn("delete", ICONS.trash, "删除", `data-id="${esc(c.id)}"`)}
    </span>
    ${line ? `<button type="button" class="probe-line ${line.level}" data-act="expand" data-id="${esc(c.id)}" aria-expanded="${!!open}">${line.level === "ok" ? ICONS.check : line.level === "warn" ? ICONS.alert : ICONS.error}<span>${esc(line.text)}</span></button>${open && p ? renderProbe(p, false) : ""}` : ""}
  </li>`;
}

function renderProbe(p: ProbeResult, withHead = true): string {
  const line = probeLine(p);
  return `<div class="probe">
    ${withHead ? `<div class="probe-head ${line.level}">${line.level === "ok" ? ICONS.check : line.level === "warn" ? ICONS.alert : ICONS.error}<span>${esc(line.text)}</span></div>` : ""}
    ${!withHead && !p.ok ? `<p class="probe-error">${esc(p.error ?? "连不上")}</p>` : ""}
    ${p.warnings.map((w) => `<p class="probe-warn">${ICONS.alert}<span>${esc(w)}</span></p>`).join("")}
    ${p.facts.length ? `<pre class="probe-facts mono">${esc(p.facts.join("\n"))}</pre>` : ""}
  </div>`;
}

/* ───────── 编辑 ───────── */

function renderField(f: Field, e: Editor, stored: ("read" | "op")[]): string {
  const id = `f-${f.key}`;
  const v = e.draft[f.key] ?? "";
  let input: string;
  if (f.type === "select")
    input = `<select id="${id}" data-field="${f.key}">${(f.options ?? []).map(([val, label]) => `<option value="${esc(val)}"${val === v ? " selected" : ""}>${esc(label)}</option>`).join("")}</select>`;
  else if (f.type === "password") {
    const role = f.role ?? "read";
    const has = stored.includes(role) && !e.clear[role];
    input = `<span class="pw">
      <input id="${id}" type="password" data-pw="${role}" autocomplete="new-password" spellcheck="false" value="${esc(e.pw[role])}" placeholder="${has ? "已存，留空不改" : "没有密码就留空"}" />
      ${has ? iconBtn("clear-pw", ICONS.eraser, "清除已存的密码", `data-role="${role}"`, "xs") : e.clear[role] ? `<span class="pw-note">保存后清除</span>` : ""}
    </span>`;
  } else
    input = `<input id="${id}" data-field="${f.key}" type="${f.type === "number" ? "text" : "text"}" ${f.type === "number" ? 'inputmode="numeric"' : ""} ${f.list ? `list="${f.list}"` : ""} spellcheck="false" autocomplete="off" class="${f.mono ? "mono" : ""}" value="${esc(v)}" placeholder="${esc(f.placeholder ?? "")}" />`;
  return `<label class="field${f.half ? " half" : ""}" for="${id}">
    <span class="label">${esc(f.label)}${f.required ? '<i class="req" aria-hidden="true">*</i>' : ""}</span>
    ${input}
    ${f.hint ? `<small class="hint">${esc(f.hint)}</small>` : ""}
  </label>`;
}

const OPERATE_TEXT: Record<Kind, string> = {
  server: "AI 可以在这台服务器上执行任意命令（server_exec）。每次执行前都会弹卡问你，卡上是完整的命令；这个不能设成「总是允许」。",
  mysql: "AI 可以用操作账号执行任意 SQL（db_execute）。每次执行前都会弹卡问你，卡上是完整的 SQL；能改到哪一步由操作账号的权限决定。",
  redis: "AI 可以用操作用户执行 Redis 命令（redis_command）。每次先问你；FLUSHALL、CONFIG SET 这类插件一律拦下。",
};

/** 添加 / 编辑弹窗里的内容（外面的遮罩和 role="dialog" 那层由 app.ts 留着，重画只换这里） */
export function renderEditor(s: State, e: Editor): string {
  const servers = s.conns.filter((c) => c.kind === "server").map((c) => ({ id: c.id, name: c.name }));
  const fields = fieldsFor(e.kind, servers, e.draft.id);
  const operate = e.draft.mode === "operate";
  const stored = e.isNew ? [] : (s.conns.find((c) => c.id === e.draft.id)?.passwords ?? []);
  const busy = e.testing || e.saving;
  return `<form class="editor" data-act-form="save" novalidate>
    <header class="editor-head">
      <span class="row-icon">${KIND_ICON[e.kind]}</span>
      <h2 id="dlg-title">${esc(dialogTitle(e.isNew, e.kind, e.isNew ? "" : (s.conns.find((c) => c.id === e.draft.id)?.name ?? e.draft.name ?? "")))}</h2>
      ${iconBtn("dismiss", ICONS.close, "关闭", e.saving ? "disabled" : "")}
    </header>
    <div class="editor-body">
      ${
        e.isNew
          ? `<div class="field">
        <span class="label" id="kind-label">类型</span>
        <div class="seg kinds" role="radiogroup" aria-labelledby="kind-label">${KINDS.map(
          // 正在测试、保存时不让切：切了之后那次测试的结果回到旧的表单上，新表单的「测试」会一直转
          (k) => `<button type="button" role="radio" data-act="kind" data-kind="${k.kind}" aria-checked="${k.kind === e.kind}" tabindex="${k.kind === e.kind ? 0 : -1}"${busy ? " disabled" : ""}>${KIND_ICON[k.kind]}${k.label}</button>`,
        ).join("")}</div>
      </div>`
          : ""
      }
      <label class="field" for="f-name">
        <span class="label">名字<i class="req" aria-hidden="true">*</i></span>
        <input id="f-name" data-field="name" class="mono" spellcheck="false" autocomplete="off" value="${esc(e.draft.name)}" placeholder="${e.kind === "server" ? "prod-web" : e.kind === "mysql" ? "orders-db" : "cache"}" />
        <small class="hint">AI 用它指定连接：小写字母、数字、- 和 _</small>
      </label>
      <label class="field" for="f-note">
        <span class="label">备注</span>
        <textarea id="f-note" data-field="note" rows="2" placeholder="给 AI 看：这台跑什么、项目部署在哪个目录、哪个是从库">${esc(e.draft.note)}</textarea>
      </label>
      <div class="field">
        <span class="label">模式</span>
        <div class="seg mode" role="radiogroup" aria-label="模式">
          <button type="button" role="radio" data-act="mode" data-mode="read" aria-checked="${!operate}">${ICONS.lock}只读</button>
          <button type="button" role="radio" data-act="mode" data-mode="operate" aria-checked="${operate}">${ICONS.unlock}可操作</button>
        </div>
        ${operate ? `<p class="operate-note">${ICONS.alert}<span>${OPERATE_TEXT[e.kind]}</span></p>` : `<small class="hint">只读：AI 只能用读的工具，插件守着闸门，真边界是账号本身的权限</small>`}
      </div>
      <div class="fields">${fields.filter((f) => !f.operate || operate).map((f) => renderField(f, e, stored)).join("")}</div>
      ${
        e.isNew
          ? ""
          : `<div class="field inline">
        <span class="label">停用<small class="hint">停用后 AI 调不到它，勾选和设置都留着</small></span>
        <button type="button" class="switch" role="switch" data-act="toggle-disabled" aria-checked="${e.draft.disabled === "1"}" aria-label="停用这个连接"><span class="switch-thumb"></span></button>
      </div>`
      }
      ${e.error ? `<p class="form-error" role="alert">${ICONS.error}<span>${esc(e.error)}</span></p>` : ""}
      ${e.probe ? renderProbe(e.probe) : e.testing ? `<div class="probe" role="status"><div class="probe-head"><span class="spin">${ICONS.refresh}</span><span>正在连…</span></div></div>` : ""}
    </div>
    <footer class="editor-foot">
      ${iconBtn("test-draft", e.testing ? `<span class="spin">${ICONS.refresh}</span>` : ICONS.plug, "用现在填的测试连接（不保存）", busy ? "disabled" : "", "secondary md")}
      <span class="grow"></span>
      <button type="button" class="text-btn" data-act="cancel-editor" ${e.saving ? "disabled" : ""}>取消</button>
      <button type="submit" class="text-btn primary" ${busy ? "disabled" : ""}>${e.saving ? "正在保存…" : "保存"}</button>
    </footer>
  </form>`;
}

/* ───────── 调用记录 ───────── */

function renderLogTools(l: LogState, conns: ConnView[]): string {
  const days = l.days.length ? l.days : [l.day];
  return `<select class="compact" data-log="day" aria-label="哪一天">${days.map((d) => `<option value="${esc(d)}"${d === l.day ? " selected" : ""}>${esc(dayLabel(d))}</option>`).join("")}</select>
    <select class="compact" data-log="conn" aria-label="哪个连接"><option value="">全部连接</option>${conns.map((c) => `<option value="${esc(c.id)}"${c.id === l.conn ? " selected" : ""}>${esc(c.name)}</option>`).join("")}</select>
    <label class="check"><button type="button" class="switch sm" role="switch" data-act="failed-only" aria-checked="${l.failedOnly}" aria-label="只看出错的"><span class="switch-thumb"></span></button><span>只看出错</span></label>
    ${iconBtn("log-refresh", ICONS.refresh, "刷新")}
    ${iconBtn("log-clear", ICONS.trash, "清空全部记录")}`;
}

function renderLog(l: LogState): string {
  // 第一次就没取到：不能一直是骨架屏
  if (!l.loaded) return l.error ? `<div class="empty"><p class="muted">${esc(l.error)}</p>${iconBtn("log-refresh", ICONS.refresh, "重试")}</div>` : `<div class="skel-list">${'<div class="skel-row short"></div>'.repeat(5)}</div>`;
  if (!l.entries.length)
    return `${loadError(l.error, "log-refresh")}<div class="empty"><div class="empty-mark">${ICONS.history}</div><h2>${l.failedOnly ? "没有出错的调用" : "这天还没有调用"}</h2><p class="muted">AI 每用一次这里的工具记一行：哪个对话、哪个连接、什么命令或 SQL、花了多久、回了多少。留 30 天。</p></div>`;
  return `${loadError(l.error, "log-refresh")}<ul class="log" role="list">${l.entries
    .map((e) => {
      const st = logState(e);
      const sum = st === "pending" ? `${e.summary}${e.summary ? " · " : ""}还没有回音` : e.ok ? e.summary : (e.error ?? e.summary);
      return `<li><button type="button" class="log-row${l.detail?.id === e.id ? " selected" : ""}${st === "ok" ? "" : ` ${st}`}" data-act="log-open" data-id="${esc(e.id)}">
      <span class="log-time num">${clock(e.at)}</span>
      <span class="log-tool${OPERATE_TOOLS.has(e.tool) ? " op" : ""}">${esc(TOOL_TITLE[e.tool] ?? e.tool)}</span>
      <span class="log-conn mono">${esc(e.connName ?? "—")}</span>
      <span class="log-sum mono">${esc(sum)}</span>
      <span class="log-meta num">${st === "pending" ? "" : fmtMs(e.ms)}${e.truncated ? " · 截断" : ""}</span>
      <span class="log-state" aria-label="${st === "ok" ? "成功" : st === "pending" ? "还没有回音" : "出错"}">${st === "ok" ? "" : st === "pending" ? ICONS.alert : ICONS.error}</span>
    </button></li>`;
    })
    .join("")}</ul>${l.more ? `<p class="log-more muted">这一天还有 ${l.more} 条更早的没显示</p>` : ""}`;
}

function renderLogDetail(e: LogEntry): string {
  return `<div class="detail">
    <header class="editor-head">
      ${iconBtn("log-close", ICONS.back, "返回列表", "", "narrow-only")}
      <h2>${esc(TOOL_TITLE[e.tool] ?? e.tool)}</h2>
      <span class="mono muted">${esc(e.tool)}</span>
      ${iconBtn("log-close", ICONS.close, "关闭", "", "wide-only")}
    </header>
    <div class="editor-body">
      <dl class="meta">
        <dt>时间</dt><dd class="num">${new Date(e.at).toLocaleString("zh-CN", { hour12: false })}</dd>
        <dt>连接</dt><dd class="mono">${esc(e.connName ?? "—")}</dd>
        <dt>结果</dt><dd>${e.pending ? `<span class="warn-text">${esc(PENDING_TEXT)}</span>` : `${e.ok ? `<span class="ok-text">成功</span>` : `<span class="err-text">出错</span>`} · ${fmtMs(e.ms)} · ${fmtSize(e.size)}${e.truncated ? " · 截断了" : ""}`}</dd>
        ${e.session ? `<dt>对话</dt><dd class="mono">${esc(e.session)}</dd>` : ""}
      </dl>
      <section class="block"><h4>参数${iconBtn("copy", ICONS.copy, "复制参数", 'data-copy="args"', "xs")}</h4><pre class="mono">${esc(JSON.stringify(e.args, null, 2))}</pre></section>
      <section class="block"><h4>${e.ok ? "回给 AI 的结果" : "错误"}${iconBtn("copy", ICONS.copy, "复制结果", 'data-copy="output"', "xs")}</h4><pre class="mono out">${esc(e.output)}</pre></section>
    </div>
  </div>`;
}

export function renderConfirm(c: { title: string; desc: string; ok: string; cancel?: string; danger: boolean }): string {
  return `<div class="modal-backdrop" data-act="confirm-cancel">
    <div class="modal-card" role="alertdialog" aria-modal="true" aria-labelledby="cf-title" aria-describedby="cf-desc" data-stop="1">
      <h3 class="modal-title" id="cf-title">${esc(c.title)}</h3>
      <p class="modal-desc" id="cf-desc">${esc(c.desc)}</p>
      <div class="modal-footer">
        <button type="button" class="text-btn" data-act="confirm-cancel">${esc(c.cancel ?? "取消")}</button>
        <button type="button" class="text-btn ${c.danger ? "destructive" : "primary"}" data-act="confirm-ok">${esc(c.ok)}</button>
      </div>
    </div>
  </div>`;
}
