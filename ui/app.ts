/**
 * 「服务器与数据」页：连接的增删改、测试、只读 / 可操作，和调用记录。状态在这，画法在 view.ts。
 * 后台改了推 infra.changed，有新调用推 infra.logged，后台（重新）起来推 infra.ready。
 */
// @ts-expect-error 由 Deskmate 插件宿主在运行时提供
import { connect } from "/__deskmate/sdk.js";
import { type ConnView, connOf, draftOf, fieldsFor, type Kind, type LogEntry, type LogLine, type ProbeResult, slugName, todayKey } from "./logic.ts";
import { type Editor, renderApp, renderConfirm, type State } from "./view.ts";

interface HostTheme {
  scheme: "light" | "dark";
  vars: Record<string, string>;
}
interface PageContext {
  call<T = unknown>(method: string, params?: unknown): Promise<T>;
  onMessage(topic: string, fn: (data: unknown) => void): () => void;
  theme(): HostTheme | undefined;
  onTheme(fn: (t: HostTheme) => void): () => void;
}

const app = document.getElementById("app") as HTMLElement;
const modal = document.getElementById("modal-root") as HTMLElement;
const toasts = document.getElementById("toast-root") as HTMLElement;
let ctx: PageContext;
let confirmRun: (() => Promise<void>) | undefined;

const state: State = {
  tab: "conns",
  conns: [],
  loaded: false,
  probes: {},
  testing: {},
  expanded: {},
  editor: null,
  addMenu: false,
  sshHosts: [],
  log: { days: [], day: todayKey(), conn: "", failedOnly: false, entries: [], loaded: false, detail: null },
};

/** 调后台；后台回 { failed } 就当出错抛出（见 src/main.ts 注册处） */
async function call<T>(op: string, args?: unknown): Promise<T> {
  const r = await ctx.call<T | { failed: string }>(`infra.${op}`, args ?? {});
  if (r && typeof r === "object" && typeof (r as { failed?: unknown }).failed === "string") throw new Error((r as { failed: string }).failed);
  return r as T;
}
const msg = (e: unknown) => (e instanceof Error ? e.message : String(e)).replace(/^Error:\s*/, "");

function applyTheme(t: HostTheme | undefined) {
  if (!t) return;
  document.documentElement.dataset.scheme = t.scheme;
  for (const [k, v] of Object.entries(t.vars)) if (k.startsWith("--")) document.documentElement.style.setProperty(k, v);
}

function toast(text: string, level: "ok" | "warn" | "danger" | "info" = "info") {
  const el = document.createElement("div");
  el.className = `toast ${level}`;
  el.setAttribute("role", "status");
  el.textContent = text;
  toasts.appendChild(el);
  setTimeout(() => {
    el.style.transition = "opacity 140ms ease-in, transform 140ms ease-in";
    el.style.opacity = "0";
    el.style.transform = "translateY(6px)";
    setTimeout(() => el.remove(), 160);
  }, 3200);
}

/** 下一次重画后要滚到看得见的元素 */
let reveal: string | undefined;

/** 重画整页；正在输入的框保住焦点和光标 */
function render() {
  const active = document.activeElement as HTMLInputElement | null;
  const key = active?.dataset?.field ?? (active?.dataset?.pw ? `pw:${active.dataset.pw}` : undefined);
  const sel = key && "selectionStart" in active! ? [active!.selectionStart, active!.selectionEnd] : undefined;
  const scroll = [...app.querySelectorAll<HTMLElement>(".main, .editor-body")].map((el) => el.scrollTop);
  app.innerHTML = renderApp(state);
  [...app.querySelectorAll<HTMLElement>(".main, .editor-body")].forEach((el, i) => {
    el.scrollTop = scroll[i] ?? 0;
  });
  if (reveal) {
    // 编辑框里刚出来的报错 / 测试结果在底下：滚到看得见
    app.querySelector(reveal)?.scrollIntoView({ block: "nearest" });
    reveal = undefined;
  }
  if (key) {
    const el = app.querySelector<HTMLInputElement>(key.startsWith("pw:") ? `[data-pw="${key.slice(3)}"]` : `[data-field="${key}"]`);
    if (el) {
      el.focus({ preventScroll: true });
      const [from, to] = sel ?? [];
      if (typeof from === "number" && el.setSelectionRange) {
        try {
          el.setSelectionRange(from, to ?? from);
        } catch {}
      }
    }
  }
}

async function loadConns() {
  try {
    const r = await call<{ connections: ConnView[] }>("list");
    state.conns = r.connections;
    state.loaded = true;
    state.loadError = undefined;
    // 被别处删掉的连接：关掉它的编辑
    if (state.editor && !state.editor.isNew && !state.conns.some((c) => c.id === state.editor?.draft.id)) state.editor = null;
  } catch (e) {
    state.loadError = `连接清单没取到：${msg(e)}`;
  }
  render();
}

async function loadLog() {
  try {
    const [d, l] = await Promise.all([
      call<{ days: string[] }>("logDays"),
      call<{ entries: LogLine[] }>("log", { day: state.log.day, conn: state.log.conn || undefined, failedOnly: state.log.failedOnly }),
    ]);
    state.log.days = d.days.includes(todayKey()) ? d.days : [todayKey(), ...d.days];
    state.log.entries = l.entries;
    state.log.loaded = true;
  } catch (e) {
    toast(`调用记录没取到：${msg(e)}`, "danger");
  }
  render();
}

function openEditor(kind: Kind, c?: ConnView) {
  state.addMenu = false;
  state.editor = { isNew: !c, kind, draft: draftOf(c, kind), pw: { read: "", op: "" }, clear: { read: false, op: false }, testing: false, saving: false };
  render();
  if (!c) app.querySelector<HTMLInputElement>("#f-name")?.focus();
}

function passwordsOf(e: Editor): Record<string, string | null> {
  const out: Record<string, string | null> = {};
  for (const role of ["read", "op"] as const) {
    if (e.pw[role]) out[role] = e.pw[role];
    else if (e.clear[role]) out[role] = null;
  }
  return out;
}

function connPayload(e: Editor) {
  const servers = state.conns.filter((c) => c.kind === "server").map((c) => ({ id: c.id, name: c.name }));
  return connOf({ ...e.draft, name: slugName(e.draft.name ?? "") }, fieldsFor(e.kind, servers, e.draft.id));
}

async function saveEditor() {
  const e = state.editor;
  if (!e || e.saving) return;
  e.draft.name = slugName(e.draft.name ?? "");
  e.saving = true;
  e.error = undefined;
  render();
  try {
    const r = await call<{ connection: ConnView }>("save", { connection: connPayload(e), passwords: passwordsOf(e) });
    state.editor = null;
    toast(e.isNew ? `已添加 ${r.connection.name}。到项目设置的「资源」里勾上它` : `已保存 ${r.connection.name}`, "ok");
    // 改过的连接，旧的测试结果作废；编辑框里刚测过的（测的就是这份）留着
    if (e.probe) state.probes[r.connection.id] = e.probe;
    else delete state.probes[r.connection.id];
    delete state.expanded[r.connection.id];
    await loadConns();
  } catch (err) {
    e.saving = false;
    e.error = msg(err);
    reveal = ".editor .form-error";
    render();
  }
}

async function testDraft() {
  const e = state.editor;
  if (!e || e.testing) return;
  e.testing = true;
  e.probe = undefined;
  e.error = undefined;
  render();
  try {
    e.probe = await call<ProbeResult>("test", { draft: connPayload(e), passwords: passwordsOf(e) });
  } catch (err) {
    e.error = msg(err);
  }
  e.testing = false;
  reveal = e.error ? ".editor .form-error" : ".editor .probe";
  if (state.editor === e) render();
}

async function testSaved(id: string) {
  state.testing[id] = true;
  render();
  try {
    const r = await call<ProbeResult>("test", { id });
    state.probes[id] = r;
    state.expanded[id] = !r.ok || r.warnings.length > 0;
  } catch (err) {
    toast(msg(err), "danger");
  }
  delete state.testing[id];
  render();
}

function ask(c: { title: string; desc: string; ok: string; danger: boolean }, run: () => Promise<void>) {
  confirmRun = run;
  modal.innerHTML = renderConfirm(c);
  modal.querySelector<HTMLButtonElement>('[data-act="confirm-ok"]')?.focus();
}

function closeConfirm() {
  confirmRun = undefined;
  modal.innerHTML = "";
}

async function openLogDetail(id: string) {
  try {
    const r = await call<{ entry: LogEntry }>("logDetail", { day: state.log.day, id });
    state.log.detail = r.entry;
  } catch (e) {
    toast(msg(e), "danger");
  }
  render();
}

const actions: Record<string, (el: HTMLElement) => void | Promise<void>> = {
  tab: (el) => {
    state.tab = el.dataset.tab === "log" ? "log" : "conns";
    state.addMenu = false;
    render();
    if (state.tab === "log") void loadLog();
  },
  "add-menu": () => {
    state.addMenu = !state.addMenu;
    render();
    if (state.addMenu) app.querySelector<HTMLElement>(".menu-item")?.focus();
  },
  new: (el) => openEditor((el.dataset.kind as Kind) ?? "server"),
  edit: (el) => {
    const c = state.conns.find((x) => x.id === el.dataset.id);
    if (c) openEditor(c.kind, c);
  },
  "close-editor": () => {
    state.editor = null;
    render();
  },
  mode: (el) => {
    if (!state.editor) return;
    state.editor.draft.mode = el.dataset.mode === "operate" ? "operate" : "read";
    render();
  },
  "toggle-disabled": () => {
    if (!state.editor) return;
    state.editor.draft.disabled = state.editor.draft.disabled === "1" ? "" : "1";
    render();
  },
  "clear-pw": (el) => {
    if (!state.editor) return;
    const role = el.dataset.role === "op" ? "op" : "read";
    state.editor.clear[role] = true;
    state.editor.pw[role] = "";
    render();
  },
  "test-draft": () => testDraft(),
  test: (el) => (el.dataset.id ? testSaved(el.dataset.id) : undefined),
  expand: (el) => {
    const id = el.dataset.id ?? "";
    state.expanded[id] = !state.expanded[id];
    render();
  },
  delete: (el) => {
    const c = state.conns.find((x) => x.id === el.dataset.id);
    if (!c) return;
    ask(
      { title: `删除连接「${c.name}」？`, desc: "存的密码一起删掉；勾了它的项目里也就没有了。调用记录留着。", ok: "删除", danger: true },
      async () => {
        await call("remove", { id: c.id });
        if (state.editor?.draft.id === c.id) state.editor = null;
        delete state.probes[c.id];
        toast(`已删除 ${c.name}`, "ok");
        await loadConns();
      },
    );
  },
  reload: () => loadConns(),
  "failed-only": () => {
    state.log.failedOnly = !state.log.failedOnly;
    state.log.detail = null;
    void loadLog();
  },
  "log-refresh": () => loadLog(),
  "log-clear": () =>
    ask({ title: "清空全部调用记录？", desc: "所有日子的记录都删掉，删了找不回来。", ok: "清空", danger: true }, async () => {
      await call("logClear");
      state.log.detail = null;
      await loadLog();
    }),
  "log-open": (el) => openLogDetail(el.dataset.id ?? ""),
  "log-close": () => {
    state.log.detail = null;
    render();
  },
  copy: async (el) => {
    const d = state.log.detail;
    if (!d) return;
    const text = el.dataset.copy === "args" ? JSON.stringify(d.args, null, 2) : d.output;
    try {
      await navigator.clipboard.writeText(text);
      toast("已复制", "ok");
    } catch {
      toast("复制不了：浏览器不让这个页面写剪贴板", "warn");
    }
  },
  "confirm-cancel": () => closeConfirm(),
  "confirm-ok": async () => {
    const run = confirmRun;
    closeConfirm();
    try {
      await run?.();
    } catch (e) {
      toast(msg(e), "danger");
    }
  },
};

function bind() {
  document.addEventListener("click", (ev) => {
    const target = ev.target as HTMLElement;
    const el = target.closest<HTMLElement>("[data-act]");
    // 点在确认框卡片里（不是按钮）不关
    if (el?.dataset.act === "confirm-cancel" && target.closest("[data-stop]") && !target.closest("button")) return;
    if (!el) {
      if (state.addMenu && !target.closest(".add-wrap")) {
        state.addMenu = false;
        render();
      }
      return;
    }
    if (state.addMenu && el.dataset.act !== "add-menu" && el.dataset.act !== "new") state.addMenu = false;
    const fn = actions[el.dataset.act ?? ""];
    if (fn) {
      ev.preventDefault();
      void fn(el);
    }
  });
  app.addEventListener("submit", (ev) => {
    ev.preventDefault();
    void saveEditor();
  });
  app.addEventListener("input", (ev) => {
    const el = ev.target as HTMLInputElement;
    const e = state.editor;
    if (!e) return;
    // 改了就不算测过了：保存时不把这次之前的结果带到列表上（框里那份下次重画时消失）
    if (el.dataset.field || el.dataset.pw) e.probe = undefined;
    if (el.dataset.field) e.draft[el.dataset.field] = el.value;
    else if (el.dataset.pw === "read" || el.dataset.pw === "op") {
      e.pw[el.dataset.pw] = el.value;
      if (el.value) e.clear[el.dataset.pw] = false;
    }
  });
  app.addEventListener("change", (ev) => {
    const el = ev.target as HTMLSelectElement;
    if (el.dataset.log === "day") state.log.day = el.value;
    else if (el.dataset.log === "conn") state.log.conn = el.value;
    else return;
    state.log.detail = null;
    void loadLog();
  });
  app.addEventListener("focusout", (ev) => {
    const el = ev.target as HTMLInputElement;
    if (el.dataset.field === "name" && state.editor) {
      const slug = slugName(el.value);
      if (slug !== el.value) {
        el.value = slug;
        state.editor.draft.name = slug;
      }
    }
  });
  document.addEventListener("keydown", (ev) => {
    if (ev.key !== "Escape") return;
    if (modal.innerHTML) closeConfirm();
    else if (state.addMenu) {
      state.addMenu = false;
      render();
    } else if (state.editor) {
      state.editor = null;
      render();
    } else if (state.log.detail) {
      state.log.detail = null;
      render();
    }
  });
}

async function main() {
  ctx = (await connect()) as PageContext;
  applyTheme(ctx.theme());
  ctx.onTheme(applyTheme);
  bind();
  render();
  ctx.onMessage("infra.changed", () => void loadConns());
  ctx.onMessage("infra.ready", () => void loadConns());
  ctx.onMessage("infra.logged", () => {
    if (state.tab === "log" && state.log.day === todayKey()) void loadLog();
  });
  await loadConns();
  call<{ hosts: string[] }>("sshHosts")
    .then((r) => {
      state.sshHosts = r.hosts;
    })
    .catch(() => {});
}

void main();
