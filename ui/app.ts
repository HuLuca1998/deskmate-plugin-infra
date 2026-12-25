/**
 * 「服务器与数据」页：连接的增删改、测试、只读 / 可操作，和调用记录。状态在这，画法在 view.ts。
 * 添加、编辑是居中弹窗（#dialog-root，不压右下角的悬浮栏）；确认框在它上面一层（#modal-root）。
 * 都经 ctx.call 调插件的命令（插件接口 3.0：有调用才起进程）；命令改了连接推 infra.changed，有新调用推 infra.logged。
 */
// @ts-expect-error 由 Deskmate 插件宿主在运行时提供
import { connect } from "/__deskmate/sdk.js";
import { ICONS } from "./icons.ts";
import { type ConnView, connOf, debounce, draftOf, fieldsFor, isDirty, type Kind, latest, type LogEntry, type LogLine, type ProbeResult, slugName, switchKind, todayKey, toastPolicy } from "./logic.ts";
import { type Editor, renderApp, renderConfirm, renderEditor, type State } from "./view.ts";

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
const dialogRoot = document.getElementById("dialog-root") as HTMLElement;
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
  sshHosts: [],
  log: { days: [], day: todayKey(), conn: "", failedOnly: false, entries: [], loaded: false, detail: null },
};

/** 调插件的命令 infra.<op>；命令抛的错宿主原样带过来（message 就是那句话） */
const call = <T>(op: string, args?: unknown): Promise<T> => ctx.call<T>(`infra.${op}`, args ?? {});
const msg = (e: unknown) => (e instanceof Error ? e.message : String(e)).replace(/^Error:\s*/, "");

function applyTheme(t: HostTheme | undefined) {
  if (!t) return;
  document.documentElement.dataset.scheme = t.scheme;
  for (const [k, v] of Object.entries(t.vars)) if (k.startsWith("--")) document.documentElement.style.setProperty(k, v);
}

function toast(text: string, level: "ok" | "warn" | "danger" | "info" = "info") {
  const policy = toastPolicy(level);
  const el = document.createElement("div");
  el.className = `toast ${level}`;
  el.setAttribute("role", policy.role);
  const words = document.createElement("span");
  words.textContent = text;
  el.appendChild(words);
  const leave = () => {
    el.style.transition = "opacity 140ms ease-in, transform 140ms ease-in";
    el.style.opacity = "0";
    el.style.transform = "translateY(6px)";
    setTimeout(() => el.remove(), 160);
  };
  if (policy.sticky) {
    // 出错的话留着，主人看完自己关：句子长（「x、y 经过这台服务器，先改掉它们」），过后也没有别处可查
    const close = document.createElement("button");
    close.type = "button";
    close.className = "icon-btn xs toast-close";
    close.title = "关闭";
    close.setAttribute("aria-label", "关闭这条提示");
    close.innerHTML = ICONS.close;
    close.addEventListener("click", leave);
    el.appendChild(close);
  } else setTimeout(leave, 3200);
  toasts.appendChild(el);
}

/** 下一次重画后要滚到看得见的元素 */
let reveal: string | undefined;

/** 窄到详情盖住列表的宽度（和 infra.css 里的断点一致） */
const narrow = window.matchMedia("(max-width: 819.98px)");

/** 重画整页和开着的弹窗；正在输入的框保住焦点和光标 */
function render() {
  const active = document.activeElement as HTMLInputElement | null;
  const key = active?.dataset?.field ?? (active?.dataset?.pw ? `pw:${active.dataset.pw}` : undefined);
  // 记录页顶上的两个下拉框：选完整页重画，焦点要还回去，不然键盘得从头 Tab
  const picker = !key && active && app.contains(active) && active.dataset?.log ? `[data-log="${CSS.escape(active.dataset.log)}"]` : undefined;
  const sel = key && "selectionStart" in active! ? [active!.selectionStart, active!.selectionEnd] : undefined;
  // 焦点在按钮上（比如刚关了弹窗、回到「+」）：重画后按 data-act / data-id / data-kind / data-tab 找回同一个
  const btn = !key && active && app.contains(active) && active.dataset?.act ? actSelector(active) : undefined;
  const scroll = [...document.querySelectorAll<HTMLElement>(".main, .editor-body")].map((el) => el.scrollTop);
  app.innerHTML = renderApp(state);
  syncDialog();
  [...document.querySelectorAll<HTMLElement>(".main, .editor-body")].forEach((el, i) => {
    el.scrollTop = scroll[i] ?? 0;
  });
  if (reveal) {
    // 弹窗里刚出来的报错 / 测试结果在底下：滚到看得见
    document.querySelector(reveal)?.scrollIntoView({ block: "nearest" });
    reveal = undefined;
  }
  if (btn) app.querySelector<HTMLElement>(btn)?.focus({ preventScroll: true });
  if (picker) app.querySelector<HTMLElement>(picker)?.focus({ preventScroll: true });
  // 窄的时候详情盖在列表上面：底下的列表不该还能 Tab 到、被读屏读到
  const main = app.querySelector<HTMLElement>(".main");
  if (main) main.inert = state.tab === "log" && !!state.log.detail && narrow.matches;
  // 焦点只还给还开着的那一层：弹窗正在淡出时里面的框不算
  const live = state.editor ? dialogRoot.querySelector<HTMLElement>(".dlg-backdrop:not(.closing)") : app;
  if (key && live) {
    const el = live.querySelector<HTMLInputElement>(key.startsWith("pw:") ? `[data-pw="${key.slice(3)}"]` : `[data-field="${key}"]`);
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

/** 认得出「同一个按钮」的选择器 */
function actSelector(el: HTMLElement): string {
  return ["act", "id", "kind", "tab"]
    .filter((k) => el.dataset[k])
    .map((k) => `[data-${k}="${CSS.escape(el.dataset[k] as string)}"]`)
    .join("");
}

/* ───────── 弹窗 ───────── */

/** 开弹窗的那个按钮：关了把焦点还给它（重画过就按 data-act / data-id 找回来） */
let opener: string | undefined;
let closing: ReturnType<typeof setTimeout> | undefined;

/** 弹窗跟着 state.editor：有就（建好外层再）换内容，没有就淡出拿掉 */
function syncDialog() {
  const e = state.editor;
  let shell = dialogRoot.querySelector<HTMLElement>(".dlg-backdrop:not(.closing)");
  if (!e) {
    if (shell) closeDialogShell(shell);
    return;
  }
  if (!shell) {
    shell = document.createElement("div");
    shell.className = "dlg-backdrop";
    shell.innerHTML = '<div class="dlg" role="dialog" aria-modal="true" aria-labelledby="dlg-title"></div>';
    dialogRoot.appendChild(shell);
  }
  // 弹窗开着时后面的页面不能点、不能 Tab 进去、读屏也跳过
  app.inert = true;
  (shell.firstElementChild as HTMLElement).innerHTML = renderEditor(state, e);
}

function closeDialogShell(shell: HTMLElement) {
  app.inert = false;
  shell.inert = true;
  shell.classList.add("closing");
  const gone = () => {
    clearTimeout(closing);
    shell.remove();
  };
  shell.addEventListener("animationend", (ev) => ev.target === shell && gone());
  // 减弱动效、看不见时可能不出 animationend：兜底
  closing = setTimeout(gone, 400);
  const o = opener;
  opener = undefined;
  if (!o) return;
  // 空态的种类卡片加了第一条就不在了：退到顶栏的「+」
  (app.querySelector<HTMLElement>(o) ?? app.querySelector<HTMLElement>('[data-act="new"]'))?.focus({ preventScroll: true });
}

/** 弹窗里能拿到焦点的，按顺序 */
function focusables(root: HTMLElement): HTMLElement[] {
  return [...root.querySelectorAll<HTMLElement>('button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [href], [tabindex]:not([tabindex="-1"])')].filter(
    (el) => el.tabIndex >= 0 && el.offsetParent !== null,
  );
}

/** 最上面那层：确认框，没有就是编辑弹窗 */
function topLayer(): HTMLElement | null {
  return modal.querySelector<HTMLElement>(".modal-card") ?? dialogRoot.querySelector<HTMLElement>(".dlg-backdrop:not(.closing) .dlg");
}

const dirty = (e: Editor) => isDirty(e, e.initial);

/** 关弹窗：改过的先问一句（Esc、右上角的关闭）；「取消」按钮直接关 */
function dismissEditor(askFirst: boolean) {
  const e = state.editor;
  // 正在保存时不关：关了之后保存要是失败，报错写在已经丢掉的表单上，主人会以为存好了
  if (!e || e.saving) return;
  if (askFirst && dirty(e)) {
    ask({ title: "放弃没保存的修改？", desc: "这次填的内容不会保存。", ok: "放弃", cancel: "继续编辑", danger: true }, async () => {
      state.editor = null;
      render();
    });
    return;
  }
  state.editor = null;
  render();
}

const connLoads = latest();
const logLoads = latest();

async function loadConns() {
  const mine = connLoads.next();
  try {
    const r = await call<{ connections: ConnView[] }>("list");
    if (!connLoads.isCurrent(mine)) return;
    state.conns = r.connections;
    state.loaded = true;
    state.loadError = undefined;
    // 被别处删掉的连接：关掉它的编辑
    if (state.editor && !state.editor.isNew && !state.conns.some((c) => c.id === state.editor?.draft.id)) state.editor = null;
  } catch (e) {
    if (!connLoads.isCurrent(mine)) return;
    // 留在列表上方直到下一次成功：第一次之后的刷新失败时，下面的列表是旧的
    state.loadError = `连接清单没取到：${msg(e)}`;
  }
  render();
}

async function loadLog() {
  // 快速切日期、切连接，或一串新调用到来：先发的请求后回来时不盖掉新的选择
  const mine = logLoads.next();
  try {
    const [d, l] = await Promise.all([
      call<{ days: string[] }>("logDays"),
      call<{ entries: LogLine[]; more?: number }>("log", { day: state.log.day, conn: state.log.conn || undefined, failedOnly: state.log.failedOnly }),
    ]);
    if (!logLoads.isCurrent(mine)) return;
    state.log.days = d.days.includes(todayKey()) ? d.days : [todayKey(), ...d.days];
    state.log.entries = l.entries;
    state.log.more = typeof l.more === "number" ? l.more : 0;
    state.log.loaded = true;
    state.log.error = undefined;
  } catch (e) {
    if (!logLoads.isCurrent(mine)) return;
    // 写在页面上、带重试，直到下一次成功（第一次就失败时不能一直是骨架屏）
    state.log.error = `调用记录没取到：${msg(e)}`;
  }
  render();
}

function openEditor(kind: Kind, from: HTMLElement, c?: ConnView) {
  const draft = draftOf(c, kind);
  opener = actSelector(from);
  state.editor = { isNew: !c, kind, draft, initial: { ...draft }, pw: { read: "", op: "" }, clear: { read: false, op: false }, testing: false, saving: false };
  render();
  // 焦点进第一个输入框（新建时类型切换在它上面，Tab 往回就到）
  dialogRoot.querySelector<HTMLInputElement>("#f-name")?.focus();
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
    reveal = ".dlg .form-error";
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
  reveal = e.error ? ".dlg .form-error" : ".dlg .probe";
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

/** 确认框关了把焦点还回去 */
let beforeConfirm: HTMLElement | null = null;

function ask(c: { title: string; desc: string; ok: string; cancel?: string; danger: boolean }, run: () => Promise<void>) {
  confirmRun = run;
  beforeConfirm = document.activeElement as HTMLElement | null;
  modal.innerHTML = renderConfirm(c);
  // 危险的默认停在「取消」上，回车不会误删
  modal.querySelector<HTMLButtonElement>(c.danger ? '[data-act="confirm-cancel"].text-btn' : '[data-act="confirm-ok"]')?.focus();
}

function closeConfirm() {
  confirmRun = undefined;
  modal.innerHTML = "";
  if (beforeConfirm?.isConnected) beforeConfirm.focus({ preventScroll: true });
  beforeConfirm = null;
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
    render();
    if (state.tab === "log") void loadLog();
  },
  new: (el) => openEditor((el.dataset.kind as Kind) ?? "server", el),
  edit: (el) => {
    const c = state.conns.find((x) => x.id === el.dataset.id);
    if (c) openEditor(c.kind, el, c);
  },
  /** 新建时切种类：通用的几项留着，其余按新种类重来；没填过东西就不算改过 */
  kind: (el) => {
    const e = state.editor;
    const to = el.dataset.kind as Kind;
    if (!e?.isNew || !to || to === e.kind) return;
    // 正在测试、保存时不切（按钮也是禁用的）：那次测试的结果会写回旧的表单，新表单的「测试」就一直转下去
    if (e.testing || e.saving) return;
    const next = switchKind(e, to);
    const initial = switchKind({ kind: e.kind, draft: e.initial, pw: { read: "", op: "" }, clear: { read: false, op: false } }, to).draft;
    state.editor = { ...e, ...next, initial, probe: undefined, error: undefined, testing: false, saving: false };
    render();
    dialogRoot.querySelector<HTMLElement>(`[data-act="kind"][data-kind="${to}"]`)?.focus();
  },
  dismiss: () => dismissEditor(true),
  "cancel-editor": () => dismissEditor(false),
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
    // 点在编辑弹窗的遮罩上（卡片外）：没改过就关，改过的不关，免得手滑丢了填的
    if (target.classList.contains("dlg-backdrop") && !target.classList.contains("closing")) {
      if (state.editor && !dirty(state.editor)) dismissEditor(false);
      return;
    }
    const el = target.closest<HTMLElement>("[data-act]");
    // 点在确认框卡片里（不是按钮）不关
    if (el?.dataset.act === "confirm-cancel" && target.closest("[data-stop]") && !target.closest("button")) return;
    if (!el) return;
    const fn = actions[el.dataset.act ?? ""];
    if (fn) {
      ev.preventDefault();
      void fn(el);
    }
  });
  // 编辑弹窗里的表单：单行框里按回车就是保存（浏览器自带的隐式提交）
  dialogRoot.addEventListener("submit", (ev) => {
    ev.preventDefault();
    void saveEditor();
  });
  dialogRoot.addEventListener("input", (ev) => {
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
  dialogRoot.addEventListener("focusout", (ev) => {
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
    // Tab 只在最上面那层里转：确认框，或者编辑弹窗
    if (ev.key === "Tab") {
      const layer = topLayer();
      if (!layer) return;
      const list = focusables(layer);
      if (!list.length) return;
      const first = list[0] as HTMLElement;
      const last = list[list.length - 1] as HTMLElement;
      const at = document.activeElement as HTMLElement | null;
      if (!at || !layer.contains(at)) {
        ev.preventDefault();
        (ev.shiftKey ? last : first).focus();
      } else if (ev.shiftKey && at === first) {
        ev.preventDefault();
        last.focus();
      } else if (!ev.shiftKey && at === last) {
        ev.preventDefault();
        first.focus();
      }
      return;
    }
    // 类型切换是一组单选：左右键换
    if ((ev.key === "ArrowLeft" || ev.key === "ArrowRight") && (ev.target as HTMLElement).dataset?.act === "kind") {
      const btns = [...dialogRoot.querySelectorAll<HTMLElement>('[data-act="kind"]')];
      const i = btns.indexOf(ev.target as HTMLElement);
      const next = btns[(i + (ev.key === "ArrowRight" ? 1 : btns.length - 1)) % btns.length];
      if (next) {
        ev.preventDefault();
        actions.kind?.(next);
      }
      return;
    }
    if (ev.key !== "Escape") return;
    if (modal.innerHTML) closeConfirm();
    else if (state.editor) dismissEditor(true);
    else if (state.log.detail) {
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
  // 一串调用连着来（agent 一口气查十几样）：合成一次再读记录，不是来一条读一遍整天的文件
  const refreshLog = debounce(() => {
    if (state.tab === "log" && state.log.day === todayKey()) void loadLog();
  }, 300);
  ctx.onMessage("infra.logged", refreshLog);
  narrow.addEventListener("change", () => render());
  await loadConns();
  call<{ hosts: string[] }>("sshHosts")
    .then((r) => {
      state.sshHosts = r.hosts;
    })
    .catch(() => {});
}

// 没连上宿主、起头哪一步抛了错：页面不能是一片空白
main().catch((e) => {
  app.innerHTML = "";
  const box = document.createElement("div");
  box.className = "empty";
  const p = document.createElement("p");
  p.className = "muted";
  p.setAttribute("role", "alert");
  p.textContent = `这一页没起来：${msg(e)}。关掉重开试试`;
  box.appendChild(p);
  app.appendChild(box);
});
