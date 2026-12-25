import { connect } from "/__deskmate/sdk.js";
import { ICONS } from "./icons.js";
import { connOf, debounce, draftOf, fieldsFor, isDirty, latest, slugName, switchKind, todayKey, toastPolicy } from "./logic.js";
import { renderApp, renderConfirm, renderEditor } from "./view.js";
const app = document.getElementById("app");
const modal = document.getElementById("modal-root");
const dialogRoot = document.getElementById("dialog-root");
const toasts = document.getElementById("toast-root");
let ctx;
let confirmRun;
const state = {
    tab: "conns",
    conns: [],
    loaded: false,
    probes: {},
    testing: {},
    expanded: {},
    editor: null,
    sshHosts: [],
    log: {
        days: [],
        day: todayKey(),
        conn: "",
        failedOnly: false,
        entries: [],
        loaded: false,
        detail: null
    }
};
const call = (op, args)=>ctx.call(`infra.${op}`, args ?? {});
const msg = (e)=>(e instanceof Error ? e.message : String(e)).replace(/^Error:\s*/, "");
function applyTheme(t) {
    if (!t) return;
    document.documentElement.dataset.scheme = t.scheme;
    for (const [k, v] of Object.entries(t.vars))if (k.startsWith("--")) document.documentElement.style.setProperty(k, v);
}
function toast(text, level = "info") {
    const policy = toastPolicy(level);
    const el = document.createElement("div");
    el.className = `toast ${level}`;
    el.setAttribute("role", policy.role);
    const words = document.createElement("span");
    words.textContent = text;
    el.appendChild(words);
    const leave = ()=>{
        el.style.transition = "opacity 140ms ease-in, transform 140ms ease-in";
        el.style.opacity = "0";
        el.style.transform = "translateY(6px)";
        setTimeout(()=>el.remove(), 160);
    };
    if (policy.sticky) {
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
let reveal;
const narrow = window.matchMedia("(max-width: 819.98px)");
function render() {
    const active = document.activeElement;
    const key = active?.dataset?.field ?? (active?.dataset?.pw ? `pw:${active.dataset.pw}` : undefined);
    const picker = !key && active && app.contains(active) && active.dataset?.log ? `[data-log="${CSS.escape(active.dataset.log)}"]` : undefined;
    const sel = key && "selectionStart" in active ? [
        active.selectionStart,
        active.selectionEnd
    ] : undefined;
    const btn = !key && active && app.contains(active) && active.dataset?.act ? actSelector(active) : undefined;
    const scroll = [
        ...document.querySelectorAll(".main, .editor-body")
    ].map((el)=>el.scrollTop);
    app.innerHTML = renderApp(state);
    syncDialog();
    [
        ...document.querySelectorAll(".main, .editor-body")
    ].forEach((el, i)=>{
        el.scrollTop = scroll[i] ?? 0;
    });
    if (reveal) {
        document.querySelector(reveal)?.scrollIntoView({
            block: "nearest"
        });
        reveal = undefined;
    }
    if (btn) app.querySelector(btn)?.focus({
        preventScroll: true
    });
    if (picker) app.querySelector(picker)?.focus({
        preventScroll: true
    });
    const main = app.querySelector(".main");
    if (main) main.inert = state.tab === "log" && !!state.log.detail && narrow.matches;
    const live = state.editor ? dialogRoot.querySelector(".dlg-backdrop:not(.closing)") : app;
    if (key && live) {
        const el = live.querySelector(key.startsWith("pw:") ? `[data-pw="${key.slice(3)}"]` : `[data-field="${key}"]`);
        if (el) {
            el.focus({
                preventScroll: true
            });
            const [from, to] = sel ?? [];
            if (typeof from === "number" && el.setSelectionRange) {
                try {
                    el.setSelectionRange(from, to ?? from);
                } catch  {}
            }
        }
    }
}
function actSelector(el) {
    return [
        "act",
        "id",
        "kind",
        "tab"
    ].filter((k)=>el.dataset[k]).map((k)=>`[data-${k}="${CSS.escape(el.dataset[k])}"]`).join("");
}
let opener;
let closing;
function syncDialog() {
    const e = state.editor;
    let shell = dialogRoot.querySelector(".dlg-backdrop:not(.closing)");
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
    app.inert = true;
    shell.firstElementChild.innerHTML = renderEditor(state, e);
}
function closeDialogShell(shell) {
    app.inert = false;
    shell.inert = true;
    shell.classList.add("closing");
    const gone = ()=>{
        clearTimeout(closing);
        shell.remove();
    };
    shell.addEventListener("animationend", (ev)=>ev.target === shell && gone());
    closing = setTimeout(gone, 400);
    const o = opener;
    opener = undefined;
    if (!o) return;
    (app.querySelector(o) ?? app.querySelector('[data-act="new"]'))?.focus({
        preventScroll: true
    });
}
function focusables(root) {
    return [
        ...root.querySelectorAll('button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [href], [tabindex]:not([tabindex="-1"])')
    ].filter((el)=>el.tabIndex >= 0 && el.offsetParent !== null);
}
function topLayer() {
    return modal.querySelector(".modal-card") ?? dialogRoot.querySelector(".dlg-backdrop:not(.closing) .dlg");
}
const dirty = (e)=>isDirty(e, e.initial);
function dismissEditor(askFirst) {
    const e = state.editor;
    if (!e || e.saving) return;
    if (askFirst && dirty(e)) {
        ask({
            title: "放弃没保存的修改？",
            desc: "这次填的内容不会保存。",
            ok: "放弃",
            cancel: "继续编辑",
            danger: true
        }, async ()=>{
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
        const r = await call("list");
        if (!connLoads.isCurrent(mine)) return;
        state.conns = r.connections;
        state.loaded = true;
        state.loadError = undefined;
        if (state.editor && !state.editor.isNew && !state.conns.some((c)=>c.id === state.editor?.draft.id)) state.editor = null;
    } catch (e) {
        if (!connLoads.isCurrent(mine)) return;
        state.loadError = `连接清单没取到：${msg(e)}`;
    }
    render();
}
async function loadLog() {
    const mine = logLoads.next();
    try {
        const [d, l] = await Promise.all([
            call("logDays"),
            call("log", {
                day: state.log.day,
                conn: state.log.conn || undefined,
                failedOnly: state.log.failedOnly
            })
        ]);
        if (!logLoads.isCurrent(mine)) return;
        state.log.days = d.days.includes(todayKey()) ? d.days : [
            todayKey(),
            ...d.days
        ];
        state.log.entries = l.entries;
        state.log.more = typeof l.more === "number" ? l.more : 0;
        state.log.loaded = true;
        state.log.error = undefined;
    } catch (e) {
        if (!logLoads.isCurrent(mine)) return;
        state.log.error = `调用记录没取到：${msg(e)}`;
    }
    render();
}
function openEditor(kind, from, c) {
    const draft = draftOf(c, kind);
    opener = actSelector(from);
    state.editor = {
        isNew: !c,
        kind,
        draft,
        initial: {
            ...draft
        },
        pw: {
            read: "",
            op: ""
        },
        clear: {
            read: false,
            op: false
        },
        testing: false,
        saving: false
    };
    render();
    dialogRoot.querySelector("#f-name")?.focus();
}
function passwordsOf(e) {
    const out = {};
    for (const role of [
        "read",
        "op"
    ]){
        if (e.pw[role]) out[role] = e.pw[role];
        else if (e.clear[role]) out[role] = null;
    }
    return out;
}
function connPayload(e) {
    const servers = state.conns.filter((c)=>c.kind === "server").map((c)=>({
            id: c.id,
            name: c.name
        }));
    return connOf({
        ...e.draft,
        name: slugName(e.draft.name ?? "")
    }, fieldsFor(e.kind, servers, e.draft.id));
}
async function saveEditor() {
    const e = state.editor;
    if (!e || e.saving) return;
    e.draft.name = slugName(e.draft.name ?? "");
    e.saving = true;
    e.error = undefined;
    render();
    try {
        const r = await call("save", {
            connection: connPayload(e),
            passwords: passwordsOf(e)
        });
        state.editor = null;
        toast(e.isNew ? `已添加 ${r.connection.name}。到项目设置的「资源」里勾上它` : `已保存 ${r.connection.name}`, "ok");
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
        e.probe = await call("test", {
            draft: connPayload(e),
            passwords: passwordsOf(e)
        });
    } catch (err) {
        e.error = msg(err);
    }
    e.testing = false;
    reveal = e.error ? ".dlg .form-error" : ".dlg .probe";
    if (state.editor === e) render();
}
async function testSaved(id) {
    state.testing[id] = true;
    render();
    try {
        const r = await call("test", {
            id
        });
        state.probes[id] = r;
        state.expanded[id] = !r.ok || r.warnings.length > 0;
    } catch (err) {
        toast(msg(err), "danger");
    }
    delete state.testing[id];
    render();
}
let beforeConfirm = null;
function ask(c, run) {
    confirmRun = run;
    beforeConfirm = document.activeElement;
    modal.innerHTML = renderConfirm(c);
    modal.querySelector(c.danger ? '[data-act="confirm-cancel"].text-btn' : '[data-act="confirm-ok"]')?.focus();
}
function closeConfirm() {
    confirmRun = undefined;
    modal.innerHTML = "";
    if (beforeConfirm?.isConnected) beforeConfirm.focus({
        preventScroll: true
    });
    beforeConfirm = null;
}
async function openLogDetail(id) {
    try {
        const r = await call("logDetail", {
            day: state.log.day,
            id
        });
        state.log.detail = r.entry;
    } catch (e) {
        toast(msg(e), "danger");
    }
    render();
}
const actions = {
    tab: (el)=>{
        state.tab = el.dataset.tab === "log" ? "log" : "conns";
        render();
        if (state.tab === "log") void loadLog();
    },
    new: (el)=>openEditor(el.dataset.kind ?? "server", el),
    edit: (el)=>{
        const c = state.conns.find((x)=>x.id === el.dataset.id);
        if (c) openEditor(c.kind, el, c);
    },
    kind: (el)=>{
        const e = state.editor;
        const to = el.dataset.kind;
        if (!e?.isNew || !to || to === e.kind) return;
        if (e.testing || e.saving) return;
        const next = switchKind(e, to);
        const initial = switchKind({
            kind: e.kind,
            draft: e.initial,
            pw: {
                read: "",
                op: ""
            },
            clear: {
                read: false,
                op: false
            }
        }, to).draft;
        state.editor = {
            ...e,
            ...next,
            initial,
            probe: undefined,
            error: undefined,
            testing: false,
            saving: false
        };
        render();
        dialogRoot.querySelector(`[data-act="kind"][data-kind="${to}"]`)?.focus();
    },
    dismiss: ()=>dismissEditor(true),
    "cancel-editor": ()=>dismissEditor(false),
    mode: (el)=>{
        if (!state.editor) return;
        state.editor.draft.mode = el.dataset.mode === "operate" ? "operate" : "read";
        render();
    },
    "toggle-disabled": ()=>{
        if (!state.editor) return;
        state.editor.draft.disabled = state.editor.draft.disabled === "1" ? "" : "1";
        render();
    },
    "clear-pw": (el)=>{
        if (!state.editor) return;
        const role = el.dataset.role === "op" ? "op" : "read";
        state.editor.clear[role] = true;
        state.editor.pw[role] = "";
        render();
    },
    "test-draft": ()=>testDraft(),
    test: (el)=>el.dataset.id ? testSaved(el.dataset.id) : undefined,
    expand: (el)=>{
        const id = el.dataset.id ?? "";
        state.expanded[id] = !state.expanded[id];
        render();
    },
    delete: (el)=>{
        const c = state.conns.find((x)=>x.id === el.dataset.id);
        if (!c) return;
        ask({
            title: `删除连接「${c.name}」？`,
            desc: "存的密码一起删掉；勾了它的项目里也就没有了。调用记录留着。",
            ok: "删除",
            danger: true
        }, async ()=>{
            await call("remove", {
                id: c.id
            });
            if (state.editor?.draft.id === c.id) state.editor = null;
            delete state.probes[c.id];
            toast(`已删除 ${c.name}`, "ok");
            await loadConns();
        });
    },
    reload: ()=>loadConns(),
    "failed-only": ()=>{
        state.log.failedOnly = !state.log.failedOnly;
        state.log.detail = null;
        void loadLog();
    },
    "log-refresh": ()=>loadLog(),
    "log-clear": ()=>ask({
            title: "清空全部调用记录？",
            desc: "所有日子的记录都删掉，删了找不回来。",
            ok: "清空",
            danger: true
        }, async ()=>{
            await call("logClear");
            state.log.detail = null;
            await loadLog();
        }),
    "log-open": (el)=>openLogDetail(el.dataset.id ?? ""),
    "log-close": ()=>{
        state.log.detail = null;
        render();
    },
    copy: async (el)=>{
        const d = state.log.detail;
        if (!d) return;
        const text = el.dataset.copy === "args" ? JSON.stringify(d.args, null, 2) : d.output;
        try {
            await navigator.clipboard.writeText(text);
            toast("已复制", "ok");
        } catch  {
            toast("复制不了：浏览器不让这个页面写剪贴板", "warn");
        }
    },
    "confirm-cancel": ()=>closeConfirm(),
    "confirm-ok": async ()=>{
        const run = confirmRun;
        closeConfirm();
        try {
            await run?.();
        } catch (e) {
            toast(msg(e), "danger");
        }
    }
};
function bind() {
    document.addEventListener("click", (ev)=>{
        const target = ev.target;
        if (target.classList.contains("dlg-backdrop") && !target.classList.contains("closing")) {
            if (state.editor && !dirty(state.editor)) dismissEditor(false);
            return;
        }
        const el = target.closest("[data-act]");
        if (el?.dataset.act === "confirm-cancel" && target.closest("[data-stop]") && !target.closest("button")) return;
        if (!el) return;
        const fn = actions[el.dataset.act ?? ""];
        if (fn) {
            ev.preventDefault();
            void fn(el);
        }
    });
    dialogRoot.addEventListener("submit", (ev)=>{
        ev.preventDefault();
        void saveEditor();
    });
    dialogRoot.addEventListener("input", (ev)=>{
        const el = ev.target;
        const e = state.editor;
        if (!e) return;
        if (el.dataset.field || el.dataset.pw) e.probe = undefined;
        if (el.dataset.field) e.draft[el.dataset.field] = el.value;
        else if (el.dataset.pw === "read" || el.dataset.pw === "op") {
            e.pw[el.dataset.pw] = el.value;
            if (el.value) e.clear[el.dataset.pw] = false;
        }
    });
    app.addEventListener("change", (ev)=>{
        const el = ev.target;
        if (el.dataset.log === "day") state.log.day = el.value;
        else if (el.dataset.log === "conn") state.log.conn = el.value;
        else return;
        state.log.detail = null;
        void loadLog();
    });
    dialogRoot.addEventListener("focusout", (ev)=>{
        const el = ev.target;
        if (el.dataset.field === "name" && state.editor) {
            const slug = slugName(el.value);
            if (slug !== el.value) {
                el.value = slug;
                state.editor.draft.name = slug;
            }
        }
    });
    document.addEventListener("keydown", (ev)=>{
        if (ev.key === "Tab") {
            const layer = topLayer();
            if (!layer) return;
            const list = focusables(layer);
            if (!list.length) return;
            const first = list[0];
            const last = list[list.length - 1];
            const at = document.activeElement;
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
        if ((ev.key === "ArrowLeft" || ev.key === "ArrowRight") && ev.target.dataset?.act === "kind") {
            const btns = [
                ...dialogRoot.querySelectorAll('[data-act="kind"]')
            ];
            const i = btns.indexOf(ev.target);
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
    ctx = await connect();
    applyTheme(ctx.theme());
    ctx.onTheme(applyTheme);
    bind();
    render();
    ctx.onMessage("infra.changed", ()=>void loadConns());
    const refreshLog = debounce(()=>{
        if (state.tab === "log" && state.log.day === todayKey()) void loadLog();
    }, 300);
    ctx.onMessage("infra.logged", refreshLog);
    narrow.addEventListener("change", ()=>render());
    await loadConns();
    call("sshHosts").then((r)=>{
        state.sshHosts = r.hosts;
    }).catch(()=>{});
}
main().catch((e)=>{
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
