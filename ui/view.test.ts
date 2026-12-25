/**
 * 页面的画法是纯函数（状态进、HTML 字符串出），直接断言画出来的东西：
 * 主人填的、插件给的字都转义；加载失败看得见、有重试；忙的时候该禁用的禁用；没有回音的调用认得出。
 */
import assert from "node:assert/strict";
import test from "node:test";
import { type ConnView, draftOf, type LogLine } from "./logic.ts";
import { type Editor, renderApp, renderEditor, type State } from "./view.ts";

const conn = (o: Partial<ConnView> = {}): ConnView =>
  ({ id: "c0123456789ab", kind: "server", kindLabel: "服务器", name: "web", note: "", mode: "read", disabled: false, address: "10.0.0.5", passwords: [], host: "10.0.0.5", updatedAt: 0, ...o }) as ConnView;
const state = (o: Partial<State> = {}): State => ({
  tab: "conns",
  conns: [],
  loaded: true,
  probes: {},
  testing: {},
  expanded: {},
  editor: null,
  sshHosts: [],
  log: { days: [], day: "2026-12-25", conn: "", failedOnly: false, entries: [], loaded: false, detail: null },
  ...o,
});
const line = (o: Partial<LogLine> = {}): LogLine => ({ id: "e1", at: 0, tool: "server_exec", summary: "systemctl restart app", ok: true, ms: 120, size: 10, truncated: false, ...o });
const editor = (o: Partial<Editor> = {}): Editor => {
  const draft = draftOf(undefined, "mysql");
  return { isNew: true, kind: "mysql", draft, initial: { ...draft }, pw: { read: "", op: "" }, clear: { read: false, op: false }, testing: false, saving: false, ...o };
};
const XSS = '"><img src=x onerror=alert(1)>';

test("连接名、地址、备注、测试结果里的尖括号和引号都转义；id 进属性前也转义", () => {
  const c = conn({ id: `c1${XSS}`, name: XSS, address: XSS, note: XSS });
  const html = renderApp(state({ conns: [c], probes: { [c.id]: { ok: false, ms: 1, facts: [XSS], warnings: [XSS], error: XSS } }, expanded: { [c.id]: true }, sshHosts: [XSS] }));
  assert.ok(!html.includes("<img"), "没转义的标签进了页面");
  assert.ok(!html.includes('onerror=alert(1)>"'), html.slice(0, 300));
  assert.match(html, /&lt;img src=x onerror=alert\(1\)&gt;/);
  // 记录页：记录的 id、连接 id、日期都在属性里
  const log = renderApp(state({ tab: "log", conns: [c], log: { days: [XSS], day: XSS, conn: "", failedOnly: false, entries: [line({ id: XSS, summary: XSS, connName: XSS })], loaded: true, detail: null } }));
  assert.ok(!log.includes("<img"));
  assert.ok(!/data-id="[^"]*"><img/.test(log));
});

test("连接清单加载失败：第一次失败有重试；成功过之后再失败，列表上方留一条带重试的错误", () => {
  const first = renderApp(state({ loaded: false, loadError: "连接清单没取到：超时" }));
  assert.match(first, /连接清单没取到：超时/);
  assert.match(first, /data-act="reload"/);
  const later = renderApp(state({ conns: [conn()], loadError: "连接清单没取到：超时" }));
  assert.match(later, /class="load-error" role="alert"/);
  assert.match(later, /连接清单没取到：超时/);
  assert.match(later, /data-act="reload"[^>]*title="重试"/);
  assert.match(later, /web/, "旧的列表照样画着");
  assert.doesNotMatch(renderApp(state({ conns: [conn()] })), /load-error/);
  // 空清单时也一样看得见
  assert.match(renderApp(state({ loadError: "x" })), /load-error/);
});

test("调用记录加载失败：第一次失败不是一直骨架屏；之后失败留一条带重试的错误", () => {
  const base = state().log;
  const first = renderApp(state({ tab: "log", log: { ...base, error: "调用记录没取到：超时" } }));
  assert.doesNotMatch(first, /skel-row/);
  assert.match(first, /调用记录没取到：超时/);
  assert.match(first, /data-act="log-refresh"[^>]*title="重试"/);
  assert.match(renderApp(state({ tab: "log" })), /skel-row/, "还在等第一次结果时是骨架屏");
  const later = renderApp(state({ tab: "log", log: { ...base, loaded: true, entries: [line()], error: "调用记录没取到：超时" } }));
  assert.match(later, /class="load-error"/);
  assert.match(later, /systemctl restart app/);
});

test("调用记录的一行：成功、出错、还没有回音三种认得出；超过上限说还有多少条", () => {
  const base = state().log;
  const html = renderApp(
    state({
      tab: "log",
      log: { ...base, loaded: true, more: 37, entries: [line({ id: "a" }), line({ id: "b", ok: false, error: "exit 1" }), line({ id: "c", ok: false, pending: true })] },
    }),
  );
  assert.match(html, /class="log-row" data-act="log-open" data-id="a"/);
  assert.match(html, /class="log-row failed" data-act="log-open" data-id="b"/);
  assert.match(html, /class="log-row pending" data-act="log-open" data-id="c"/);
  assert.match(html, /systemctl restart app · 还没有回音/);
  assert.match(html, /aria-label="还没有回音"/);
  assert.match(html, /这一天还有 37 条更早的没显示/);
  const detail = renderApp(state({ tab: "log", log: { ...base, loaded: true, entries: [], detail: { ...line({ id: "c", ok: false, pending: true }), args: {}, output: "" } } }));
  assert.match(detail, /还没有回音：正在跑，或者这次调用中途被打断了/);
});

test("弹窗：正在测试或保存时，种类切换和保存、测试都禁用；保存中关闭也禁用", () => {
  const s = state();
  const idle = renderEditor(s, editor());
  assert.doesNotMatch(idle, /data-act="kind"[^>]*disabled/);
  assert.equal((idle.match(/data-act="kind"/g) ?? []).length, 3);
  for (const busy of [editor({ testing: true }), editor({ saving: true })]) {
    const html = renderEditor(s, busy);
    assert.equal((html.match(/data-act="kind"[^>]* disabled/g) ?? []).length, 3, "三个种类按钮都禁用");
    assert.match(html, /data-act="test-draft" disabled/);
    assert.match(html, /type="submit" class="text-btn primary" disabled/);
  }
  const saving = renderEditor(s, editor({ saving: true }));
  assert.match(saving, /data-act="dismiss" disabled/);
  assert.match(saving, /data-act="cancel-editor" disabled/);
  assert.doesNotMatch(renderEditor(s, editor({ testing: true })), /data-act="dismiss" disabled/, "测试时还能关");
  // 加密的选项画出来了
  assert.match(idle, /<option value="verify">必须加密并验证证书<\/option>/);
  assert.match(idle, /验证证书」要服务器的证书是本机信任的 CA 签的/);
});
