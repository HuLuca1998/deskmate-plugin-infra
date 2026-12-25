/**
 * 服务器读工具的脚本和它们怎么回话。脚本是 POSIX sh，能在本机真跑的就真跑（建临时文件、软链、假的 df），
 * 不连任何服务器；ssh 那一截用假的。
 */
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { Audit } from "./audit.ts";
import type { Env, ToolSpec } from "./kit.ts";
import { grepScript, HEALTH, HEALTH_SEC, portsScript, readScript } from "./server-scripts.ts";
import { wrapRemote } from "./shell.ts";
import type { RunResult } from "./ssh.ts";
import { ConnStore } from "./store.ts";
import { scriptOf, sh } from "./testing/unwrap.ts";
import { allTools } from "./tools.ts";

const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), "infra-scripts-"));

async function setup() {
  const dir = tmp();
  const m = new Map<string, string>();
  const store = new ConnStore({ write: async () => {} }, { get: async (k) => m.get(k) ?? null, set: async (k, v) => void (v === null ? m.delete(k) : m.set(k, v)), keys: async () => [...m.keys()] });
  const calls: string[] = [];
  let next: Partial<RunResult> & { text?: string } = {};
  const env: Env = {
    store,
    audit: new Audit(dir),
    ssh: async (_t, command) => {
      calls.push(command);
      return { out: Buffer.from(next.text ?? "ok"), truncated: false, code: 0, sshError: "", timedOut: false, ms: 1, ...next };
    },
    tunnel: () => {
      throw new Error("no tunnel");
    },
    tcp: async () => {
      throw new Error("no tcp");
    },
  };
  const web = await store.save({ kind: "server", name: "web", host: "10.0.0.5" });
  const ops = await store.save({ kind: "server", name: "ops", host: "10.0.0.6", mode: "operate" });
  const origin = { origin: { project: "p", resources: [web.id, ops.id] } };
  const tools = allTools(env);
  const run = async (name: string, args: Record<string, unknown>) => {
    const r = await (tools.find((t) => t.name === name) as ToolSpec).run({ connection: "web", ...args }, origin);
    return { text: r.content.map((c) => c.text).join(""), isError: r.isError === true };
  };
  return { env, calls, run, tools, reply: (r: Partial<RunResult> & { text?: string }) => (next = r), dir };
}

test("远端限时先到点：结果是半截的要说出来，不能回一个空结果让 AI 当成「没有」", async () => {
  const s = await setup();
  // server_find 远端限时 30 秒：用了 30 秒、退出码 124
  s.reply({ text: "", code: 124, ms: 30100 });
  const a = await s.run("server_find", { path: "/data", name: "*.log" });
  assert.match(a.text, /timed out after 30s on the server; what is above is incomplete/);
  assert.match(a.text, /· truncated\]/);
  // BusyBox 的 timeout 是把命令 TERM 掉：143
  s.reply({ text: "partial line", code: 143, ms: 20050 });
  assert.match((await s.run("server_grep", { pattern: "x", path: "/var/log/app.log" })).text, /partial line\n… \[timed out after 20s/);
  s.reply({ text: "", code: 137, ms: 20900 });
  assert.match((await s.run("server_read", { path: "/var/log/huge.log" })).text, /timed out after 20s/);
  // 同一个退出码、但没用到限时：是命令自己的事（被 OOM 杀了、命令自己回 124），不能说成超时
  s.reply({ text: "killed", code: 137, ms: 800 });
  const x = await s.run("server_exec", { connection: "ops", command: "./oom.sh" });
  assert.doesNotMatch(x.text, /timed out/);
  assert.match(x.text, /\[exit 137\]/);
  s.reply({ text: "", code: 0, ms: 5 });
  assert.match((await s.run("server_find", { path: "/data" })).text, /\(no output\)$/);
});

test("脚本自己说办不了（exit 2 / 3）：回给 AI 的是出错，记录里算失败、带着连接名", async () => {
  const s = await setup();
  s.reply({ text: "no such path: /nope", code: 2 });
  const a = await s.run("server_ls", { path: "/nope" });
  assert.equal(a.isError, true);
  assert.match(a.text, /^Error: no such path: \/nope/);
  s.reply({ text: "binary file; not shown", code: 3 });
  assert.equal((await s.run("server_read", { path: "/bin/ls" })).isError, true);
  s.reply({ text: "docker is not installed", code: 3 });
  assert.equal((await s.run("docker_ps", {})).isError, true);
  const d = await s.run("docker_inspect", { container: "web" });
  assert.equal(d.isError, true);
  assert.match(d.text, /docker is not installed/);
  // 普通的非 0（管道最后一条命令的退出码）不算出错
  s.reply({ text: "-- No entries --", code: 1 });
  assert.equal((await s.run("server_journal", { unit: "nginx" })).isError, false);
  // 只勾了一台、没写 connection：出错的记录照样知道是哪条连接
  s.reply({ text: "no such path: /nope", code: 2 });
  const ls = s.tools.find((t) => t.name === "server_ls") as ToolSpec;
  const only = s.env.store.byName("web")?.id as string;
  assert.equal((await ls.run({ path: "/nope" }, { origin: { project: "p", resources: [only] } })).isError, true);
  const day = s.env.audit.days()[0] as string;
  const failed = s.env.audit.list(day, { failedOnly: true });
  assert.equal(failed.length, 5);
  assert.ok(failed.every((e) => e.connName === "web"), "出错的记录也带着连接名");
});

test("起点是指向目录的软链：find 都带 -H（不然一声不吭回空）；搜内容在本机对着软链真跑一遍", async () => {
  const s = await setup();
  await s.run("server_ls", { path: "/var/www/current" });
  await s.run("server_find", { path: "/var/www/current", name: "*.log" });
  await s.run("server_grep", { pattern: "ERROR", path: "/var/www/current", include: "*.log" });
  assert.equal(s.calls.length, 3);
  for (const c of s.calls) {
    const code = scriptOf(c)
      .split("\n")
      .filter((l) => !l.trim().startsWith("#"))
      .join("\n");
    const finds = code.match(/\bfind [^\n]*/g) ?? [];
    const real = finds.filter((f) => !f.startsWith("find / -maxdepth 0 -printf"));
    assert.ok(real.length > 0);
    for (const f of real) assert.match(f, /^find -H /, f);
  }
  const dir = tmp();
  fs.mkdirSync(path.join(dir, "releases", "42"), { recursive: true });
  fs.writeFileSync(path.join(dir, "releases", "42", "app.log"), "ok\nERROR db timeout\n");
  fs.symlinkSync(path.join(dir, "releases", "42"), path.join(dir, "current"));
  const link = path.join(dir, "current");
  const g = sh(grepScript({ pattern: "ERROR", path: link, include: "*.log", context: 0, ignoreCase: false, fixed: false, max: 10 }));
  assert.match(g.out, /app\.log:2:ERROR db timeout/);
  // 说明为什么要 -H：同一个软链，不带 -H 的 find 什么都列不出来
  assert.equal(sh(`find ${link} -mindepth 1 -maxdepth 1`).out, "");
  assert.match(sh(`find -H ${link} -mindepth 1 -maxdepth 1`).out, /app\.log/);
});

test("体检的一段：没装、跑失败、跑成了但没输出，是三句不同的话", () => {
  const sec = (rest: string) => sh(`${HEALTH_SEC}\n${rest}`).out;
  assert.equal(sec(`sec "a" "" "(none)" 'echo hi'`), "\n## a\nhi\n");
  assert.equal(sec(`sec "a" "" "(none)" 'true'`), "\n## a\n(none)\n");
  assert.match(sec(`sec "a" "" "(none)" 'false'`), /## a\n\(unavailable: the command failed/);
  assert.match(sec(`sec "a" no_such_command_xyz "(none)" 'true'`), /\(unavailable: no_such_command_xyz is not installed\)/);
  assert.match(sec(`sec "a" "" "(none)" 'echo half; exit 4'`), /## a\nhalf\n\(unavailable: the command failed/);
});

test("体检的磁盘段：df 不认 -x（BusyBox）时退回不带 -x 的；df 跑不了说跑不了，不能说 (none)", () => {
  const bin = tmp();
  const fakeDf = (body: string) => {
    fs.writeFileSync(path.join(bin, "df"), `#!/bin/sh\n${body}\n`, { mode: 0o755 });
    const out = sh(HEALTH, { PATH: `${bin}:${process.env.PATH ?? ""}` }).out;
    const pick = (title: string) => (new RegExp(`## ${title}[^\\n]*\\n([\\s\\S]*?)(?=\\n\\n## |$)`).exec(out)?.[1] ?? "").trim();
    return { space: pick("filesystems >= 85% used \\(space\\)"), inodes: pick("filesystems >= 85% used \\(inodes\\)") };
  };
  // BusyBox 的样子：带 -x 报错；不带的照常
  const busybox = fakeDf('for a in "$@"; do [ "$a" = "-x" ] && { echo "df: invalid option -- x" >&2; exit 1; }; done\necho "Filesystem Size Used Avail Use% Mounted on"\necho "/dev/sda1 50G 46G 4G 91% /"\necho "/dev/sdb1 50G 5G 45G 10% /data"');
  assert.equal(busybox.space, "/dev/sda1 50G 46G 4G 91% /");
  assert.equal(busybox.inodes, "/dev/sda1 50G 46G 4G 91% /");
  // 没有超 85% 的
  const fine = fakeDf('echo "Filesystem Size Used Avail Use% Mounted on"\necho "/dev/sda1 50G 5G 45G 10% /"');
  assert.equal(fine.space, "(none)");
  // 怎么都跑不了
  const broken = fakeDf("exit 1");
  assert.match(broken.space, /^\(unavailable: the command failed/);
  assert.match(broken.inodes, /^\(unavailable: the command failed/);
});

test("读文件：tail 带真实行号；大文件不数行数、行号从这段开头算并说明；二进制、不存在的按出错的码退", () => {
  const dir = tmp();
  const f = path.join(dir, "app.log");
  fs.writeFileSync(f, `${Array.from({ length: 500 }, (_, i) => `line ${i + 1}`).join("\n")}\n`);
  const tail = sh(readScript(f, { tail: 3, offset: 1, limit: 300 }));
  assert.match(tail.out, /, 500 lines\n/);
  assert.match(tail.out, /\n\s+498\tline 498\n\s+499\tline 499\n\s+500\tline 500\n$/);
  assert.doesNotMatch(tail.out, /count from the start of this tail/);
  const range = sh(readScript(f, { offset: 10, limit: 2 }));
  assert.match(range.out, /\n\s+10\tline 10\n\s+11\tline 11\n$/);
  // 把「大文件」的线调到 1KB：不数总行数，行号相对这一段，表头说明
  const big = sh(readScript(f, { tail: 2, offset: 1, limit: 300 }, 1024));
  assert.match(big.out, /lines not counted/);
  assert.match(big.out, /# line numbers below count from the start of this tail, not of the file\n\s+1\tline 499\n\s+2\tline 500\n$/);
  assert.doesNotMatch(big.out, /500 lines/);
  const bin = path.join(dir, "core.bin");
  fs.writeFileSync(bin, Buffer.from([1, 2, 0, 3, 0, 0]));
  assert.deepEqual(sh(readScript(bin, { offset: 1, limit: 10 })), { out: "binary file; not shown\n", code: 3 });
  assert.equal(sh(readScript(path.join(dir, "nope"), { offset: 1, limit: 10 })).code, 2);
  // 名字里带引号和 $() 的文件：照样只是文件名
  const odd = path.join(dir, "it's $(touch PWNED).log");
  fs.writeFileSync(odd, "x\n");
  assert.match(sh(readScript(odd, { offset: 1, limit: 10 })).out, /\s1\tx\n$/);
  assert.equal(fs.existsSync(path.join(dir, "PWNED")), false);
  // .gz 的 tail 行号是相对的：表头写明（和 offset 模式的行号不是一回事）
  assert.match(readScript("/var/log/app.log.1.gz", { tail: 5, offset: 1, limit: 300 }), /count from the start of this tail[^\n]*zcat -- \/var\/log\/app\.log\.1\.gz \| tail -n 5/);
});

test("搜内容：目录里模式写错要说出来（不是「没有匹配」）；目录不给 include 拒绝", () => {
  const dir = tmp();
  fs.writeFileSync(path.join(dir, "a.log"), "hello (world)\n");
  const base = { path: dir, include: "*.log", context: 0, ignoreCase: false, fixed: false, max: 10 };
  const bad = sh(grepScript({ ...base, pattern: "a(" }));
  assert.equal(bad.code, 2);
  assert.match(bad.out, /^grep rejected the pattern: /);
  // 同一个模式按字面搜是合法的
  assert.match(sh(grepScript({ ...base, pattern: "o (", fixed: true })).out, /a\.log:1:hello \(world\)/);
  assert.equal(sh(grepScript({ ...base, pattern: "nomatch" })).out, "");
  const noInclude = sh(grepScript({ path: dir, pattern: "x", context: 0, ignoreCase: false, fixed: false, max: 10 }));
  assert.equal(noInclude.code, 3);
  assert.match(noInclude.out, /add include/);
});

test("端口：ss 和 netstat 都没有时说出来，不留一个空标题", () => {
  // 一个只有基本命令的 PATH：没有 ss、没有 netstat
  const bin = tmp();
  for (const c of ["sh", "head", "awk", "sed", "grep"]) fs.symlinkSync(execFileSync("sh", ["-c", `command -v ${c}`], { encoding: "utf8" }).trim(), path.join(bin, c));
  const out = sh(portsScript(undefined), { PATH: bin }).out;
  assert.match(out, /## listening\n\(unavailable: neither ss nor netstat works here\)\n/);
  assert.match(sh(portsScript(443), { PATH: bin }).out, /## listening\n\(unavailable/);
  assert.match(portsScript(443), /ss -tulpnH 2>\/dev\/null \|\| ss -tulpn 2>\/dev\/null \|\| netstat -tulpn/);
});

test("必填的参数写进 schema；超长的参数报错不截断；\"false\" 不算开；priority 只认枚举", async () => {
  const s = await setup();
  const req = (name: string) => (s.tools.find((t) => t.name === name)?.inputSchema as { required?: string[] }).required;
  assert.deepEqual(req("server_ls"), ["path"]);
  assert.deepEqual(req("server_read"), ["path"]);
  assert.deepEqual(req("server_grep"), ["pattern", "path"]);
  assert.deepEqual(req("server_find"), ["path"]);
  assert.deepEqual(req("docker_logs"), ["container"]);
  const long = await s.run("server_journal", { grep: "x".repeat(501) });
  assert.equal(long.isError, true);
  assert.match(long.text, /"grep" is too long \(max 500\)/);
  assert.match((await s.run("server_ps", { filter: "y".repeat(201) })).text, /"filter" is too long/);
  assert.equal(s.calls.length, 0, "超长的不发出去");
  await s.run("server_grep", { pattern: "x", path: "/var/log/a.log", ignore_case: "false", fixed: "false" });
  assert.match(scriptOf(s.calls[0] as string), /grep -nE -m 100 -- x/);
  await s.run("server_grep", { pattern: "x", path: "/var/log/a.log", ignore_case: true, fixed: true });
  assert.match(scriptOf(s.calls[1] as string), /grep -niF -m 100 -- x/);
  assert.match((await s.run("server_find", { path: "/data", min_size: "100" })).text, /min_size needs a unit/);
  const p = await s.run("server_journal", { priority: "err; reboot" });
  assert.equal(p.isError, true);
  assert.match(p.text, /"priority" must be one of/);
  await s.run("server_journal", { priority: "err" });
  assert.match(scriptOf(s.calls[2] as string), /'-p' err /);
});

test("server_exec 不降优先级、不改语言环境（它拉起来的进程会一直带着）；读工具照旧降", async () => {
  const s = await setup();
  await s.run("server_exec", { connection: "ops", command: "./start.sh" });
  await s.run("server_info", {});
  const [exec, read] = s.calls as [string, string];
  assert.doesNotMatch(exec, /nice -n 19|ionice|LC_ALL=C/);
  assert.match(exec, /timeout -k 2 30/);
  assert.match(read, /nice -n 19/);
  assert.match(read, /ionice -c3/);
  assert.match(read, /LC_ALL=C/);
  // 真跑一遍：不降优先级的那种，脚本里看到的优先级和外面一样
  const niceness = "ps -o nice= -p $$";
  const outside = sh(niceness).out.trim();
  assert.match(outside, /^-?\d+$/);
  assert.equal(sh(wrapRemote(niceness, { timeout: 5, maxBytes: 100, gentle: false })).out.trim(), outside);
  assert.notEqual(sh(wrapRemote(niceness, { timeout: 5, maxBytes: 100 })).out.trim(), outside);
});
