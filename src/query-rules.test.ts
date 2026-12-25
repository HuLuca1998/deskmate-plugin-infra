/**
 * server_query 白名单的回归：审查列的每一种绕法各一条；黑名单管的程序按规则生成变体（连写里夹数字、缩写、值粘着写）；
 * 读文件的程序不读设备和管道（在本机 sh 里真跑一遍）。
 */
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { checkQuery, DENIED, fileGuard } from "./query-rules.ts";
import { joinArgv } from "./shell.ts";

const no = (argv: string[], why?: RegExp) => {
  const r = checkQuery(argv);
  assert.ok("error" in r, `${JSON.stringify(argv)} 应该拒绝`);
  if (why) assert.match(r.error, why, JSON.stringify(argv));
};
const ok = (argv: string[]): string[] => {
  const r = checkQuery(argv);
  assert.ok("argv" in r, `${JSON.stringify(argv)} 应该放行：${"error" in r ? r.error : ""}`);
  return r.argv;
};

test("curl：审查列的写文件、传文件、换方法、走代理的写法全部拒绝", () => {
  for (const bad of [
    // 连写里夹一个数字 / # 开关，整串就不查了
    ["curl", "-4o", "/tmp/x", "http://a/"],
    ["curl", "-#o", "/tmp/x", "http://a/"],
    ["curl", "-s4o/tmp/x", "http://a/"],
    ["curl", "-0d", "@/etc/passwd", "http://a/"],
    // -w 的 %output{文件}
    ["curl", "-w", "%output{/tmp/x}hello", "http://a/"],
    ["curl", "-s", "-w", "%output{>>/home/u/.ssh/authorized_keys}ssh-ed25519 AAAA", "-o", "/dev/null", "http://a/"],
    // 方法夹在连写里
    ["curl", "-sX", "DELETE", "http://127.0.0.1:9200/idx"],
    ["curl", "-sXPURGE", "http://a/"],
    ["curl", "-sXMKCOL", "http://a/"],
    // 代理、会话文件、把文件当请求头
    ["curl", "--proxy1.0", "evil:3128", "http://a/"],
    ["curl", "--preproxy", "socks5://evil:1080", "http://a/"],
    ["curl", "--socks5", "evil:1080", "http://a/"],
    ["curl", "-x", "evil:3128", "http://a/"],
    ["curl", "--ssl-sessions", "/tmp/x", "http://a/"],
    ["curl", "-H", "@/etc/shadow", "http://a/"],
    ["curl", "--header=@/etc/shadow", "http://a/"],
    ["curl", "-K", "/tmp/cfg", "http://a/"],
    ["curl", "--request=DELETE", "http://a/"],
  ])
    no(bad);
});

test("openssl：-writerand 覆盖文件、-engine / -provider 加载库、-proxy 都拒绝", () => {
  for (const bad of [
    ["openssl", "x509", "-noout", "-writerand", "/home/u/.ssh/authorized_keys"],
    ["openssl", "s_client", "-engine", "/tmp/x.so", "-connect", "a:443"],
    ["openssl", "s_client", "-provider-path", "/tmp", "-provider", "x", "-connect", "a:443"],
    ["openssl", "x509", "-noout", "-engine", "/tmp/x.so", "-in", "a.pem"],
    ["openssl", "s_client", "-connect", "a:443", "-proxy", "evil:3128"],
    ["openssl", "s_client", "-connect", "a:443", "-writerand", "/tmp/x"],
    ["openssl", "constructor"],
  ])
    no(bad);
});

test("docker compose：没登记的全局参数把「值」当成子命令（--workdir ps down 实际跑的是 down）", () => {
  for (const bad of [
    ["docker", "compose", "-f", "/srv/app/compose.yml", "--workdir", "ps", "down"],
    ["docker", "compose", "--ansi", "ps", "up", "-d"],
    ["docker", "compose", "--progress", "logs", "exec", "-T", "web", "sh", "-c", "id"],
    ["docker", "constructor"],
    ["docker", "compose", "constructor"],
    ["docker", "logs", "-tf", "web"],
    ["docker", "logs", "--foll", "web"],
  ])
    no(bad);
  ok(["docker", "logs", "-n", "50", "-t", "web"]);
  ok(["docker", "logs", "-n50", "web"]);
});

test("ip / date / tail：缩写和连写改状态的写法拒绝", () => {
  // ip link s 的 s 是 set；-batch 从文件里读命令；带值的全局参数把词挤错位
  for (const bad of [
    ["ip", "link", "s", "eth0", "down"],
    ["ip", "l", "s", "eth0", "down"],
    ["ip", "netns", "s", "x", "1"],
    ["ip", "link", "se", "eth0", "down"],
    ["ip", "-b", "link", "show"],
    ["ip", "-batch", "cmds", "link", "show"],
    ["ip", "-force", "-b", "addr", "show"],
    ["ip", "-n", "addr", "link", "set", "eth0", "down"],
    ["ip", "netns", "exec", "x", "id"],
    ["ip", "monitor"],
  ])
    no(bad);
  ok(["ip", "-br", "addr"]);
  ok(["ip", "-4", "-s", "link", "show", "eth0"]);
  ok(["ip", "route", "get", "1.1.1.1"]);
  ok(["ip", "neigh", "list"]);
  // date：--s 是 --set 的缩写
  no(["date", "--s=2020-01-01 00:00:00"], /not on the read-only list/);
  no(["date", "--s", "2020-01-01"]);
  no(["date", "-f", "%Y", "2020"]);
  no(["date", "-us", "2020-01-01"]);
  ok(["date", "-u", "+%FT%T"]);
  ok(["date", "--date=yesterday", "-Iseconds"]);
  ok(["date", "-r", "/etc/hostname", "--rfc-3339=seconds"]);
  // tail：3 个字符的缩写、数字开头的老式写法
  no(["tail", "--f", "/var/log/syslog"]);
  no(["tail", "-10f", "/var/log/syslog"]);
  no(["tail", "--retr", "x"]);
  ok(["tail", "-n5", "/var/log/syslog"]);
  ok(["tail", "-c", "100", "/var/log/syslog"]);
});

test("规则表不被原型链穿透：constructor、__proto__ 当程序名回的是拒绝，不是放行也不是崩", () => {
  for (const name of ["constructor", "__proto__", "toString", "hasOwnProperty", "valueOf"]) no([name, "x"], /not on the read-only list/);
});

test("ping / top 的次数这里说了算；systemctl --failed、journalctl -u值 这些正常写法不误伤", () => {
  no(["ping", "-c", "1", "-c", "100000", "a"]);
  no(["ping", "-c", "1", "-c", "5", "a"], /once/);
  no(["ping", "-c100000", "a"]);
  no(["ping", "-nc", "100000", "a"]);
  no(["ping", "-c", "0", "a"]);
  no(["ping", "-c1x", "a"]);
  no(["ping", "-4f", "a"]);
  assert.deepEqual(ok(["ping", "-c3", "a"]), ["ping", "-c", "3", "a"]);
  assert.deepEqual(ok(["ping", "-c", "2", "-W", "1", "a"]), ["ping", "-c", "2", "-W", "1", "a"]);
  assert.deepEqual(ok(["ping", "-4", "-Ieth0", "a"]), ["ping", "-c", "4", "-4", "-Ieth0", "a"]);
  no(["top", "-n", "100000", "-d", "0.01"]);
  no(["top", "-bn100000"]);
  no(["top", "-d0.01"]);
  assert.deepEqual(ok(["top", "-b", "-c", "-o", "%MEM"]), ["top", "-b", "-n", "1", "-c", "-o", "%MEM"]);
  assert.deepEqual(ok(["systemctl", "--failed"]), ["systemctl", "--no-pager", "--failed"]);
  ok(["systemctl", "--failed", "--no-legend"]);
  no(["systemctl", "--failed", "restart", "nginx"]);
  no(["systemctl", "--failed", "-H", "root@x"]);
  ok(["journalctl", "-ufoo"]);
  ok(["journalctl", "-u", "nginx", "--since", "1 hour ago", "-p", "err"]);
  no(["journalctl", "-xef"]);
  ok(["sar", "-f/var/log/sa/sa01"]);
  no(["sar", "-uo", "/tmp/x"]);
  ok(["lsof", "-iTCP", "-sTCP:LISTEN", "-P", "-n"]);
  no(["lsof", "-D", "b/tmp/x"]);
  no(["lsof", "+r", "1"]);
  no(["dmesg", "-W"]);
  ok(["dmesg", "-T", "--level=err"]);
});

test("黑名单管的程序：每条不许的参数，连写里夹数字、缩写、带 = 值、值粘着写的变体都拒绝", () => {
  for (const [prog, d] of Object.entries(DENIED)) {
    for (const entry of d.list) {
      const star = entry.endsWith("*");
      const name = star ? entry.slice(0, -1) : entry;
      const variants: string[][] = [[name]];
      if (star) variants.push([`${name}x`]);
      if (name.startsWith("--")) {
        variants.push([`${name}=1`]);
        // getopt 认的唯一前缀：-- 后面至少一个字符
        for (let n = 3; n < name.length; n++) variants.push([name.slice(0, n)], [`${name.slice(0, n)}=1`]);
      } else if (name.length === 2) {
        const c = name[1] as string;
        variants.push([`-1${c}`], [`-9#${c}`], [`-${c}/tmp/x`], [`-${c}`, "/tmp/x"]);
      }
      for (const v of variants) no([prog, ...v, "x"]);
    }
  }
});

test("黑名单一条都不能少：能删、能执行、能写文件、不会结束的参数逐个写死在这里", () => {
  const must: Record<string, string[]> = {
    find: ["-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fprint0", "-fprintf", "-fls"],
    tail: ["-f", "-F", "--follow", "--follow=name", "--retry"],
    journalctl: ["--rotate", "--vacuum-time=1s", "--vacuum-size=1M", "--vacuum-files=1", "--flush", "--sync", "--relinquish-var", "--smart-relinquish-var", "--setup-keys", "--update-catalog", "--cursor-file=/tmp/c", "-f", "--follow"],
    dmesg: ["-c", "-C", "-D", "-E", "-n", "--clear", "--read-clear", "--console-off", "--console-on", "--console-level", "-w", "-W", "--follow", "--follow-new"],
    ss: ["-K", "--kill", "-D", "--diag"],
    sar: ["-o"],
    file: ["-C", "--compile"],
    pidstat: ["-e"],
    lsof: ["-D", "-r"],
  };
  for (const [prog, list] of Object.entries(must)) for (const a of list) no([prog, a, "x"]);
  assert.deepEqual(Object.keys(DENIED).sort(), Object.keys(must).sort(), "黑名单多了一个程序：在这里也写上它不许的参数");
});

test("读文件的程序只读普通文件：设备、管道拒绝（在本机真跑）；/proc/kmsg 直接不许", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "infra-guard-"));
  const fifo = path.join(dir, "pipe");
  const plain = path.join(dir, "plain.txt");
  execFileSync("mkfifo", [fifo]);
  fs.writeFileSync(plain, "hello\n");
  const run = (argv: string[]) => {
    const g = fileGuard(argv);
    assert.ok("script" in g, JSON.stringify(g));
    try {
      return { out: execFileSync("sh", ["-c", g.script + joinArgv(argv)], { encoding: "utf8", timeout: 5000 }), code: 0 };
    } catch (e) {
      const x = e as { stdout: string; status: number | null };
      return { out: x.stdout, code: x.status };
    }
  };
  // 没有这道检查，cat 一个没人写的管道会一直挂着（这里 5 秒超时，status 是 null）
  const refused = run(["cat", fifo]);
  assert.equal(refused.code, 3);
  assert.match(refused.out, /is a device, pipe or socket/);
  assert.equal(run(["head", "-n", "1", "/dev/zero"]).code, 3);
  assert.equal(run(["wc", "-c", plain, fifo]).code, 3);
  assert.deepEqual(run(["cat", plain]), { out: "hello\n", code: 0 });
  assert.deepEqual(run(["grep", "-c", "hello", plain]), { out: "1\n", code: 0 });
  assert.equal(run(["cat", "/dev/null"]).code, 0);
  assert.equal(run(["cat", path.join(dir, "missing")]).code, 1, "不存在的照常交给程序自己报错");
  // 名字里有引号、空格、$() 的路径也只是路径
  const odd = path.join(dir, "it's $(touch PWNED) file");
  fs.writeFileSync(odd, "odd\n");
  assert.deepEqual(run(["cat", odd]), { out: "odd\n", code: 0 });
  assert.equal(fs.existsSync(path.join(dir, "PWNED")), false);
  assert.ok("error" in fileGuard(["cat", "/proc/kmsg"]));
  assert.ok("error" in fileGuard(["head", "-c", "10", "//proc/kmsg"]));
  // 不打开文件的程序不加这段
  assert.deepEqual(fileGuard(["ls", "-la", "/dev"]), { script: "" });
  assert.deepEqual(fileGuard(["stat", "/dev/sda"]), { script: "" });
});
