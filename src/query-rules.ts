/**
 * server_query 的只读命令白名单（adr-032 §5.1.1）。参数是 argv，每段都会过 shellQuote，
 * 管道、重定向、`;`、`$()` 没机会出现；这里只管「这个程序带这些参数是不是只读」。
 * awk sed perl python sh bash tee xargs 永远不进来：它们都能写文件或执行任意代码。
 *
 * 每个程序怎么管：
 * - 白名单（只认列出来的参数，别的一律拒绝）：curl、openssl、systemctl、date、ip、top、ping、nginx、crontab、hostname、
 *   docker（子命令白名单；compose 子命令前的全局参数也是白名单）。
 * - 黑名单（列出不许的，见 DENIED）：tail、find、journalctl、dmesg、ss、sar、file、pidstat、lsof。
 *   这几个的参数大多是筛选条件，白名单列不完；依据的是 coreutils 9、findutils 4.9、systemd 255、util-linux 2.39、
 *   iproute2 6、sysstat 12、lsof 4.9x 的手册，程序升级加了能写、能执行的参数要跟着补。
 * - 直接放（没有能写、能执行的参数）：其余的。
 */
import { shellQuote } from "./shell.ts";

type Check = (args: string[]) => string[] | string;

const OK: Check = (a) => a;

/** 参数名（去掉 `=值`） */
const flag = (a: string) => (a.startsWith("-") ? (a.split("=")[0] as string) : "");

/**
 * 出现了这些参数就拒绝；以 * 结尾的按前缀比。宁可错拒不可漏放：
 * - 短参数（-o）：连写（-fn、-4o、-10f）和值粘在后面（-o/tmp/x）都算，所以把 - 后面的字符逐个看，
 *   不管夹着数字还是别的；碰到 valued 里的字母就停（它带值，后面是值不是开关，-ufoo 里的 f 不算）；
 * - 长参数（--output）：getopt 认唯一前缀的缩写（--outp、--s），所以 -- 后面写了至少一个字符、是它前缀的也算。
 */
function deny(list: string[], why = "not allowed in read-only mode", valued = ""): Check {
  const shorts = new Set(list.filter((d) => d.length === 2 && !d.startsWith("--")).map((d) => d[1] as string));
  return (args) => {
    for (const a of args) {
      const f = flag(a);
      if (!f) continue;
      for (const d of list) {
        const name = d.endsWith("*") ? d.slice(0, -1) : d;
        const hit = d.endsWith("*") ? f.startsWith(name) : f === d;
        const abbreviated = name.startsWith("--") && f.startsWith("--") && f.length >= 3 && name.startsWith(f);
        if (hit || abbreviated) return `${d} is ${why}`;
      }
      if (a.startsWith("--")) continue;
      for (const ch of a.slice(1)) {
        if (shorts.has(ch)) return `-${ch} is ${why}`;
        if (valued.includes(ch)) break;
      }
    }
    return args;
  };
}

/** 用黑名单管的程序：不许的参数、理由、哪些短参数带值。导出给测试按规则生成变体 */
export const DENIED: Record<string, { list: string[]; why?: string; valued?: string }> = {
  pidstat: { list: ["-e"], why: "not allowed (runs a program)", valued: "CGpTU" },
  ss: { list: ["-K", "--kill", "-D", "--diag"], why: "not allowed (closes sockets or writes a file)", valued: "fAFN" },
  tail: { list: ["-f", "-F", "--follow", "--retry"], why: "not allowed (must end)", valued: "cns" },
  file: { list: ["-C", "--compile"], valued: "eFfmP" },
  sar: { list: ["-o"], why: "not allowed (writes a file)", valued: "fseinPIjm" },
  dmesg: { list: ["-c", "-C", "-D", "-E", "-n", "--clear", "--read-clear", "--console-*", "-w", "-W", "--follow*"], valued: "Ffls" },
  find: { list: ["-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint*", "-fls"] },
  journalctl: {
    list: ["--rotate", "--vacuum-*", "--flush", "--sync", "--relinquish-var", "--smart-relinquish-var", "--setup-keys", "--update-catalog", "--cursor-file", "-f", "--follow"],
    valued: "noutpgcSUbDMF",
  },
  // -D 在非 Linux 的 lsof 上会建设备缓存文件；-r / +r 一直重复
  lsof: { list: ["-D", "-r"], why: "not allowed (writes a cache file, or repeats forever)", valued: "cdgikmpsSTuFoAefL" },
};
const denied = (prog: string): Check => {
  const d = DENIED[prog] as { list: string[]; why?: string; valued?: string };
  return deny(d.list, d.why, d.valued);
};

/**
 * systemctl：动词之外的词都是单元名，所以「第一个不带 - 的词」不能是某个参数的值
 *（-p status restart nginx 里 status 是 -p 的值，真动词是 restart）。参数按白名单收，带值的必须粘着写。
 */
const SYSTEMCTL_VERBS = ["status", "is-active", "is-enabled", "is-failed", "list-units", "list-timers", "list-unit-files", "list-sockets", "list-dependencies", "cat", "show"];
const SYSTEMCTL_PLAIN = new Set(["--no-pager", "--full", "--all", "--failed", "--plain", "--no-legend", "--quiet", "--user", "--system", "--value", "--reverse", "--after", "--before", "--recursive", "--show-types", "--with-dependencies"]);
const SYSTEMCTL_VALUED = new Set(["--lines", "--output", "--type", "--state", "--property"]);
function systemctl(args: string[]): string[] | string {
  for (const a of args) {
    if (!a.startsWith("-")) continue;
    if (a.startsWith("--")) {
      const f = flag(a);
      if (SYSTEMCTL_PLAIN.has(f) && !a.includes("=")) continue;
      if (SYSTEMCTL_VALUED.has(f) && a.includes("=")) continue;
      return `${f} is not allowed here; allowed: ${[...SYSTEMCTL_PLAIN].join(" ")} and ${[...SYSTEMCTL_VALUED].map((x) => `${x}=VALUE`).join(" ")}`;
    }
    // 短参数：不带值的 -l -a -q -r 可以连写；带值的 -n -o -t -p 值要粘着写（-n50、-pMainPID）
    if (/^-[laqr]+$/.test(a) || /^-n\d+$/.test(a) || /^-[otp][A-Za-z0-9_.,@-]+$/.test(a)) continue;
    return `${a} is not allowed here; write short options with the value attached (-n50, -pMainPID) or use --lines=50`;
  }
  const v = args.find((a) => !a.startsWith("-"));
  // 没有动词、只有上面放过的参数（systemctl --failed）：等于 list-units
  if (v !== undefined && !SYSTEMCTL_VERBS.includes(v)) return `allowed: ${SYSTEMCTL_VERBS.join(", ")}`;
  return args;
}

/**
 * date 用白名单：--s 这种缩写、-f 配一个裸的时间（BSD）都能改系统时钟，黑名单堵不完。
 * 只认「怎么显示」的参数；别的不带 + 的词会被当成要设的时间。
 */
const DATE_PLAIN = new Set(["-u", "--utc", "--universal", "-R", "--rfc-email", "--rfc-2822", "-j", "--debug"]);
const DATE_VALUED = new Set(["-d", "--date", "-r", "--reference"]);
function date(args: string[]): string[] | string {
  for (let i = 0; i < args.length; i++) {
    const a = args[i] as string;
    if (a.startsWith("+")) continue;
    if (DATE_PLAIN.has(a) || /^-I[a-z]*$/.test(a) || /^--iso-8601(=[a-z]+)?$/.test(a) || /^--rfc-3339=[a-z]+$/.test(a)) continue;
    if (/^--(date|reference)=/.test(a)) continue;
    if (DATE_VALUED.has(a)) {
      if (args[++i] === undefined) return `${a} needs a value`;
      continue;
    }
    if (!a.startsWith("-")) return "a bare time sets the clock; use +FORMAT or -d STRING";
    return `${a} is not on the read-only list for date. Allowed: +FORMAT ${[...DATE_PLAIN].join(" ")} -I[FMT] --iso-8601[=FMT] --rfc-3339=FMT and, followed by a value, ${[...DATE_VALUED].join(" ")}`;
  }
  return args;
}

const DOCKER_SUB: Record<string, string[] | true> = {
  ps: true,
  logs: true,
  inspect: true,
  stats: true,
  images: true,
  top: true,
  port: true,
  version: true,
  info: true,
  network: ["ls", "inspect"],
  volume: ["ls", "inspect"],
  container: ["ls", "ps", "inspect", "logs", "stats", "top", "port"],
  image: ["ls", "inspect"],
  compose: ["ps", "config", "logs", "ls", "images", "top"],
};

/** compose 的全局参数里带值的那些 */
const COMPOSE_VALUED = new Set(["-f", "--file", "-p", "--project-name", "--project-directory", "--env-file", "--profile"]);

function docker(args: string[]): string[] | string {
  const sub = args[0];
  if (!sub || sub.startsWith("-")) return "start with a subcommand (global docker options are not allowed)";
  const rule = Object.hasOwn(DOCKER_SUB, sub) ? DOCKER_SUB[sub] : undefined;
  if (!rule) return `docker ${sub} is not read-only; allowed: ${Object.keys(DOCKER_SUB).join(", ")}`;
  let rest = args.slice(1);
  let action = sub;
  /** 子命令自己的参数从 rest 的第几个开始（compose 的全局 -f 是指定文件，不是 logs 的跟随） */
  let own = 0;
  if (rule !== true) {
    let i = 0;
    if (sub === "compose")
      while (i < rest.length && (rest[i] as string).startsWith("-")) {
        const g = rest[i] as string;
        // 子命令前面只认这几个全局参数：别的带值参数（--workdir、--ansi、--progress……）会把它的「值」错当成子命令，
        // 「compose --workdir ps down」就被认成 ps，实际跑的是 down
        if (!COMPOSE_VALUED.has(flag(g)) && g !== "--compatibility") return `docker compose: ${flag(g)} is not allowed before the subcommand; allowed: ${[...COMPOSE_VALUED].join(" ")}`;
        i += COMPOSE_VALUED.has(flag(g)) && !g.includes("=") ? 2 : 1;
      }
    const s2 = rest[i];
    if (!s2 || !rule.includes(s2)) return `docker ${sub} allows only: ${rule.join(", ")}`;
    action = s2;
    own = i + 1;
  }
  if (action === "logs") {
    const bad = deny(["-f", "--follow"], "not allowed (logs must end)", "n")(rest.slice(own));
    if (typeof bad === "string") return bad;
  }
  if (action === "inspect") {
    // 模板能把环境变量的值整段打出来；要看环境变量用 docker_inspect（只给名字）
    const mine = rest.slice(own);
    const tpl = mine.flatMap((a, i) => (a === "-f" || a === "--format" ? [mine[i + 1] ?? ""] : /^(--format=|-f)/.test(a) ? [a] : []));
    if (tpl.some((t) => /env/i.test(t) || /\.Config\s*(\}|\)|\||$)/.test(t) || /\{\{\s*(json\s+)?\.\s*\}\}/.test(t)))
      return "docker inspect: a --format that prints Env, the whole .Config or the whole object is not allowed here (env values are hidden); name the fields you need, or use docker_inspect";
  }
  if (action === "config") {
    const bad = deny(["-o", "--output"], "not allowed (writes a file)")(rest.slice(own));
    if (typeof bad === "string") return bad;
  }
  const out = [sub, ...rest];
  if (action === "stats" && !out.includes("--no-stream")) out.push("--no-stream");
  return out;
}

/**
 * curl 的参数有两三百个，能写文件、读文件、换协议、加载库的散在各处，黑名单堵不完（-w 的 %output{文件}、-4o 这种连写都漏过）。
 * 改成白名单：只认下面这些；不带值的短参数可以连写，带值的必须单独写、值另起一个参数（或 --名=值）。
 */
const CURL_FLAGS = "sSfLIikv46gN";
const CURL_PLAIN = new Set(["--silent", "--show-error", "--fail", "--fail-with-body", "--location", "--head", "--include", "--insecure", "--verbose", "--ipv4", "--ipv6", "--compressed", "--http1.1", "--http2", "--no-buffer", "--globoff"]);
const CURL_VALUED = new Set(["-H", "--header", "-A", "--user-agent", "-e", "--referer", "-m", "--max-time", "--connect-timeout", "--max-redirs", "--resolve", "--cacert", "-r", "--range", "-u", "--user", "-X", "--request", "--retry", "--url"]);

function curl(args: string[]): string[] | string {
  let urls = 0;
  for (let i = 0; i < args.length; i++) {
    const a = args[i] as string;
    if (!a.startsWith("-")) {
      // 不写协议 curl 会自己猜；file://、gopher:// 之类读本机文件、往别的服务写东西
      if (!/^https?:\/\//i.test(a)) return "only http:// and https:// URLs are allowed (write the scheme)";
      urls++;
      continue;
    }
    const eq = a.startsWith("--") ? a.indexOf("=") : -1;
    const name = eq > 0 ? a.slice(0, eq) : a;
    if (CURL_PLAIN.has(a)) continue;
    if (CURL_VALUED.has(name)) {
      const value = eq > 0 ? a.slice(eq + 1) : args[++i];
      if (value === undefined) return `${name} needs a value`;
      if ((name === "-X" || name === "--request") && !/^(GET|HEAD)$/i.test(value)) return "only GET and HEAD requests are allowed";
      if (name === "--url") {
        if (!/^https?:\/\//i.test(value)) return "only http:// and https:// URLs are allowed (write the scheme)";
        urls++;
      }
      // -H @文件 会把文件内容当请求头发出去
      if ((name === "-H" || name === "--header") && value.startsWith("@")) return "-H @file is not allowed";
      continue;
    }
    if (/^-[A-Za-z0-9]+$/.test(a) && [...a.slice(1)].every((c) => CURL_FLAGS.includes(c))) continue;
    return `${name} is not on the read-only list for curl. Allowed: -${CURL_FLAGS.split("").join(" -")} ${[...CURL_PLAIN].join(" ")} and, each as its own argument followed by a value, ${[...CURL_VALUED].join(" ")}`;
  }
  if (urls === 0) return "give a URL";
  // gopher:// 之类能往 Redis 写东西：只认 http(s)，跳转也一样
  return ["--max-time", "15", "--proto", "=http,https", "--proto-redir", "=http,https", ...args];
}

/**
 * ip 用白名单：-batch 从文件里读命令执行；带值的全局参数（-n、-f）会把后面的词挤错位。
 * 动作只认全拼的 show / list / get：iproute2 按前缀认词，`ip link s eth0 down` 的 s 是 set。
 */
const IP_FLAGS = new Set(["-4", "-6", "-0", "-br", "-brief", "-o", "-oneline", "-s", "-stats", "-statistics", "-d", "-details", "-j", "-json", "-p", "-pretty", "-h", "-human", "-human-readable", "-c", "-color", "-a", "-all", "-t", "-timestamp", "-ts", "-tshort", "-r", "-resolve", "-iec", "-N", "-Numeric"]);
const IP_OBJECTS = ["addr", "address", "a", "route", "r", "ro", "link", "l", "neigh", "neighbor", "n", "rule", "netns", "maddr", "maddress"];
function ip(args: string[]): string[] | string {
  for (const a of args) if (a.startsWith("-") && !IP_FLAGS.has(a)) return `${a} is not allowed here (use -4 / -6 / -br / -s / -d / -j / -o)`;
  const words = args.filter((a) => !a.startsWith("-"));
  const [obj, act] = words;
  if (!obj || !IP_OBJECTS.includes(obj)) return "allowed: ip addr|route|link|neigh|rule|netns|maddr show";
  if (act !== undefined && !["show", "list", "get"].includes(act)) return `ip ${obj} ${act} is not read-only (write show, list or get in full)`;
  return args;
}

/** ping：次数由这里定（1..5，默认 4）。-c 只许出现一次，写在别的连写里、写第二遍都拒绝（后写的会盖掉前面的） */
function ping(args: string[]): string[] | string {
  let count: string | undefined;
  const rest: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i] as string;
    const m = /^-c(.*)$/.exec(a);
    if (!m) {
      rest.push(a);
      continue;
    }
    if (count !== undefined) return "give -c once";
    count = m[1] !== "" ? (m[1] as string) : (args[++i] ?? "");
    if (!/^[1-5]$/.test(count)) return "ping -c must be 1..5";
  }
  const bad = deny(["-f", "-c"], "not allowed here (flood, or a second count)", "iIlmMpQsStTwWeFN")(rest);
  if (typeof bad === "string") return bad;
  return ["-c", count ?? "4", ...rest];
}

/** top 只跑一轮批处理：-n / -d 由这里定，别的只认筛选和显示用的参数 */
const TOP_VALUED = new Set(["-p", "-u", "-U", "-o", "-w", "-E", "-e"]);
function top(args: string[]): string[] | string {
  const rest: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i] as string;
    if (/^-[bcHiS1]+$/.test(a)) {
      if (a !== "-b") rest.push(a);
    } else if (TOP_VALUED.has(a)) {
      const v = args[++i];
      if (v === undefined) return `${a} needs a value`;
      rest.push(a, v);
    } else return `${a} is not allowed for top here; it always runs one batch iteration (-b -n 1). Allowed: -c -H -i -S -1 and, followed by a value, ${[...TOP_VALUED].join(" ")}`;
  }
  return ["-b", "-n", "1", ...rest];
}

/** openssl 同理用白名单：-writerand 覆盖任意文件、-engine / -provider-path 加载任意库，黑名单漏过 */
const OPENSSL: Record<string, { plain: Set<string>; valued: Set<string> }> = {
  s_client: {
    plain: new Set(["-showcerts", "-tls1", "-tls1_1", "-tls1_2", "-tls1_3", "-brief", "-status", "-quiet", "-4", "-6", "-verify_return_error", "-prexit", "-state", "-tlsextdebug", "-no_ticket", "-msg"]),
    valued: new Set(["-connect", "-servername", "-alpn", "-CAfile", "-CApath", "-starttls", "-verify", "-verify_hostname", "-name"]),
  },
  x509: {
    plain: new Set(["-noout", "-text", "-dates", "-startdate", "-enddate", "-subject", "-issuer", "-serial", "-fingerprint", "-sha1", "-sha256", "-purpose", "-email", "-ocsp_uri", "-pubkey", "-modulus", "-alias", "-subject_hash", "-issuer_hash"]),
    valued: new Set(["-in", "-inform", "-checkend", "-certopt", "-nameopt", "-ext"]),
  },
};

function openssl(args: string[]): string[] | string {
  const sub = args[0];
  const rule = sub && Object.hasOwn(OPENSSL, sub) ? OPENSSL[sub] : undefined;
  if (!sub || !rule) return "allowed: openssl s_client, openssl x509 -noout";
  if (sub === "x509" && !args.includes("-noout")) return "openssl x509 needs -noout";
  for (let i = 1; i < args.length; i++) {
    const a = args[i] as string;
    if (rule.plain.has(a)) continue;
    if (rule.valued.has(a)) {
      if (args[++i] === undefined) return `${a} needs a value`;
      continue;
    }
    return `${a} is not on the read-only list for openssl ${sub}. Allowed: ${[...rule.plain, ...rule.valued].join(" ")}`;
  }
  return args;
}

function crontab(args: string[]): string[] | string {
  const rest = [...args];
  if (!rest.includes("-l")) return "only crontab -l is allowed";
  for (let i = 0; i < rest.length; i++) {
    if (rest[i] === "-l") continue;
    if (rest[i] === "-u" && rest[i + 1]) {
      i++;
      continue;
    }
    return "only crontab -l [-u user] is allowed";
  }
  return args;
}

const RULES: Record<string, Check> = {
  cat: OK, head: OK, wc: OK, stat: OK, du: OK, df: OK, free: OK, uptime: OK, uname: OK, id: OK,
  w: OK, last: OK, readlink: OK, realpath: OK, md5sum: OK, sha256sum: OK, sha1sum: OK, getent: OK,
  ls: OK, grep: OK, egrep: OK, fgrep: OK, zgrep: OK, zcat: OK, dig: OK, nslookup: OK, host: OK,
  ps: OK, pgrep: OK, vmstat: OK, iostat: OK, mpstat: OK, netstat: OK,
  lsof: (a) => (a.some((x) => /^\+[A-Za-z]*r/.test(x)) ? "+r is not allowed (repeats forever)" : denied("lsof")(a)),
  pidstat: denied("pidstat"),
  ss: denied("ss"),
  nproc: OK, lscpu: OK, lsblk: OK, whoami: OK, groups: OK,
  tail: denied("tail"),
  date,
  hostname: (a) => (a.every((x) => /^-[fisdAI]+$/.test(x)) ? a : "hostname with a name sets it; only flags like -f -I are allowed"),
  file: denied("file"),
  sar: denied("sar"),
  dmesg: denied("dmesg"),
  top,
  find: denied("find"),
  journalctl: (a) => {
    const bad = denied("journalctl")(a);
    return typeof bad === "string" ? bad : bad.includes("--no-pager") ? bad : ["--no-pager", ...bad];
  },
  systemctl,
  docker,
  crontab,
  nginx: (a) => (a.length > 0 && a.every((x) => ["-t", "-T", "-v", "-V", "-q"].includes(x)) ? a : "only nginx -t / -T / -v / -V"),
  curl,
  ip,
  ping,
  openssl,
};

export const QUERY_PROGRAMS = Object.keys(RULES).sort();

/** 过一遍白名单：放行回（可能补了参数的）argv，拒绝回一句英文理由 */
export function checkQuery(argv: unknown): { argv: string[] } | { error: string } {
  if (!Array.isArray(argv) || argv.length === 0 || argv.length > 64) return { error: "argv must be a non-empty array (max 64 items)" };
  if (!argv.every((a) => typeof a === "string" && a.length <= 4096 && !a.includes("\0")))
    return { error: "every argv item must be a string without NUL (max 4096 chars)" };
  const [prog, ...rest] = argv as string[];
  // 表是普通对象：constructor、__proto__ 这些名字不能顺着原型链摸到别的东西
  const rule = prog && /^[a-z0-9_-]+$/.test(prog) && Object.hasOwn(RULES, prog) ? RULES[prog] : undefined;
  if (!rule)
    return {
      error: `"${prog}" is not on the read-only list. Allowed: ${QUERY_PROGRAMS.join(" ")}. To run anything else use server_exec on an operate-mode connection (the owner is asked every time).`,
    };
  const out = rule(rest);
  if (typeof out === "string") return { error: `${prog}: ${out}` };
  const final = [prog as string, ...out];
  if (prog === "systemctl" && !final.includes("--no-pager")) final.splice(1, 0, "--no-pager");
  return { argv: final };
}

/**
 * 这些程序会把参数当文件打开来读。读设备、管道、套接字不是「只读」：打开 /dev/watchdog 会启动看门狗（到点重启机器），
 * 读管道、/proc/kmsg 会把本该别人收的数据消费掉。所以先在服务器上看一眼类型，只放普通文件和目录。
 */
const FILE_READERS = new Set(["cat", "head", "tail", "wc", "md5sum", "sha1sum", "sha256sum", "zcat", "grep", "egrep", "fgrep", "zgrep", "file"]);

/** 给 checkQuery 放行后的 argv：要先查文件类型的回一段前置脚本（查不过就 exit 3），不用查的回空串；直接不许的抛理由 */
export function fileGuard(argv: string[]): { script: string } | { error: string } {
  const [prog, ...rest] = argv;
  if (!prog || !FILE_READERS.has(prog)) return { script: "" };
  const paths = rest.filter((a) => a !== "" && !a.startsWith("-") && a !== "/dev/null");
  if (paths.some((p) => /(^|\/)proc\/kmsg$/.test(p))) return { error: `${prog}: reading /proc/kmsg takes kernel messages away from the system logger; use dmesg or journalctl -k` };
  if (!paths.length) return { script: "" };
  return {
    script: `for f in ${paths.map(shellQuote).join(" ")}; do if [ -e "$f" ] && [ ! -f "$f" ] && [ ! -d "$f" ]; then echo "refused: $f is a device, pipe or socket; only regular files can be read"; exit 3; fi; done\n`,
  };
}
