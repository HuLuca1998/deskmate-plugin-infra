import { shellQuote } from "./shell.js";
const OK = (a)=>a;
const flag = (a)=>a.startsWith("-") ? a.split("=")[0] : "";
function deny(list, why = "not allowed in read-only mode", valued = "") {
    const shorts = new Set(list.filter((d)=>d.length === 2 && !d.startsWith("--")).map((d)=>d[1]));
    return (args)=>{
        for (const a of args){
            const f = flag(a);
            if (!f) continue;
            for (const d of list){
                const name = d.endsWith("*") ? d.slice(0, -1) : d;
                const hit = d.endsWith("*") ? f.startsWith(name) : f === d;
                const abbreviated = name.startsWith("--") && f.startsWith("--") && f.length >= 3 && name.startsWith(f);
                if (hit || abbreviated) return `${d} is ${why}`;
            }
            if (a.startsWith("--")) continue;
            for (const ch of a.slice(1)){
                if (shorts.has(ch)) return `-${ch} is ${why}`;
                if (valued.includes(ch)) break;
            }
        }
        return args;
    };
}
export const DENIED = {
    pidstat: {
        list: [
            "-e"
        ],
        why: "not allowed (runs a program)",
        valued: "CGpTU"
    },
    ss: {
        list: [
            "-K",
            "--kill",
            "-D",
            "--diag"
        ],
        why: "not allowed (closes sockets or writes a file)",
        valued: "fAFN"
    },
    tail: {
        list: [
            "-f",
            "-F",
            "--follow",
            "--retry"
        ],
        why: "not allowed (must end)",
        valued: "cns"
    },
    file: {
        list: [
            "-C",
            "--compile"
        ],
        valued: "eFfmP"
    },
    sar: {
        list: [
            "-o"
        ],
        why: "not allowed (writes a file)",
        valued: "fseinPIjm"
    },
    dmesg: {
        list: [
            "-c",
            "-C",
            "-D",
            "-E",
            "-n",
            "--clear",
            "--read-clear",
            "--console-*",
            "-w",
            "-W",
            "--follow*"
        ],
        valued: "Ffls"
    },
    find: {
        list: [
            "-delete",
            "-exec",
            "-execdir",
            "-ok",
            "-okdir",
            "-fprint*",
            "-fls"
        ]
    },
    journalctl: {
        list: [
            "--rotate",
            "--vacuum-*",
            "--flush",
            "--sync",
            "--relinquish-var",
            "--smart-relinquish-var",
            "--setup-keys",
            "--update-catalog",
            "--cursor-file",
            "-f",
            "--follow"
        ],
        valued: "noutpgcSUbDMF"
    },
    lsof: {
        list: [
            "-D",
            "-r"
        ],
        why: "not allowed (writes a cache file, or repeats forever)",
        valued: "cdgikmpsSTuFoAefL"
    }
};
const denied = (prog)=>{
    const d = DENIED[prog];
    return deny(d.list, d.why, d.valued);
};
const SYSTEMCTL_VERBS = [
    "status",
    "is-active",
    "is-enabled",
    "is-failed",
    "list-units",
    "list-timers",
    "list-unit-files",
    "list-sockets",
    "list-dependencies",
    "cat",
    "show"
];
const SYSTEMCTL_PLAIN = new Set([
    "--no-pager",
    "--full",
    "--all",
    "--failed",
    "--plain",
    "--no-legend",
    "--quiet",
    "--user",
    "--system",
    "--value",
    "--reverse",
    "--after",
    "--before",
    "--recursive",
    "--show-types",
    "--with-dependencies"
]);
const SYSTEMCTL_VALUED = new Set([
    "--lines",
    "--output",
    "--type",
    "--state",
    "--property"
]);
function systemctl(args) {
    for (const a of args){
        if (!a.startsWith("-")) continue;
        if (a.startsWith("--")) {
            const f = flag(a);
            if (SYSTEMCTL_PLAIN.has(f) && !a.includes("=")) continue;
            if (SYSTEMCTL_VALUED.has(f) && a.includes("=")) continue;
            return `${f} is not allowed here; allowed: ${[
                ...SYSTEMCTL_PLAIN
            ].join(" ")} and ${[
                ...SYSTEMCTL_VALUED
            ].map((x)=>`${x}=VALUE`).join(" ")}`;
        }
        if (/^-[laqr]+$/.test(a) || /^-n\d+$/.test(a) || /^-[otp][A-Za-z0-9_.,@-]+$/.test(a)) continue;
        return `${a} is not allowed here; write short options with the value attached (-n50, -pMainPID) or use --lines=50`;
    }
    const v = args.find((a)=>!a.startsWith("-"));
    if (v !== undefined && !SYSTEMCTL_VERBS.includes(v)) return `allowed: ${SYSTEMCTL_VERBS.join(", ")}`;
    return args;
}
const DATE_PLAIN = new Set([
    "-u",
    "--utc",
    "--universal",
    "-R",
    "--rfc-email",
    "--rfc-2822",
    "-j",
    "--debug"
]);
const DATE_VALUED = new Set([
    "-d",
    "--date",
    "-r",
    "--reference"
]);
function date(args) {
    for(let i = 0; i < args.length; i++){
        const a = args[i];
        if (a.startsWith("+")) continue;
        if (DATE_PLAIN.has(a) || /^-I[a-z]*$/.test(a) || /^--iso-8601(=[a-z]+)?$/.test(a) || /^--rfc-3339=[a-z]+$/.test(a)) continue;
        if (/^--(date|reference)=/.test(a)) continue;
        if (DATE_VALUED.has(a)) {
            if (args[++i] === undefined) return `${a} needs a value`;
            continue;
        }
        if (!a.startsWith("-")) return "a bare time sets the clock; use +FORMAT or -d STRING";
        return `${a} is not on the read-only list for date. Allowed: +FORMAT ${[
            ...DATE_PLAIN
        ].join(" ")} -I[FMT] --iso-8601[=FMT] --rfc-3339=FMT and, followed by a value, ${[
            ...DATE_VALUED
        ].join(" ")}`;
    }
    return args;
}
const DOCKER_SUB = {
    ps: true,
    logs: true,
    inspect: true,
    stats: true,
    images: true,
    top: true,
    port: true,
    version: true,
    info: true,
    network: [
        "ls",
        "inspect"
    ],
    volume: [
        "ls",
        "inspect"
    ],
    container: [
        "ls",
        "ps",
        "inspect",
        "logs",
        "stats",
        "top",
        "port"
    ],
    image: [
        "ls",
        "inspect"
    ],
    compose: [
        "ps",
        "config",
        "logs",
        "ls",
        "images",
        "top"
    ]
};
const COMPOSE_VALUED = new Set([
    "-f",
    "--file",
    "-p",
    "--project-name",
    "--project-directory",
    "--env-file",
    "--profile"
]);
function docker(args) {
    const sub = args[0];
    if (!sub || sub.startsWith("-")) return "start with a subcommand (global docker options are not allowed)";
    const rule = Object.hasOwn(DOCKER_SUB, sub) ? DOCKER_SUB[sub] : undefined;
    if (!rule) return `docker ${sub} is not read-only; allowed: ${Object.keys(DOCKER_SUB).join(", ")}`;
    let rest = args.slice(1);
    let action = sub;
    let own = 0;
    if (rule !== true) {
        let i = 0;
        if (sub === "compose") while(i < rest.length && rest[i].startsWith("-")){
            const g = rest[i];
            if (!COMPOSE_VALUED.has(flag(g)) && g !== "--compatibility") return `docker compose: ${flag(g)} is not allowed before the subcommand; allowed: ${[
                ...COMPOSE_VALUED
            ].join(" ")}`;
            i += COMPOSE_VALUED.has(flag(g)) && !g.includes("=") ? 2 : 1;
        }
        const s2 = rest[i];
        if (!s2 || !rule.includes(s2)) return `docker ${sub} allows only: ${rule.join(", ")}`;
        action = s2;
        own = i + 1;
    }
    if (action === "logs") {
        const bad = deny([
            "-f",
            "--follow"
        ], "not allowed (logs must end)", "n")(rest.slice(own));
        if (typeof bad === "string") return bad;
    }
    if (action === "inspect") {
        const mine = rest.slice(own);
        const tpl = mine.flatMap((a, i)=>a === "-f" || a === "--format" ? [
                mine[i + 1] ?? ""
            ] : /^(--format=|-f)/.test(a) ? [
                a
            ] : []);
        if (tpl.some((t)=>/env/i.test(t) || /\.Config\s*(\}|\)|\||$)/.test(t) || /\{\{\s*(json\s+)?\.\s*\}\}/.test(t))) return "docker inspect: a --format that prints Env, the whole .Config or the whole object is not allowed here (env values are hidden); name the fields you need, or use docker_inspect";
    }
    if (action === "config") {
        const bad = deny([
            "-o",
            "--output"
        ], "not allowed (writes a file)")(rest.slice(own));
        if (typeof bad === "string") return bad;
    }
    const out = [
        sub,
        ...rest
    ];
    if (action === "stats" && !out.includes("--no-stream")) out.push("--no-stream");
    return out;
}
const CURL_FLAGS = "sSfLIikv46gN";
const CURL_PLAIN = new Set([
    "--silent",
    "--show-error",
    "--fail",
    "--fail-with-body",
    "--location",
    "--head",
    "--include",
    "--insecure",
    "--verbose",
    "--ipv4",
    "--ipv6",
    "--compressed",
    "--http1.1",
    "--http2",
    "--no-buffer",
    "--globoff"
]);
const CURL_VALUED = new Set([
    "-H",
    "--header",
    "-A",
    "--user-agent",
    "-e",
    "--referer",
    "-m",
    "--max-time",
    "--connect-timeout",
    "--max-redirs",
    "--resolve",
    "--cacert",
    "-r",
    "--range",
    "-u",
    "--user",
    "-X",
    "--request",
    "--retry",
    "--url"
]);
function curl(args) {
    let urls = 0;
    for(let i = 0; i < args.length; i++){
        const a = args[i];
        if (!a.startsWith("-")) {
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
            if ((name === "-H" || name === "--header") && value.startsWith("@")) return "-H @file is not allowed";
            continue;
        }
        if (/^-[A-Za-z0-9]+$/.test(a) && [
            ...a.slice(1)
        ].every((c)=>CURL_FLAGS.includes(c))) continue;
        return `${name} is not on the read-only list for curl. Allowed: -${CURL_FLAGS.split("").join(" -")} ${[
            ...CURL_PLAIN
        ].join(" ")} and, each as its own argument followed by a value, ${[
            ...CURL_VALUED
        ].join(" ")}`;
    }
    if (urls === 0) return "give a URL";
    return [
        "--max-time",
        "15",
        "--proto",
        "=http,https",
        "--proto-redir",
        "=http,https",
        ...args
    ];
}
const IP_FLAGS = new Set([
    "-4",
    "-6",
    "-0",
    "-br",
    "-brief",
    "-o",
    "-oneline",
    "-s",
    "-stats",
    "-statistics",
    "-d",
    "-details",
    "-j",
    "-json",
    "-p",
    "-pretty",
    "-h",
    "-human",
    "-human-readable",
    "-c",
    "-color",
    "-a",
    "-all",
    "-t",
    "-timestamp",
    "-ts",
    "-tshort",
    "-r",
    "-resolve",
    "-iec",
    "-N",
    "-Numeric"
]);
const IP_OBJECTS = [
    "addr",
    "address",
    "a",
    "route",
    "r",
    "ro",
    "link",
    "l",
    "neigh",
    "neighbor",
    "n",
    "rule",
    "netns",
    "maddr",
    "maddress"
];
function ip(args) {
    for (const a of args)if (a.startsWith("-") && !IP_FLAGS.has(a)) return `${a} is not allowed here (use -4 / -6 / -br / -s / -d / -j / -o)`;
    const words = args.filter((a)=>!a.startsWith("-"));
    const [obj, act] = words;
    if (!obj || !IP_OBJECTS.includes(obj)) return "allowed: ip addr|route|link|neigh|rule|netns|maddr show";
    if (act !== undefined && ![
        "show",
        "list",
        "get"
    ].includes(act)) return `ip ${obj} ${act} is not read-only (write show, list or get in full)`;
    return args;
}
function ping(args) {
    let count;
    const rest = [];
    for(let i = 0; i < args.length; i++){
        const a = args[i];
        const m = /^-c(.*)$/.exec(a);
        if (!m) {
            rest.push(a);
            continue;
        }
        if (count !== undefined) return "give -c once";
        count = m[1] !== "" ? m[1] : args[++i] ?? "";
        if (!/^[1-5]$/.test(count)) return "ping -c must be 1..5";
    }
    const bad = deny([
        "-f",
        "-c"
    ], "not allowed here (flood, or a second count)", "iIlmMpQsStTwWeFN")(rest);
    if (typeof bad === "string") return bad;
    return [
        "-c",
        count ?? "4",
        ...rest
    ];
}
const TOP_VALUED = new Set([
    "-p",
    "-u",
    "-U",
    "-o",
    "-w",
    "-E",
    "-e"
]);
function top(args) {
    const rest = [];
    for(let i = 0; i < args.length; i++){
        const a = args[i];
        if (/^-[bcHiS1]+$/.test(a)) {
            if (a !== "-b") rest.push(a);
        } else if (TOP_VALUED.has(a)) {
            const v = args[++i];
            if (v === undefined) return `${a} needs a value`;
            rest.push(a, v);
        } else return `${a} is not allowed for top here; it always runs one batch iteration (-b -n 1). Allowed: -c -H -i -S -1 and, followed by a value, ${[
            ...TOP_VALUED
        ].join(" ")}`;
    }
    return [
        "-b",
        "-n",
        "1",
        ...rest
    ];
}
const OPENSSL = {
    s_client: {
        plain: new Set([
            "-showcerts",
            "-tls1",
            "-tls1_1",
            "-tls1_2",
            "-tls1_3",
            "-brief",
            "-status",
            "-quiet",
            "-4",
            "-6",
            "-verify_return_error",
            "-prexit",
            "-state",
            "-tlsextdebug",
            "-no_ticket",
            "-msg"
        ]),
        valued: new Set([
            "-connect",
            "-servername",
            "-alpn",
            "-CAfile",
            "-CApath",
            "-starttls",
            "-verify",
            "-verify_hostname",
            "-name"
        ])
    },
    x509: {
        plain: new Set([
            "-noout",
            "-text",
            "-dates",
            "-startdate",
            "-enddate",
            "-subject",
            "-issuer",
            "-serial",
            "-fingerprint",
            "-sha1",
            "-sha256",
            "-purpose",
            "-email",
            "-ocsp_uri",
            "-pubkey",
            "-modulus",
            "-alias",
            "-subject_hash",
            "-issuer_hash"
        ]),
        valued: new Set([
            "-in",
            "-inform",
            "-checkend",
            "-certopt",
            "-nameopt",
            "-ext"
        ])
    }
};
function openssl(args) {
    const sub = args[0];
    const rule = sub && Object.hasOwn(OPENSSL, sub) ? OPENSSL[sub] : undefined;
    if (!sub || !rule) return "allowed: openssl s_client, openssl x509 -noout";
    if (sub === "x509" && !args.includes("-noout")) return "openssl x509 needs -noout";
    for(let i = 1; i < args.length; i++){
        const a = args[i];
        if (rule.plain.has(a)) continue;
        if (rule.valued.has(a)) {
            if (args[++i] === undefined) return `${a} needs a value`;
            continue;
        }
        return `${a} is not on the read-only list for openssl ${sub}. Allowed: ${[
            ...rule.plain,
            ...rule.valued
        ].join(" ")}`;
    }
    return args;
}
function crontab(args) {
    const rest = [
        ...args
    ];
    if (!rest.includes("-l")) return "only crontab -l is allowed";
    for(let i = 0; i < rest.length; i++){
        if (rest[i] === "-l") continue;
        if (rest[i] === "-u" && rest[i + 1]) {
            i++;
            continue;
        }
        return "only crontab -l [-u user] is allowed";
    }
    return args;
}
const RULES = {
    cat: OK,
    head: OK,
    wc: OK,
    stat: OK,
    du: OK,
    df: OK,
    free: OK,
    uptime: OK,
    uname: OK,
    id: OK,
    w: OK,
    last: OK,
    readlink: OK,
    realpath: OK,
    md5sum: OK,
    sha256sum: OK,
    sha1sum: OK,
    getent: OK,
    ls: OK,
    grep: OK,
    egrep: OK,
    fgrep: OK,
    zgrep: OK,
    zcat: OK,
    dig: OK,
    nslookup: OK,
    host: OK,
    ps: OK,
    pgrep: OK,
    vmstat: OK,
    iostat: OK,
    mpstat: OK,
    netstat: OK,
    lsof: (a)=>a.some((x)=>/^\+[A-Za-z]*r/.test(x)) ? "+r is not allowed (repeats forever)" : denied("lsof")(a),
    pidstat: denied("pidstat"),
    ss: denied("ss"),
    nproc: OK,
    lscpu: OK,
    lsblk: OK,
    whoami: OK,
    groups: OK,
    tail: denied("tail"),
    date,
    hostname: (a)=>a.every((x)=>/^-[fisdAI]+$/.test(x)) ? a : "hostname with a name sets it; only flags like -f -I are allowed",
    file: denied("file"),
    sar: denied("sar"),
    dmesg: denied("dmesg"),
    top,
    find: denied("find"),
    journalctl: (a)=>{
        const bad = denied("journalctl")(a);
        return typeof bad === "string" ? bad : bad.includes("--no-pager") ? bad : [
            "--no-pager",
            ...bad
        ];
    },
    systemctl,
    docker,
    crontab,
    nginx: (a)=>a.length > 0 && a.every((x)=>[
                "-t",
                "-T",
                "-v",
                "-V",
                "-q"
            ].includes(x)) ? a : "only nginx -t / -T / -v / -V",
    curl,
    ip,
    ping,
    openssl
};
export const QUERY_PROGRAMS = Object.keys(RULES).sort();
export function checkQuery(argv) {
    if (!Array.isArray(argv) || argv.length === 0 || argv.length > 64) return {
        error: "argv must be a non-empty array (max 64 items)"
    };
    if (!argv.every((a)=>typeof a === "string" && a.length <= 4096 && !a.includes("\0"))) return {
        error: "every argv item must be a string without NUL (max 4096 chars)"
    };
    const [prog, ...rest] = argv;
    const rule = prog && /^[a-z0-9_-]+$/.test(prog) && Object.hasOwn(RULES, prog) ? RULES[prog] : undefined;
    if (!rule) return {
        error: `"${prog}" is not on the read-only list. Allowed: ${QUERY_PROGRAMS.join(" ")}. To run anything else use server_exec on an operate-mode connection (the owner is asked every time).`
    };
    const out = rule(rest);
    if (typeof out === "string") return {
        error: `${prog}: ${out}`
    };
    const final = [
        prog,
        ...out
    ];
    if (prog === "systemctl" && !final.includes("--no-pager")) final.splice(1, 0, "--no-pager");
    return {
        argv: final
    };
}
const FILE_READERS = new Set([
    "cat",
    "head",
    "tail",
    "wc",
    "md5sum",
    "sha1sum",
    "sha256sum",
    "zcat",
    "grep",
    "egrep",
    "fgrep",
    "zgrep",
    "file"
]);
export function fileGuard(argv) {
    const [prog, ...rest] = argv;
    if (!prog || !FILE_READERS.has(prog)) return {
        script: ""
    };
    const paths = rest.filter((a)=>a !== "" && !a.startsWith("-") && a !== "/dev/null");
    if (paths.some((p)=>/(^|\/)proc\/kmsg$/.test(p))) return {
        error: `${prog}: reading /proc/kmsg takes kernel messages away from the system logger; use dmesg or journalctl -k`
    };
    if (!paths.length) return {
        script: ""
    };
    return {
        script: `for f in ${paths.map(shellQuote).join(" ")}; do if [ -e "$f" ] && [ ! -f "$f" ] && [ ! -d "$f" ]; then echo "refused: $f is a device, pipe or socket; only regular files can be read"; exit 3; fi; done\n`
    };
}
