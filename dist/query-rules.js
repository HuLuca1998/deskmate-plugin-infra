const OK = (a)=>a;
const flag = (a)=>a.startsWith("-") ? a.split("=")[0] : "";
function deny(list, why = "not allowed in read-only mode") {
    return (args)=>{
        for (const a of args){
            const f = flag(a);
            if (!f) continue;
            const cluster = f.startsWith("--") ? "" : /^-([A-Za-z0-9#:]+)/.exec(a)?.[1] ?? "";
            for (const d of list){
                const name = d.endsWith("*") ? d.slice(0, -1) : d;
                const long = name.startsWith("--");
                const hit = d.endsWith("*") ? f.startsWith(name) : f === d;
                const abbreviated = long && f.startsWith("--") && f.length >= 4 && name.startsWith(f);
                const short = !long && d.length === 2 && cluster.includes(d[1]);
                if (hit || abbreviated || short) return `${d} is ${why}`;
            }
        }
        return args;
    };
}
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
    if (!v || !SYSTEMCTL_VERBS.includes(v)) return `allowed: ${SYSTEMCTL_VERBS.join(", ")}`;
    return args;
}
function date(args) {
    const bad = deny([
        "-s",
        "--set"
    ], "not allowed (sets the clock)")(args);
    if (typeof bad === "string") return bad;
    for(let i = 0; i < args.length; i++){
        const a = args[i];
        if ([
            "-d",
            "-r",
            "-f",
            "--date",
            "--reference",
            "--file"
        ].includes(a)) i++;
        else if (!a.startsWith("-") && !a.startsWith("+")) return "a bare time sets the clock; use +FORMAT or -d STRING";
    }
    return args;
}
const withFlag = (args, f, ...more)=>args.includes(f) ? args : [
        f,
        ...more,
        ...args
    ];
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
    const rule = DOCKER_SUB[sub];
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
        ], "not allowed (logs must end)")(rest.slice(own));
        if (typeof bad === "string") return bad;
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
function ip(args) {
    const objs = [
        "addr",
        "address",
        "a",
        "route",
        "r",
        "ro",
        "link",
        "l",
        "neigh",
        "n",
        "rule",
        "netns",
        "-br",
        "maddr"
    ];
    const words = args.filter((a)=>!a.startsWith("-"));
    const [obj, act] = words;
    if (!obj || !objs.includes(obj)) return "allowed: ip addr|route|link|neigh|rule show";
    if (act !== undefined && ![
        "show",
        "list",
        "ls",
        "get",
        "s"
    ].includes(act)) return `ip ${obj} ${act} is not read-only (use show)`;
    return args;
}
function ping(args) {
    const bad = deny([
        "-f"
    ], "not allowed (flood)")(args);
    if (typeof bad === "string") return bad;
    const i = args.findIndex((a)=>a === "-c");
    if (i >= 0) {
        const n = Number(args[i + 1]);
        if (!Number.isInteger(n) || n < 1 || n > 5) return "ping -c must be 1..5";
        return args;
    }
    return [
        "-c",
        "4",
        ...args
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
    const rule = sub ? OPENSSL[sub] : undefined;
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
    lsof: OK,
    vmstat: OK,
    iostat: OK,
    mpstat: OK,
    netstat: OK,
    pidstat: deny([
        "-e"
    ], "not allowed (runs a program)"),
    ss: deny([
        "-K",
        "--kill",
        "-D",
        "--diag"
    ], "not allowed (closes sockets or writes a file)"),
    nproc: OK,
    lscpu: OK,
    lsblk: OK,
    whoami: OK,
    groups: OK,
    tail: deny([
        "-f",
        "-F",
        "--follow",
        "--retry"
    ], "not allowed (must end)"),
    date,
    hostname: (a)=>a.every((x)=>/^-[fisdAI]+$/.test(x)) ? a : "hostname with a name sets it; only flags like -f -I are allowed",
    file: deny([
        "-C",
        "--compile"
    ]),
    sar: deny([
        "-o"
    ], "not allowed (writes a file)"),
    dmesg: deny([
        "-c",
        "-C",
        "-D",
        "-E",
        "-n",
        "--clear",
        "--read-clear",
        "--console-*",
        "-w",
        "--follow*"
    ]),
    top: (a)=>withFlag(withFlag(a, "-n", "1"), "-b"),
    find: deny([
        "-delete",
        "-exec",
        "-execdir",
        "-ok",
        "-okdir",
        "-fprint*",
        "-fls"
    ]),
    journalctl: (a)=>{
        const bad = deny([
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
        ])(a);
        return typeof bad === "string" ? bad : withFlag(bad, "--no-pager");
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
    const rule = prog && /^[a-z0-9_-]+$/.test(prog) ? RULES[prog] : undefined;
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
