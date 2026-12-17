const OK = (a)=>a;
const flag = (a)=>a.startsWith("-") ? a.split("=")[0] : "";
function deny(list, why = "not allowed in read-only mode") {
    return (args)=>{
        for (const a of args){
            const f = flag(a);
            if (!f) continue;
            for (const d of list){
                const hit = d.endsWith("*") ? f.startsWith(d.slice(0, -1)) : f === d;
                const short = d.length === 2 && d[0] === "-" && /^-[A-Za-z]+$/.test(f) && f.slice(1).includes(d[1]);
                if (hit || short) return `${d} is ${why}`;
            }
        }
        return args;
    };
}
function verb(verbs, extra) {
    return (args)=>{
        const v = args.find((a)=>!a.startsWith("-"));
        if (!v || !verbs.includes(v)) return `allowed: ${verbs.join(", ")}`;
        return extra?.(args, v) ?? args;
    };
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
    if (rule !== true) {
        let i = 0;
        if (sub === "compose") while(i < rest.length && rest[i].startsWith("-"))i += COMPOSE_VALUED.has(flag(rest[i])) && !rest[i].includes("=") ? 2 : 1;
        const s2 = rest[i];
        if (!s2 || !rule.includes(s2)) return `docker ${sub} allows only: ${rule.join(", ")}`;
        action = s2;
        rest = [
            ...rest.slice(0, i),
            s2,
            ...rest.slice(i + 1)
        ];
    }
    if (action === "logs") {
        const bad = deny([
            "-f",
            "--follow"
        ], "not allowed (logs must end)")(rest);
        if (typeof bad === "string") return bad;
    }
    const out = [
        sub,
        ...rest
    ];
    if (action === "stats" && !out.includes("--no-stream")) out.push("--no-stream");
    return out;
}
function curl(args) {
    const bad = deny([
        "-d",
        "--data*",
        "-F",
        "--form*",
        "-T",
        "--upload-file",
        "-o",
        "-O",
        "--output*",
        "--remote-name*",
        "-K",
        "--config",
        "-c",
        "--cookie-jar",
        "-D",
        "--dump-header",
        "--trace*",
        "--stderr",
        "--libcurl",
        "--json",
        "--create-dirs",
        "-x",
        "--proxy",
        "--unix-socket",
        "--abstract-unix-socket",
        "-Z",
        "--parallel*"
    ])(args);
    if (typeof bad === "string") return bad;
    for(let i = 0; i < args.length; i++){
        const f = flag(args[i]);
        if (f === "-X" || f === "--request") {
            const m = (args[i].includes("=") ? args[i].split("=")[1] : args[i + 1]) ?? "";
            if (!/^(GET|HEAD)$/i.test(m)) return "only GET and HEAD requests are allowed";
        }
    }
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
function openssl(args) {
    const sub = args[0];
    if (sub === "s_client") {
        const bad = deny([
            "-sess_out",
            "-keylogfile",
            "-msgfile",
            "-writerand",
            "-out"
        ])(args);
        return typeof bad === "string" ? bad : args;
    }
    if (sub === "x509") {
        if (!args.includes("-noout")) return "openssl x509 needs -noout";
        const bad = deny([
            "-out",
            "-signkey",
            "-req",
            "-CA",
            "-CAkey"
        ])(args);
        return typeof bad === "string" ? bad : args;
    }
    return "allowed: openssl s_client, openssl x509 -noout";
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
    pidstat: OK,
    netstat: OK,
    ss: deny([
        "-K",
        "--kill"
    ], "not allowed (closes sockets)"),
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
    date: deny([
        "-s",
        "--set"
    ], "not allowed (sets the clock)"),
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
            "-f",
            "--follow"
        ])(a);
        return typeof bad === "string" ? bad : withFlag(bad, "--no-pager");
    },
    systemctl: verb([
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
    ]),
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
