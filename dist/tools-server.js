import { compactInspect, maskSecretsText, redactInspectText } from "./inspect.js";
import { int, needOperate, OUT, optStr, pick, Refused, reqPath, reqStr, sshTarget, tool } from "./kit.js";
import { checkQuery, fileGuard, QUERY_PROGRAMS } from "./query-rules.js";
import { DOCKER, grepScript, HEALTH, INFO, listFiles, portsScript, procSnapshot, readScript } from "./server-scripts.js";
import { joinArgv, shellQuote as q, wrapRemote } from "./shell.js";
import { explainSsh } from "./ssh.js";
import { InputError } from "./types.js";
const CONN = {
    type: "string",
    description: "Server connection name (see infra_list). Optional if the project has only one server."
};
const TIMEOUT_CODES = new Set([
    124,
    137,
    143
]);
export async function remote(env, c, script, o = {}) {
    const timeout = o.timeout ?? 20;
    const maxBytes = o.maxBytes ?? OUT.default;
    const t = sshTarget(c, o.role ?? "read");
    const r = await env.ssh(t, wrapRemote(script, {
        timeout,
        maxBytes,
        bash: !!o.bash,
        gentle: o.gentle !== false
    }), {
        timeoutMs: (timeout + 12) * 1000,
        maxBytes,
        ...env.signal ? {
            signal: env.signal
        } : {}
    });
    if (r.code === undefined && !r.truncated && !r.timedOut) throw new Error(explainSsh(r.sshError, t));
    const remoteTimeout = r.code !== undefined && TIMEOUT_CODES.has(r.code) && r.ms >= timeout * 1000 - 1000;
    let text = r.out.toString("utf8").replace(/\s+$/, "");
    if (r.timedOut) text += `\n… [stopped after ${timeout}s]`;
    else if (remoteTimeout) text += `\n… [timed out after ${timeout}s on the server; what is above is incomplete, not the whole answer. Narrow it (smaller path, fewer lines, a filter)]`;
    else if (r.truncated) text += `\n… [output cut at ${Math.round(maxBytes / 1024)}KB; narrow it down]`;
    return {
        text,
        truncated: r.truncated || r.timedOut || remoteTimeout,
        code: r.code
    };
}
const PRIORITIES = [
    "emerg",
    "alert",
    "crit",
    "err",
    "warning",
    "notice",
    "info",
    "debug"
];
export function serverTools(env) {
    const server = (o, name)=>pick(env, o, name, [
            "server"
        ]);
    const simple = (name, title, description, props, make, required = [])=>tool(env, {
            name,
            title,
            description,
            effect: "read",
            inputSchema: {
                type: "object",
                properties: {
                    connection: CONN,
                    ...props
                },
                ...required.length ? {
                    required
                } : {}
            }
        }, async (a, o)=>{
            const c = server(o, a.connection);
            const m = make(a);
            const r = await remote(env, c, m.script, {
                maxBytes: m.maxBytes ?? OUT.default,
                timeout: m.timeout ?? 20
            });
            if (r.code === 2 || r.code === 3) throw new Refused(r.text || `the check could not run (exit ${r.code})`, c);
            return {
                conn: c,
                text: r.text || "(no output)",
                truncated: r.truncated,
                summary: m.summary ?? name
            };
        });
    return [
        simple("server_info", "服务器概况", "Server overview in one round trip: OS, kernel, uptime and load, CPUs, memory, disk and inode usage per mount, time and timezone, interfaces and traffic.", {}, ()=>({
                script: INFO
            })),
        simple("server_health", "服务器体检", "Quick health check: recent kernel errors and OOM kills, failed systemd units, filesystems over 85% (space and inodes), load vs CPUs, memory and swap, zombie count, clock sync, top CPU processes. Start here when something is wrong.", {}, ()=>({
                script: HEALTH
            })),
        simple("server_ps", "进程", "List processes sorted by CPU or memory, optionally filtered by a substring of the command line.", {
            sort: {
                type: "string",
                enum: [
                    "cpu",
                    "mem"
                ],
                description: "Default cpu"
            },
            filter: {
                type: "string",
                description: "Case-insensitive substring of the command line"
            },
            limit: {
                type: "integer",
                minimum: 1,
                maximum: 100,
                description: "Default 30"
            }
        }, (a)=>{
            const n = int(a.limit, 30, 1, 100);
            const key = a.sort === "mem" ? "-pmem" : "-pcpu";
            const f = optStr(a.filter, 200, "filter");
            const body = f ? `{ IFS= read -r h; echo "$h"; grep -i -F -- ${q(f)}; }` : "cat";
            return {
                script: `${procSnapshot("pid,ppid,user,pcpu,pmem,rss,etime,stat,args", key)}
printf '%s\\n' "$L" | cut -c1-400 | ${body} | head -n ${n + 1}`,
                summary: f ?? (a.sort === "mem" ? "by mem" : "by cpu")
            };
        }),
        simple("server_ports", "端口与连接", "Listening TCP/UDP ports with their processes, plus connection state counts (ss -s and per-state totals). Process names need root; without it they show as empty.", {
            port: {
                type: "integer",
                minimum: 1,
                maximum: 65535,
                description: "Only this port"
            }
        }, (a)=>{
            const p = a.port === undefined ? undefined : int(a.port, 0, 1, 65535);
            return {
                script: portsScript(p || undefined),
                summary: p ? `port ${p}` : "ports"
            };
        }),
        simple("server_ls", "列目录", "List a directory: type and permissions, size, mtime, owner, path, symlink target. Sort by mtime (newest first), size (largest first) or name.", {
            path: {
                type: "string",
                description: "Absolute path"
            },
            depth: {
                type: "integer",
                minimum: 1,
                maximum: 3,
                description: "Default 1"
            },
            sort: {
                type: "string",
                enum: [
                    "mtime",
                    "size",
                    "name"
                ],
                description: "Default name"
            },
            limit: {
                type: "integer",
                minimum: 1,
                maximum: 1000,
                description: "Default 200"
            }
        }, (a)=>{
            const path = reqPath(a.path, "path");
            const d = int(a.depth, 1, 1, 3);
            const n = int(a.limit, 200, 1, 1000);
            const sort = a.sort === "mtime" ? "sort -t '\t' -k3,3r" : a.sort === "size" ? "sort -t '\t' -k2,2nr" : "sort -t '\t' -k5,5";
            return {
                script: `[ -e ${q(path)} ] || { echo "no such path:" ${q(path)}; exit 2; }
echo "mode\tbytes\tmtime\towner\tpath\tlink"
{ ${listFiles(`${q(path)} -mindepth 1 -maxdepth ${d}`)}
} | ${sort} | awk -v L=${n} 'NR<=L{print} END{if(NR>L) print "… " NR-L " more; narrow the path or lower depth"}'`,
                summary: path
            };
        }, [
            "path"
        ]),
        simple("server_read", "读文件", "Read a text file with line numbers: a range (offset/limit) or the last N lines (tail). .gz files are decompressed. Binary files are refused. Max 64KB per call.", {
            path: {
                type: "string",
                description: "Absolute path"
            },
            offset: {
                type: "integer",
                minimum: 1,
                description: "First line (1-based). Default 1"
            },
            limit: {
                type: "integer",
                minimum: 1,
                maximum: 5000,
                description: "Lines to read. Default 300"
            },
            tail: {
                type: "integer",
                minimum: 1,
                maximum: 5000,
                description: "Read the last N lines instead (best for logs)"
            }
        }, (a)=>{
            const path = reqPath(a.path, "path");
            const tail = a.tail === undefined ? undefined : int(a.tail, 100, 1, 5000);
            return {
                script: readScript(path, {
                    ...tail === undefined ? {} : {
                        tail
                    },
                    offset: int(a.offset, 1, 1, 1e9),
                    limit: int(a.limit, 300, 1, 5000)
                }),
                maxBytes: OUT.max,
                summary: path
            };
        }, [
            "path"
        ]),
        simple("server_grep", "搜内容", "Search file contents (grep -E). For a directory, give include (e.g. *.log) to keep it bounded; node_modules and .git are skipped. .gz files use zgrep.", {
            pattern: {
                type: "string",
                description: "Extended regex (or literal with fixed=true)"
            },
            path: {
                type: "string",
                description: "File or directory"
            },
            include: {
                type: "string",
                description: "Glob for files in a directory, e.g. *.log (required for directories)"
            },
            context: {
                type: "integer",
                minimum: 0,
                maximum: 5,
                description: "Lines around each match. Default 0"
            },
            ignore_case: {
                type: "boolean"
            },
            fixed: {
                type: "boolean",
                description: "Treat pattern as a literal string"
            },
            max_matches: {
                type: "integer",
                minimum: 1,
                maximum: 500,
                description: "Default 100"
            }
        }, (a)=>{
            const pattern = reqStr(a.pattern, "pattern", 1000);
            const path = reqPath(a.path, "path");
            const include = optStr(a.include, 200, "include");
            return {
                script: grepScript({
                    pattern,
                    path,
                    ...include ? {
                        include
                    } : {},
                    context: int(a.context, 0, 0, 5),
                    ignoreCase: a.ignore_case === true,
                    fixed: a.fixed === true,
                    max: int(a.max_matches, 100, 1, 500)
                }),
                summary: `${pattern} in ${path}`
            };
        }, [
            "pattern",
            "path"
        ]),
        simple("server_find", "找文件", "Find files by name glob, type, minimum size and modification age. Good for big files and recently written logs. Never deletes or executes anything.", {
            path: {
                type: "string",
                description: "Where to start"
            },
            name: {
                type: "string",
                description: "Name glob, e.g. *.log"
            },
            type: {
                type: "string",
                enum: [
                    "f",
                    "d"
                ]
            },
            min_size: {
                type: "string",
                description: "e.g. 100M, 1G, 500k (the unit is required)"
            },
            modified_within_minutes: {
                type: "integer",
                minimum: 1,
                maximum: 525600
            },
            max_depth: {
                type: "integer",
                minimum: 1,
                maximum: 10,
                description: "Default 5"
            },
            sort: {
                type: "string",
                enum: [
                    "size",
                    "mtime"
                ],
                description: "Default mtime (newest first)"
            },
            limit: {
                type: "integer",
                minimum: 1,
                maximum: 500,
                description: "Default 100"
            }
        }, (a)=>{
            const path = reqPath(a.path, "path");
            const parts = [
                `find ${q(path)} -maxdepth ${int(a.max_depth, 5, 1, 10)}`
            ];
            const name = optStr(a.name, 200, "name");
            if (name) parts.push(`-name ${q(name)}`);
            if (a.type === "f" || a.type === "d") parts.push(`-type ${a.type}`);
            const size = optStr(a.min_size, 20, "min_size");
            if (size) {
                if (!/^\d+[kMG]$/.test(size)) throw new InputError('min_size needs a unit: "100M", "1G" or "500k"');
                parts.push(`-size +${size}`);
            }
            if (a.modified_within_minutes !== undefined) parts.push(`-mmin -${int(a.modified_within_minutes, 60, 1, 525600)}`);
            const sort = a.sort === "size" ? "sort -t '\t' -k2,2nr" : "sort -t '\t' -k3,3r";
            const find = parts.join(" ").replace(/^find /, "");
            return {
                script: `echo "mode\tbytes\tmtime\towner\tpath\tlink"; { ${listFiles(find)}
} | ${sort} | head -n ${int(a.limit, 100, 1, 500)}`,
                summary: `${path} ${name ?? ""}`.trim(),
                timeout: 30
            };
        }, [
            "path"
        ]),
        simple("server_journal", "系统日志", "systemd journal: filter by unit, time range, priority and a regex. Newest lines last.", {
            unit: {
                type: "string",
                description: "e.g. nginx or nginx.service"
            },
            since: {
                type: "string",
                description: 'e.g. "1 hour ago", "2025-01-01 10:00"'
            },
            until: {
                type: "string"
            },
            priority: {
                type: "string",
                enum: PRIORITIES
            },
            grep: {
                type: "string",
                description: "Case-insensitive extended regex"
            },
            lines: {
                type: "integer",
                minimum: 1,
                maximum: 1000,
                description: "Default 200"
            }
        }, (a)=>{
            const n = int(a.lines, 200, 1, 1000);
            const unit = optStr(a.unit, 200, "unit");
            const g = optStr(a.grep, 500, "grep");
            const since = optStr(a.since, 100, "since") ?? (g ? "24 hours ago" : undefined);
            const until = optStr(a.until, 100, "until");
            const priority = optStr(a.priority, 20, "priority");
            if (priority !== undefined && !PRIORITIES.includes(priority)) throw new InputError(`"priority" must be one of ${PRIORITIES.join(", ")}`);
            const args = [
                "journalctl",
                "--no-pager",
                "-q",
                "-o",
                "short-iso"
            ];
            if (unit) args.push("-u", unit);
            if (since) args.push("--since", since);
            if (until) args.push("--until", until);
            if (priority) args.push("-p", priority);
            const cmd = joinArgv(args);
            return {
                script: g ? `${cmd} 2>&1 | grep -i -E -- ${q(g)} | tail -n ${n}` : `${cmd} -n ${n} 2>&1`,
                summary: [
                    unit,
                    g
                ].filter(Boolean).join(" ") || "journal"
            };
        }),
        simple("docker_ps", "容器", "Containers: name, image, status, uptime, ports, plus restart count, health, last exit code and OOM flag. Restart counts > 0 usually point at the problem.", {
            all: {
                type: "boolean",
                description: "Include stopped containers. Default true"
            }
        }, (a)=>{
            const all = a.all === false ? "" : " -a";
            return {
                script: `${DOCKER}
echo "name\timage\tstatus\tcreated\tports"; $D ps${all} --format '{{.Names}}\\t{{.Image}}\\t{{.Status}}\\t{{.RunningFor}}\\t{{.Ports}}'
IDS=$($D ps${all} -q); [ -n "$IDS" ] && { echo; echo "name\trestarts\thealth\texit\toom"; $D inspect --format '{{.Name}}\\t{{.RestartCount}}\\t{{if .State.Health}}{{.State.Health.Status}}{{else}}-{{end}}\\t{{.State.ExitCode}}\\t{{.State.OOMKilled}}' $IDS | sed 's#^/##'; }`,
                summary: "containers"
            };
        }),
        simple("docker_logs", "容器日志", "Container logs with timestamps: last N lines, a time window, optionally filtered by a regex.", {
            container: {
                type: "string",
                description: "Name or id"
            },
            tail: {
                type: "integer",
                minimum: 1,
                maximum: 2000,
                description: "Default 200"
            },
            since: {
                type: "string",
                description: 'e.g. "30m", "2h", "2025-01-01T10:00:00"'
            },
            until: {
                type: "string"
            },
            grep: {
                type: "string",
                description: "Case-insensitive extended regex"
            }
        }, (a)=>{
            const c = reqStr(a.container, "container", 200);
            const args = [
                "logs",
                "--timestamps",
                "--tail",
                String(int(a.tail, 200, 1, 2000))
            ];
            const since = optStr(a.since, 50, "since");
            const until = optStr(a.until, 50, "until");
            if (since) args.push("--since", since);
            if (until) args.push("--until", until);
            args.push("--", c);
            const g = optStr(a.grep, 500, "grep");
            return {
                script: `${DOCKER}
$D ${joinArgv(args)} 2>&1${g ? ` | grep -i -E -- ${q(g)}` : ""}`,
                summary: `${c}${g ? ` ~ ${g}` : ""}`,
                maxBytes: OUT.max
            };
        }, [
            "container"
        ]),
        tool(env, {
            name: "docker_inspect",
            title: "容器详情",
            description: "Compact container details: image, command, state and exit code, OOM flag, restart policy and count, health check log, mounts, ports, networks, compose labels (project working dir and config files on the server), env var NAMES (values are hidden).",
            effect: "read",
            inputSchema: {
                type: "object",
                properties: {
                    connection: CONN,
                    container: {
                        type: "string"
                    }
                },
                required: [
                    "container"
                ]
            }
        }, async (a, o)=>{
            const c = server(o, a.connection);
            const name = reqStr(a.container, "container", 200);
            const r = await remote(env, c, `${DOCKER}\n$D inspect -- ${q(name)}`, {
                maxBytes: 512 * 1024
            });
            if (r.code === 3) throw new Refused(r.text || "docker is not available", c);
            return {
                conn: c,
                text: compactInspect(r.text),
                truncated: r.truncated,
                summary: name
            };
        }),
        simple("docker_stats", "容器资源", "One snapshot of container CPU, memory, network and block IO, PIDs.", {
            containers: {
                type: "array",
                items: {
                    type: "string"
                },
                maxItems: 20,
                description: "Default: all running"
            }
        }, (a)=>{
            const list = Array.isArray(a.containers) ? a.containers.filter((x)=>typeof x === "string").slice(0, 20) : [];
            return {
                script: `${DOCKER}
$D stats --no-stream --format 'table {{.Name}}\\t{{.CPUPerc}}\\t{{.MemUsage}}\\t{{.MemPerc}}\\t{{.NetIO}}\\t{{.BlockIO}}\\t{{.PIDs}}'${list.length ? ` -- ${list.map(q).join(" ")}` : ""}`,
                summary: list.join(" ") || "all"
            };
        }),
        tool(env, {
            name: "server_query",
            title: "只读命令",
            description: `Run one read-only command given as argv (no shell: no pipes, redirects, ; or $()). Only allow-listed programs with read-only flags: ${QUERY_PROGRAMS.join(" ")}. E.g. ["nginx","-T"], ["crontab","-l"], ["curl","-sS","http://127.0.0.1:8080/health"], ["cat","/proc/1234/limits"], ["openssl","s_client","-connect","example.com:443"]. docker inspect / compose config hide env values and secret-looking settings. Anything else: server_exec on an operate-mode connection.`,
            effect: "read",
            inputSchema: {
                type: "object",
                properties: {
                    connection: CONN,
                    argv: {
                        type: "array",
                        items: {
                            type: "string"
                        },
                        minItems: 1,
                        maxItems: 64
                    }
                },
                required: [
                    "argv"
                ]
            }
        }, async (a, o)=>{
            const c = server(o, a.connection);
            const checked = checkQuery(a.argv);
            if ("error" in checked) throw new InputError(checked.error);
            const guard = fileGuard(checked.argv);
            if ("error" in guard) throw new InputError(guard.error);
            const r = await remote(env, c, guard.script + joinArgv(checked.argv), {
                maxBytes: OUT.max
            });
            const code = r.code && r.code !== 0 ? `\n[exit ${r.code}]` : "";
            const [prog, a1, a2] = checked.argv;
            const inspect = prog === "docker" && (a1 === "inspect" || a2 === "inspect");
            const config = prog === "docker" && a1 === "compose" && checked.argv.includes("config");
            const text = inspect ? redactInspectText(r.text) : config ? maskSecretsText(r.text) : r.text;
            return {
                conn: c,
                text: (text || "(no output)") + code,
                truncated: r.truncated,
                summary: checked.argv.join(" ")
            };
        }),
        tool(env, {
            name: "server_exec",
            title: "执行命令",
            description: "OPERATE: run any shell command (bash) on an operate-mode server. The owner approves every call and sees the exact command. No TTY: interactive commands and sudo password prompts fail instead of hanging. Default timeout 30s, max 50s. A process left in the background must not keep the output open (nohup cmd >/dev/null 2>&1 &), or the call waits for it until the timeout. Prefer the read tools for looking around.",
            effect: "outward",
            inputSchema: {
                type: "object",
                properties: {
                    connection: CONN,
                    command: {
                        type: "string",
                        description: "Full command line"
                    },
                    timeout: {
                        type: "integer",
                        minimum: 1,
                        maximum: 50,
                        description: "Seconds, default 30"
                    }
                },
                required: [
                    "command"
                ]
            }
        }, async (a, o)=>{
            const c = server(o, a.connection);
            needOperate(c);
            const command = reqStr(a.command, "command", 16000);
            const r = await remote(env, c, command, {
                role: "op",
                timeout: int(a.timeout, 30, 1, 50),
                maxBytes: OUT.max,
                bash: true,
                gentle: false
            });
            return {
                conn: c,
                text: `${r.text || "(no output)"}\n[exit ${r.code ?? "?"}]`,
                truncated: r.truncated,
                summary: command
            };
        })
    ];
}
