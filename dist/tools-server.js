import { int, needOperate, OUT, optStr, pick, reqPath, reqStr, sshTarget, tool } from "./kit.js";
import { checkQuery, fileGuard, QUERY_PROGRAMS } from "./query-rules.js";
import { joinArgv, shellQuote as q, wrapRemote } from "./shell.js";
import { explainSsh } from "./ssh.js";
import { InputError } from "./types.js";
const CONN = {
    type: "string",
    description: "Server connection name (see infra_list). Optional if the project has only one server."
};
export async function remote(env, c, script, o = {}) {
    const timeout = o.timeout ?? 20;
    const maxBytes = o.maxBytes ?? OUT.default;
    const t = sshTarget(c, o.role ?? "read");
    const r = await env.ssh(t, wrapRemote(script, {
        timeout,
        maxBytes,
        bash: !!o.bash
    }), {
        timeoutMs: (timeout + 12) * 1000,
        maxBytes
    });
    if (r.code === undefined && !r.truncated && !r.timedOut) throw new Error(explainSsh(r.sshError, t));
    let text = r.out.toString("utf8");
    if (r.timedOut) text += `\n… [stopped after ${timeout}s]`;
    else if (r.truncated) text += `\n… [output cut at ${Math.round(maxBytes / 1024)}KB; narrow it down]`;
    return {
        text: text.replace(/\s+$/, ""),
        truncated: r.truncated || r.timedOut,
        code: r.code
    };
}
const DOCKER = `D=docker; docker version >/dev/null 2>&1 || { sudo -n docker ps -q >/dev/null 2>&1 && D="sudo -n docker"; } || { command -v docker >/dev/null 2>&1 || { echo "docker is not installed"; exit 3; }; echo "docker is not reachable: daemon down, or this account may not use it (see the plugin README for a sudoers rule that allows only docker ps/logs/inspect/stats)"; exit 3; }`;
function listFiles(findArgs) {
    return `if find / -maxdepth 0 -printf '' >/dev/null 2>&1; then
  find ${findArgs} -printf '%M\\t%s\\t%TY-%Tm-%Td %TH:%TM\\t%u\\t%p\\t%l\\n' 2>/dev/null
else
  find ${findArgs} 2>/dev/null | while IFS= read -r f; do stat -c '%A	%s	%Y	%U	%n	' "$f" 2>/dev/null; done | awk -F '\t' 'BEGIN{OFS="\t"} {$3=strftime("%Y-%m-%d %H:%M",$3); print}'
fi`;
}
function procSnapshot(cols, key) {
    return `if ps -eo pid= --sort=-pcpu >/dev/null 2>&1; then L=$(ps -eo ${cols} --sort=${key})
elif command -v top >/dev/null 2>&1; then L=$(top -b -n 1 | sed -n '4,$p')
else echo "ps is not installed on this server"; exit 3; fi
L=$(printf '%s\\n' "$L" | grep -v -F __dm__ | grep -v -E 'ps -eo ${cols.split(",")[0]},|top -b -n 1|sed -n 4,|head -c [0-9]+$')`;
}
const DF_X = "-x tmpfs -x devtmpfs -x overlay -x squashfs -x efivarfs";
const INFO = `
echo "## system"
(. /etc/os-release 2>/dev/null && echo "os: $PRETTY_NAME") || sw_vers 2>/dev/null
echo "kernel: $(uname -srm)"
echo "hostname: $(hostname)"
echo "uptime: $(uptime)"
echo "cpus: $(nproc 2>/dev/null || getconf _NPROCESSORS_ONLN)"
echo "time: $(date '+%Y-%m-%d %H:%M:%S %Z (%z)')"
echo; echo "## memory"; free -h 2>/dev/null || vm_stat 2>/dev/null
echo; echo "## disk"; df -hP ${DF_X} 2>/dev/null || df -hP
echo; echo "## inodes"; df -iP ${DF_X} 2>/dev/null || echo "(unavailable)"
echo; echo "## network (bytes since boot)"
ip -br addr 2>/dev/null
[ -r /proc/net/dev ] && awk 'NR>2{gsub(":","",$1); if($1!="lo") printf "%s rx=%.1fMB tx=%.1fMB\\n",$1,$2/1048576,$10/1048576}' /proc/net/dev
`;
const HEALTH = `
sec() { t="$1"; need="$2"; empty="$3"; shift 3; echo; echo "## $t"
  if [ -n "$need" ] && ! command -v "$need" >/dev/null 2>&1; then echo "(unavailable: $need is not installed)"; return; fi
  o=$(eval "$*" 2>/dev/null); if [ -n "$o" ]; then echo "$o"; else echo "$empty"; fi; }
sec "kernel errors (last 15)" "" "(none, or not readable by this account)" '(dmesg -T --level=emerg,alert,crit,err 2>/dev/null || journalctl -k -p err -n 15 --no-pager -q 2>/dev/null) | tail -n 15'
sec "OOM kills (7 days)" "" "(none found)" '(journalctl -k --since "7 days ago" --no-pager -q 2>/dev/null || dmesg -T 2>/dev/null) | grep -iE "killed process|out of memory" | tail -n 10'
sec "failed systemd units" systemctl "(none)" 'systemctl --failed --no-legend --no-pager'
sec "filesystems >= 85% used (space)" df "(none)" 'df -hP ${DF_X} | awk "NR>1 && \\$5+0>=85"'
sec "filesystems >= 85% used (inodes)" df "(none)" 'df -iP ${DF_X} | awk "NR>1 && \\$5+0>=85"'
sec "load vs cpus" "" "(unknown)" 'echo "loadavg: $(cut -d" " -f1-3 /proc/loadavg) cpus: $(nproc 2>/dev/null || getconf _NPROCESSORS_ONLN)"'
sec "memory / swap (MB)" free "(unknown)" 'free -m | awk "NR>1{printf \\"%s total=%s used=%s free=%s avail=%s\\\\n\\",\\$1,\\$2,\\$3,\\$4,\\$7}"'
sec "zombie processes" "" "0" 'cat /proc/[0-9]*/stat 2>/dev/null | sed "s/.*) //" | awk "\\$1==\\"Z\\"" | wc -l'
sec "clock sync" "" "(unknown: no timedatectl or chronyc)" 'timedatectl 2>/dev/null | grep -iE "synchronized|NTP service" || chronyc tracking 2>/dev/null | head -n 3'
echo; echo "## top 5 by cpu"
( ${procSnapshot("pid,user,pcpu,pmem,etime,args", "-pcpu")}
printf '%s\\n' "$L" | cut -c1-200 | head -n 6 )
`;
export function serverTools(env) {
    const server = (o, name)=>pick(env, o, name, [
            "server"
        ]);
    const simple = (name, title, description, props, make)=>tool(env, {
            name,
            title,
            description,
            effect: "read",
            inputSchema: {
                type: "object",
                properties: {
                    connection: CONN,
                    ...props
                }
            }
        }, async (a, o)=>{
            const c = server(o, a.connection);
            const m = make(a);
            const r = await remote(env, c, m.script, {
                maxBytes: m.maxBytes ?? OUT.default,
                timeout: m.timeout ?? 20
            });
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
            const f = optStr(a.filter, 200);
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
            const grep = p ? ` | grep -E ${q(`[:.]${p}([^0-9]|$)`)}` : "";
            return {
                script: `echo "## listening"; (ss -tulpnH 2>/dev/null || netstat -tulpn 2>/dev/null)${grep}
echo; echo "## summary"; ss -s 2>/dev/null | head -n 8
echo; echo "## tcp states"; ss -tanH 2>/dev/null | awk '{c[$1]++} END{for(s in c) print s, c[s]}'`,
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
        }),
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
            const p = q(path);
            const gz = /\.gz$/i.test(path);
            const cat = gz ? `zcat -- ${p}` : `cat -- ${p}`;
            const num = `awk -v s=__S '{ l=$0; if (length(l)>2000) l=substr(l,1,2000) "…(line cut)"; printf "%6d\\t%s\\n", s+NR-1, l }'`;
            let read;
            if (a.tail !== undefined) {
                const n = int(a.tail, 100, 1, 5000);
                read = gz ? `${cat} | tail -n ${n} | ${num.replace("__S", "1")}` : `T=$(wc -l < ${p}); S=$((T - ${n} + 1)); [ $S -lt 1 ] && S=1; tail -n ${n} -- ${p} | ${num.replace("__S", "$S")}`;
            } else {
                const from = int(a.offset, 1, 1, 1e9);
                const n = int(a.limit, 300, 1, 5000);
                read = `${cat} | awk -v a=${from} -v b=${from + n - 1} 'NR>b{exit} NR>=a{ l=$0; if (length(l)>2000) l=substr(l,1,2000) "…(line cut)"; printf "%6d\\t%s\\n", NR, l }'`;
            }
            return {
                script: `[ -f ${p} ] || { echo "not a file:" ${p}; exit 2; }
[ -r ${p} ] || { echo "permission denied"; exit 2; }
H=$(${gz ? `zcat -- ${p} 2>/dev/null` : `cat -- ${p}`} | head -c 8000 | tr -d '\\000' | wc -c); A=$(${gz ? `zcat -- ${p} 2>/dev/null` : `cat -- ${p}`} | head -c 8000 | wc -c)
[ "$H" -ne "$A" ] && { echo "binary file; not shown"; exit 3; }
echo "# $(stat -c '%s bytes, modified %y' -- ${p} 2>/dev/null)${gz ? " (gzip)" : `, $(wc -l < ${p}) lines`}"
${read}`,
                maxBytes: OUT.max,
                summary: path
            };
        }),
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
            const inc = optStr(a.include, 200);
            const ctx = int(a.context, 0, 0, 5);
            const m = int(a.max_matches, 100, 1, 500);
            const flags = `-n${a.ignore_case ? "i" : ""}${a.fixed ? "F" : "E"}${ctx ? ` -C ${ctx}` : ""} -m ${m}`;
            const lines = m * (2 * ctx + 2);
            const g = /\.gz$/i.test(path) ? "zgrep" : "grep";
            return {
                script: `if [ -d ${q(path)} ]; then
  ${inc ? "" : `echo "path is a directory; add include (e.g. *.log) to bound the search"; exit 3`}
  # BusyBox 的 grep 没有 --include / -I：用 find 挑文件，-I 有就用
  I=-I; grep -I -q x /dev/null 2>/dev/null; [ $? -eq 2 ] && I=
  find ${q(path)} \\( -name node_modules -o -name .git \\) -prune -o -type f -name ${q(inc ?? "*")} -print0 2>/dev/null | xargs -0 grep -H $I ${flags} -- ${q(pattern)} 2>/dev/null | head -n ${lines}
else
  ${g} ${flags} -- ${q(pattern)} ${q(path)} 2>&1 | head -n ${lines}
fi`,
                summary: `${pattern} in ${path}`
            };
        }),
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
                description: "e.g. 100M, 1G, 500k"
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
            const name = optStr(a.name, 200);
            if (name) parts.push(`-name ${q(name)}`);
            if (a.type === "f" || a.type === "d") parts.push(`-type ${a.type}`);
            const size = optStr(a.min_size, 20);
            if (size) {
                if (!/^\d+[kMG]?$/.test(size)) throw new InputError('min_size looks like "100M", "1G" or "500k"');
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
        }),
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
                enum: [
                    "emerg",
                    "alert",
                    "crit",
                    "err",
                    "warning",
                    "notice",
                    "info",
                    "debug"
                ]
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
            const unit = optStr(a.unit, 200);
            const g = optStr(a.grep, 500);
            const since = optStr(a.since, 100) ?? (g ? "24 hours ago" : undefined);
            const until = optStr(a.until, 100);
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
            if (typeof a.priority === "string") args.push("-p", a.priority);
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
            const since = optStr(a.since, 50);
            const until = optStr(a.until, 50);
            if (since) args.push("--since", since);
            if (until) args.push("--until", until);
            args.push("--", c);
            const g = optStr(a.grep, 500);
            return {
                script: `${DOCKER}
$D ${joinArgv(args)} 2>&1${g ? ` | grep -i -E -- ${q(g)}` : ""}`,
                summary: `${c}${g ? ` ~ ${g}` : ""}`,
                maxBytes: OUT.max
            };
        }),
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
            return {
                conn: c,
                text: compactInspect(r.text),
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
            description: `Run one read-only command given as argv (no shell: no pipes, redirects, ; or $()). Only allow-listed programs with read-only flags: ${QUERY_PROGRAMS.join(" ")}. E.g. ["nginx","-T"], ["crontab","-l"], ["curl","-sS","http://127.0.0.1:8080/health"], ["cat","/proc/1234/limits"], ["openssl","s_client","-connect","example.com:443"]. Anything else: server_exec on an operate-mode connection.`,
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
            return {
                conn: c,
                text: (r.text || "(no output)") + code,
                truncated: r.truncated,
                summary: checked.argv.join(" ")
            };
        }),
        tool(env, {
            name: "server_exec",
            title: "执行命令",
            description: "OPERATE: run any shell command (bash) on an operate-mode server. The owner approves every call and sees the exact command. No TTY: interactive commands and sudo password prompts fail instead of hanging. Default timeout 30s, max 50s. Prefer the read tools for looking around.",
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
                bash: true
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
export function compactInspect(raw) {
    let list;
    try {
        list = JSON.parse(raw);
    } catch  {
        return raw.slice(0, 4000);
    }
    if (!Array.isArray(list) || !list.length) return raw.slice(0, 4000);
    const x = list[0];
    const lines = [];
    const st = x.State ?? {};
    const cfg = x.Config ?? {};
    const hc = x.HostConfig ?? {};
    const labels = cfg.Labels ?? {};
    lines.push(`name: ${String(x.Name ?? "").replace(/^\//, "")}`, `image: ${cfg.Image ?? ""}`);
    lines.push(`command: ${[
        ...cfg.Entrypoint ?? [],
        ...cfg.Cmd ?? []
    ].join(" ")}`);
    lines.push(`state: ${st.Status} running=${st.Running} exit=${st.ExitCode} oom_killed=${st.OOMKilled} started=${st.StartedAt} finished=${st.FinishedAt}${st.Error ? ` error=${st.Error}` : ""}`);
    lines.push(`restart: policy=${hc.RestartPolicy?.Name ?? ""} count=${x.RestartCount ?? 0}`);
    if (st.Health) {
        lines.push(`health: ${st.Health.Status} failing_streak=${st.Health.FailingStreak}`);
        for (const h of (st.Health.Log ?? []).slice(-3))lines.push(`  ${h.End} exit=${h.ExitCode} ${String(h.Output ?? "").trim().slice(0, 300)}`);
    }
    const compose = Object.entries(labels).filter(([k])=>k.startsWith("com.docker.compose."));
    if (compose.length) {
        lines.push("compose:");
        for (const [k, v] of compose)if (/project|service|working_dir|config_files|oneoff/.test(k)) lines.push(`  ${k.replace("com.docker.compose.", "")}: ${v}`);
    }
    if (Array.isArray(x.Mounts) && x.Mounts.length) {
        lines.push("mounts:");
        for (const m of x.Mounts)lines.push(`  ${m.Source ?? m.Name} -> ${m.Destination} (${m.RW ? "rw" : "ro"})`);
    }
    const ports = x.NetworkSettings?.Ports ?? {};
    const p = Object.entries(ports).map(([k, v])=>`${k}${Array.isArray(v) ? ` <- ${v.map((b)=>`${b.HostIp}:${b.HostPort}`).join(",")}` : ""}`);
    if (p.length) lines.push(`ports: ${p.join("  ")}`);
    const nets = Object.entries(x.NetworkSettings?.Networks ?? {}).map(([k, v])=>`${k}=${v?.IPAddress ?? ""}`);
    if (nets.length) lines.push(`networks: ${nets.join("  ")}`);
    const env = (cfg.Env ?? []).map((e)=>e.split("=")[0]);
    if (env.length) lines.push(`env (names only): ${env.join(" ")}`);
    return lines.join("\n");
}
