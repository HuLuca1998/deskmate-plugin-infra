const SECRET_NAME = "pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key|private[_-]?key|credential";
const SECRETISH = new RegExp(SECRET_NAME, "i");
const NAME_VALUE = new RegExp(`([A-Za-z0-9_.-]*(?:${SECRET_NAME})[A-Za-z0-9_.-]*)(["']?\\s*[:=]\\s*)("(?:[^"\\\\]|\\\\.)*"|'[^']*'|[^\\s,;&"']+)`, "gi");
const FLAG_THEN_VALUE = new RegExp(`("-{1,2}[A-Za-z0-9_.-]*(?:${SECRET_NAME})[A-Za-z0-9_.-]*"\\s*,\\s*)"(?:[^"\\\\]|\\\\.)*"`, "gi");
const URL_PASSWORD = /([a-z][a-z0-9+.-]*:\/\/[^\s:@/]+):([^\s@/]+)@/gi;
export function maskSecretsText(text) {
    return text.replace(NAME_VALUE, "$1$2***").replace(URL_PASSWORD, "$1:***@");
}
export function maskArgs(args) {
    return args.map((a, i)=>{
        const prev = args[i - 1];
        if (prev?.startsWith("-") && !prev.includes("=") && SECRETISH.test(prev) && !a.startsWith("-")) return "***";
        return maskSecretsText(a);
    });
}
const strings = (v)=>Array.isArray(v) && v.every((x)=>typeof x === "string") ? v : undefined;
export function redactInspect(v) {
    if (Array.isArray(v)) return v.map(redactInspect);
    if (typeof v !== "object" || v === null) return v;
    return Object.fromEntries(Object.entries(v).map(([k, x])=>{
        const list = strings(x);
        if (list && k === "Env") return [
            k,
            list.map((e)=>`${e.split("=")[0]}=***`)
        ];
        if (list && (k === "Cmd" || k === "Args" || k === "Entrypoint" || k === "Test")) return [
            k,
            maskArgs(list)
        ];
        return [
            k,
            redactInspect(x)
        ];
    }));
}
export function redactInspectText(text) {
    const at = text.search(/^[[{]/m);
    if (at >= 0) {
        try {
            return text.slice(0, at) + JSON.stringify(redactInspect(JSON.parse(text.slice(at))), null, 2);
        } catch  {}
    }
    return maskSecretsText(text.replace(/"([A-Za-z_][A-Za-z0-9_]*)=(?:[^"\\]|\\.)*"/g, '"$1=***"').replace(FLAG_THEN_VALUE, '$1"***"'));
}
export function compactInspect(raw) {
    const at = raw.search(/^\[/m);
    let list;
    try {
        list = JSON.parse(at >= 0 ? raw.slice(at) : raw);
    } catch  {}
    if (!Array.isArray(list) || !list.length) {
        const said = raw.split("\n").map((l)=>l.trim()).filter((l)=>l && !/[{}[\]"]/.test(l)).slice(0, 8).map((l)=>maskSecretsText(l.slice(0, 300)));
        return [
            ...said,
            "(docker inspect did not return JSON this tool could read: the container may not exist, or its inspect output is larger than 512KB)"
        ].join("\n");
    }
    const x = list[0];
    const lines = [];
    const st = x.State ?? {};
    const cfg = x.Config ?? {};
    const hc = x.HostConfig ?? {};
    const labels = cfg.Labels ?? {};
    lines.push(`name: ${String(x.Name ?? "").replace(/^\//, "")}`, `image: ${cfg.Image ?? ""}`);
    lines.push(`command: ${maskArgs([
        ...strings(cfg.Entrypoint) ?? [],
        ...strings(cfg.Cmd) ?? []
    ]).join(" ")}`);
    lines.push(`state: ${st.Status} running=${st.Running} exit=${st.ExitCode} oom_killed=${st.OOMKilled} started=${st.StartedAt} finished=${st.FinishedAt}${st.Error ? ` error=${st.Error}` : ""}`);
    lines.push(`restart: policy=${hc.RestartPolicy?.Name ?? ""} count=${x.RestartCount ?? 0}`);
    if (st.Health) {
        lines.push(`health: ${st.Health.Status} failing_streak=${st.Health.FailingStreak}`);
        for (const h of (st.Health.Log ?? []).slice(-3))lines.push(`  ${h.End} exit=${h.ExitCode} ${maskSecretsText(String(h.Output ?? "").trim().slice(0, 300))}`);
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
    const env = (strings(cfg.Env) ?? []).map((e)=>e.split("=")[0]);
    if (env.length) lines.push(`env (names only): ${env.join(" ")}`);
    return lines.join("\n");
}
