/**
 * docker inspect / compose config 的输出里常有密码（环境变量、命令行参数、连接串）。
 * 这里把它们收成同一个口径：容器的环境变量只留名字；名字像密码的参数、URL 里的密码打码。
 * 这是体面不是边界：读账号本来就能 cat .env；只是别让 AI 随手一查就把密码带进上下文和调用记录。
 */

const SECRET_NAME = "pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key|private[_-]?key|credential";
const SECRETISH = new RegExp(SECRET_NAME, "i");
const NAME_VALUE = new RegExp(`([A-Za-z0-9_.-]*(?:${SECRET_NAME})[A-Za-z0-9_.-]*)(["']?\\s*[:=]\\s*)("(?:[^"\\\\]|\\\\.)*"|'[^']*'|[^\\s,;&"']+)`, "gi");
const FLAG_THEN_VALUE = new RegExp(`("-{1,2}[A-Za-z0-9_.-]*(?:${SECRET_NAME})[A-Za-z0-9_.-]*"\\s*,\\s*)"(?:[^"\\\\]|\\\\.)*"`, "gi");
const URL_PASSWORD = /([a-z][a-z0-9+.-]*:\/\/[^\s:@/]+):([^\s@/]+)@/gi;

/** 文本里「名字像密码的 = 值 / : 值」和 URL 里的密码打码（YAML、KEY=VALUE、JSON 的键值都认） */
export function maskSecretsText(text: string): string {
  return text.replace(NAME_VALUE, "$1$2***").replace(URL_PASSWORD, "$1:***@");
}

/** 命令行参数：--password=x、--token x（上一个参数的名字像密码）、连接串里的密码 */
export function maskArgs(args: string[]): string[] {
  return args.map((a, i) => {
    const prev = args[i - 1];
    if (prev?.startsWith("-") && !prev.includes("=") && SECRETISH.test(prev) && !a.startsWith("-")) return "***";
    return maskSecretsText(a);
  });
}

const strings = (v: unknown): string[] | undefined => (Array.isArray(v) && v.every((x) => typeof x === "string") ? (v as string[]) : undefined);

/** inspect 的 JSON：Env 只留名字，Cmd / Args / Entrypoint / 健康检查的命令里像密码的打码；别的原样 */
export function redactInspect(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(redactInspect);
  if (typeof v !== "object" || v === null) return v;
  return Object.fromEntries(
    Object.entries(v).map(([k, x]) => {
      const list = strings(x);
      if (list && k === "Env") return [k, list.map((e) => `${e.split("=")[0]}=***`)];
      if (list && (k === "Cmd" || k === "Args" || k === "Entrypoint" || k === "Test")) return [k, maskArgs(list)];
      return [k, redactInspect(x)];
    }),
  );
}

/** server_query 跑 docker inspect 的输出：是 JSON 就照上面收，不是（带了 --format、被截断）就按文本打码 */
export function redactInspectText(text: string): string {
  const at = text.search(/^[[{]/m);
  if (at >= 0) {
    try {
      return text.slice(0, at) + JSON.stringify(redactInspect(JSON.parse(text.slice(at))), null, 2);
    } catch {}
  }
  // 截断的 JSON：数组里 "NAME=value" 这种字符串一律只留名字；"--token" 后面那一项是它的值
  return maskSecretsText(text.replace(/"([A-Za-z_][A-Za-z0-9_]*)=(?:[^"\\]|\\.)*"/g, '"$1=***"').replace(FLAG_THEN_VALUE, '$1"***"'));
}

/** docker inspect 的 JSON 挑出查问题用的几样，环境变量只留名字 */
export function compactInspect(raw: string): string {
  // 前面可能有 sudo / docker 的警告行（标准错误并在一起）：从行首的 [ 开始才是 JSON
  const at = raw.search(/^\[/m);
  let list: unknown;
  try {
    list = JSON.parse(at >= 0 ? raw.slice(at) : raw);
  } catch {}
  if (!Array.isArray(list) || !list.length) {
    // 解析不了（docker 报错、输出被截断）：只回不像 JSON 的那几行，原文里有环境变量的值，不能吐出去
    const said = raw
      .split("\n")
      .map((l) => l.trim())
      .filter((l) => l && !/[{}[\]"]/.test(l))
      .slice(0, 8)
      .map((l) => maskSecretsText(l.slice(0, 300)));
    return [...said, "(docker inspect did not return JSON this tool could read: the container may not exist, or its inspect output is larger than 512KB)"].join("\n");
  }
  const x = list[0] as Record<string, any>;
  const lines: string[] = [];
  const st = x.State ?? {};
  const cfg = x.Config ?? {};
  const hc = x.HostConfig ?? {};
  const labels: Record<string, string> = cfg.Labels ?? {};
  lines.push(`name: ${String(x.Name ?? "").replace(/^\//, "")}`, `image: ${cfg.Image ?? ""}`);
  lines.push(`command: ${maskArgs([...(strings(cfg.Entrypoint) ?? []), ...(strings(cfg.Cmd) ?? [])]).join(" ")}`);
  lines.push(`state: ${st.Status} running=${st.Running} exit=${st.ExitCode} oom_killed=${st.OOMKilled} started=${st.StartedAt} finished=${st.FinishedAt}${st.Error ? ` error=${st.Error}` : ""}`);
  lines.push(`restart: policy=${hc.RestartPolicy?.Name ?? ""} count=${x.RestartCount ?? 0}`);
  if (st.Health) {
    lines.push(`health: ${st.Health.Status} failing_streak=${st.Health.FailingStreak}`);
    for (const h of (st.Health.Log ?? []).slice(-3)) lines.push(`  ${h.End} exit=${h.ExitCode} ${maskSecretsText(String(h.Output ?? "").trim().slice(0, 300))}`);
  }
  const compose = Object.entries(labels).filter(([k]) => k.startsWith("com.docker.compose."));
  if (compose.length) {
    lines.push("compose:");
    for (const [k, v] of compose) if (/project|service|working_dir|config_files|oneoff/.test(k)) lines.push(`  ${k.replace("com.docker.compose.", "")}: ${v}`);
  }
  if (Array.isArray(x.Mounts) && x.Mounts.length) {
    lines.push("mounts:");
    for (const m of x.Mounts) lines.push(`  ${m.Source ?? m.Name} -> ${m.Destination} (${m.RW ? "rw" : "ro"})`);
  }
  const ports = x.NetworkSettings?.Ports ?? {};
  const p = Object.entries(ports).map(([k, v]) => `${k}${Array.isArray(v) ? ` <- ${v.map((b: any) => `${b.HostIp}:${b.HostPort}`).join(",")}` : ""}`);
  if (p.length) lines.push(`ports: ${p.join("  ")}`);
  const nets = Object.entries(x.NetworkSettings?.Networks ?? {}).map(([k, v]: [string, any]) => `${k}=${v?.IPAddress ?? ""}`);
  if (nets.length) lines.push(`networks: ${nets.join("  ")}`);
  const env: string[] = (strings(cfg.Env) ?? []).map((e) => e.split("=")[0] as string);
  if (env.length) lines.push(`env (names only): ${env.join(" ")}`);
  return lines.join("\n");
}
