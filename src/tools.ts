/**
 * 交给 agent 的全部工具（adr-032 §5）：共用的 infra_list + 服务器 15 + 数据库 5 + Redis 4 = 25 个。
 * 开场带入（§8）也在这：本项目有启用的连接才带，五行以内。
 */
import { dbTools } from "./tools-db.ts";
import { type Env, NO_CONNECTIONS, table, type ToolSpec, tool, visible } from "./kit.ts";
import { redisTools } from "./tools-redis.ts";
import { serverTools } from "./tools-server.ts";
import { type Conn, KIND_LABEL, type Origin } from "./types.ts";

/** 连接的地址：给 AI 看、给主人看都用这一种写法 */
export function addressOf(c: Conn, all: Conn[]): string {
  if (c.kind === "server") return `${c.user ? `${c.user}@` : ""}${c.host}${c.port ? `:${c.port}` : ""}`;
  const via = c.via ? all.find((x) => x.id === c.via)?.name : undefined;
  const where = `${c.host}:${c.port}${c.kind === "mysql" ? (c.database ? `/${c.database}` : "") : `/${c.db}`}`;
  return via ? `${where} via ${via}` : where;
}

export function allTools(env: Env): ToolSpec[] {
  const list = tool(
    env,
    {
      name: "infra_list",
      title: "服务器与数据",
      description:
        "List the servers, databases and Redis instances this project may use: name, kind, mode (read-only or operate), address and the owner's note. Call it first when you do not know which connection to use. It does not test connectivity.",
      effect: "read",
      inputSchema: { type: "object", properties: {} },
    },
    async (_a, o) => {
      const all = env.store.list();
      const mine = visible(env, o);
      if (!mine.length) return { text: NO_CONNECTIONS };
      return {
        text: table(
          ["name", "kind", "mode", "address", "note"],
          mine.map((c) => [c.name, c.kind, c.disabled ? "disabled" : c.mode === "operate" ? "operate" : "read-only", addressOf(c, all), c.note]),
        ),
        summary: `${mine.length} connections`,
      };
    },
  );
  return [list, ...serverTools(env), ...dbTools(env), ...redisTools(env)];
}

/** 对话开场带的一小段：有启用的连接才带 */
export function contextFor(env: Env, o: Origin): { text: string; items: { id: string; title: string }[] } | undefined {
  const mine = visible(env, o).filter((c) => !c.disabled);
  if (!mine.length) return undefined;
  const names = mine.map((c) => `${c.name} (${KIND_LABEL[c.kind]}, ${c.mode === "operate" ? "operate" : "read-only"})`).join(", ");
  const text = [
    `Servers & Data: this project can use ${names}.`,
    "Before touching them, read the project's code and deploy config to infer the remote layout (paths, services, containers, databases), then verify with the infra tools.",
    "First look: server_health, docker_ps, db_status, redis_info. Reads are free. server_exec / db_execute / redis_command only work on operate-mode connections and ask the owner (server_exec and db_execute every single time).",
  ].join("\n");
  return { text, items: mine.map((c) => ({ id: c.id, title: `${c.name} · ${KIND_LABEL[c.kind]}` })) };
}
