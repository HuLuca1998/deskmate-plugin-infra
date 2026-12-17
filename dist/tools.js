import { dbTools } from "./tools-db.js";
import { addressOf, NO_CONNECTIONS, table, tool, visible } from "./kit.js";
import { redisTools } from "./tools-redis.js";
import { manageTools, sshAliasLine } from "./tools-manage.js";
import { serverTools } from "./tools-server.js";
import { KIND_LABEL } from "./types.js";
export { addressOf } from "./kit.js";
export function allTools(env) {
    const list = tool(env, {
        name: "infra_list",
        title: "服务器与数据",
        description: "List the servers, databases and Redis instances this project may use: name, kind, mode (read-only or operate), address and the owner's note. Call it first when you do not know which connection to use. It does not test connectivity.",
        effect: "read",
        inputSchema: {
            type: "object",
            properties: {}
        }
    }, async (_a, o)=>{
        const all = env.store.list();
        const mine = visible(env, o);
        if (!mine.length) return {
            text: NO_CONNECTIONS + sshAliasLine()
        };
        return {
            text: table([
                "name",
                "kind",
                "mode",
                "address",
                "note"
            ], mine.map((c)=>[
                    c.name,
                    c.kind,
                    c.disabled ? "disabled" : c.mode === "operate" ? "operate" : "read-only",
                    addressOf(c, all),
                    c.note
                ])) + sshAliasLine(),
            summary: `${mine.length} connections`
        };
    });
    return [
        list,
        ...manageTools(env),
        ...serverTools(env),
        ...dbTools(env),
        ...redisTools(env)
    ];
}
export function manifestTools() {
    return allTools(undefined).map(({ run: _run, ...spec })=>spec);
}
export const toolNames = ()=>manifestTools().map((t)=>t.name);
export const TOOL_TIMEOUTS = {
    server_exec: 75,
    db_execute: 75,
    infra_test: 90
};
export function contextFor(env, o) {
    const mine = visible(env, o).filter((c)=>!c.disabled);
    if (!mine.length) return undefined;
    const names = mine.map((c)=>`${c.name} (${KIND_LABEL[c.kind]}, ${c.mode === "operate" ? "operate" : "read-only"})`).join(", ");
    const text = [
        `Servers & Data: this project can use ${names}.`,
        "Before touching them, read the project's code and deploy config to infer the remote layout (paths, services, containers, databases), then verify with the infra tools.",
        "First look: server_health, docker_ps, db_status, redis_info. Reads are free. server_exec / db_execute / redis_command only work on operate-mode connections and ask the owner (server_exec and db_execute every single time)."
    ].join("\n");
    return {
        text,
        items: mine.map((c)=>({
                id: c.id,
                title: `${c.name} · ${KIND_LABEL[c.kind]}`
            }))
    };
}
