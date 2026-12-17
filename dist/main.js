import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Audit } from "./audit.js";
import { originOf } from "./kit.js";
import { probe } from "./probe.js";
import { sshRun, sshTunnel, tcpConnect } from "./ssh.js";
import { ConnStore, readConn } from "./store.js";
import { addressOf, allTools, contextFor, toolNames } from "./tools.js";
import { InputError, KIND_LABEL } from "./types.js";
const rec = (v)=>typeof v === "object" && v !== null && !Array.isArray(v) ? v : {};
async function envOf(ctx) {
    const store = new ConnStore(ctx.data, ctx.secrets);
    store.load(await ctx.data.get());
    return {
        store,
        audit: new Audit(ctx.dataDir),
        ssh: sshRun,
        tunnel: sshTunnel,
        tcp: tcpConnect
    };
}
const emit = (ctx, topic)=>ctx.emit(topic, {}).catch(()=>{});
function provide(ctx, store) {
    const all = store.list();
    return ctx.resources.provide(all.map((c)=>({
            id: c.id,
            kind: c.kind,
            name: c.name,
            note: `${addressOf(c, all)} · ${c.disabled ? "已停用" : c.mode === "operate" ? "可操作" : "只读"}${c.note ? ` · ${c.note}` : ""}`.slice(0, 200)
        }))).catch(()=>{});
}
async function changed(ctx, store) {
    await provide(ctx, store);
    await emit(ctx, "infra.changed");
}
function view(c, all, stored) {
    return {
        ...c,
        address: addressOf(c, all),
        kindLabel: KIND_LABEL[c.kind],
        passwords: stored[c.id] ?? []
    };
}
function sshHosts() {
    try {
        const text = fs.readFileSync(path.join(os.homedir(), ".ssh", "config"), "utf8");
        const out = new Set();
        for (const line of text.split("\n")){
            const m = /^\s*Host\s+(.+)$/i.exec(line);
            if (!m) continue;
            for (const h of m[1].split(/\s+/))if (h && !/[*?!]/.test(h)) out.add(h);
        }
        return [
            ...out
        ].slice(0, 200);
    } catch  {
        return [];
    }
}
function toolCommand(name) {
    return async (params, ctx)=>{
        const env = await envOf(ctx);
        const spec = allTools(env).find((t)=>t.name === name);
        if (!spec) throw new Error(`no tool: ${name}`);
        const r = await spec.run(rec(params), {
            origin: ctx.origin
        });
        await emit(ctx, "infra.logged");
        return r;
    };
}
const page = {
    "infra.list": async (_p, ctx)=>{
        const { store } = await envOf(ctx);
        await provide(ctx, store);
        const stored = await store.stored();
        const all = store.list();
        return {
            connections: all.map((c)=>view(c, all, stored))
        };
    },
    "infra.sshHosts": async ()=>({
            hosts: sshHosts()
        }),
    "infra.save": async (p, ctx)=>{
        const a = rec(p);
        const { store } = await envOf(ctx);
        const pw = rec(a.passwords);
        const passwords = {};
        for (const role of [
            "read",
            "op"
        ])if (role in pw) passwords[role] = pw[role] === null ? null : String(pw[role] ?? "");
        const c = await store.save(a.connection, passwords);
        await changed(ctx, store);
        return {
            connection: c
        };
    },
    "infra.patch": async (p, ctx)=>{
        const a = rec(p);
        if (typeof a.id !== "string") throw new InputError("连接不对");
        const { store } = await envOf(ctx);
        const c = await store.patch(a.id, {
            ...a.mode === "read" || a.mode === "operate" ? {
                mode: a.mode
            } : {},
            ...typeof a.disabled === "boolean" ? {
                disabled: a.disabled
            } : {}
        });
        await changed(ctx, store);
        return {
            connection: c
        };
    },
    "infra.remove": async (p, ctx)=>{
        const a = rec(p);
        if (typeof a.id !== "string") throw new InputError("连接不对");
        const { store } = await envOf(ctx);
        await store.remove(a.id);
        await changed(ctx, store);
        return {
            removed: a.id
        };
    },
    "infra.test": async (p, ctx)=>{
        const a = rec(p);
        const env = await envOf(ctx);
        const { store } = env;
        if (typeof a.id === "string" && !a.draft) {
            const c = store.get(a.id);
            if (!c) throw new InputError("这个连接已经不在了");
            return probe(env, c);
        }
        const d = rec(a.draft);
        const id = typeof d.id === "string" && store.get(d.id) ? d.id : "c000000000000";
        const draft = readConn(d, {
            id,
            createdAt: 0,
            now: 0
        });
        const pw = rec(a.passwords);
        const scratch = new ConnStore({
            write: async ()=>{}
        }, {
            get: async (key)=>{
                const role = key.endsWith(".op") ? "op" : "read";
                if (typeof pw[role] === "string" && pw[role]) return pw[role];
                if (pw[role] === null) return null;
                return id === "c000000000000" ? null : store.password(id, role);
            },
            set: async ()=>{},
            keys: async ()=>[]
        });
        scratch.load({
            connections: [
                ...store.list().filter((c)=>c.id !== id),
                draft
            ]
        });
        return probe({
            ...env,
            store: scratch
        }, draft);
    },
    "infra.logDays": async (_p, ctx)=>({
            days: new Audit(ctx.dataDir).days()
        }),
    "infra.log": async (p, ctx)=>{
        const a = rec(p);
        return {
            entries: new Audit(ctx.dataDir).list(typeof a.day === "string" ? a.day : "", {
                ...typeof a.conn === "string" ? {
                    conn: a.conn
                } : {},
                failedOnly: a.failedOnly === true
            })
        };
    },
    "infra.logDetail": async (p, ctx)=>{
        const a = rec(p);
        const e = new Audit(ctx.dataDir).detail(String(a.day ?? ""), String(a.id ?? ""));
        if (!e) throw new InputError("这条记录已经不在了");
        return {
            entry: e
        };
    },
    "infra.logClear": async (_p, ctx)=>{
        new Audit(ctx.dataDir).clear();
        await emit(ctx, "infra.logged");
        return {
            cleared: true
        };
    }
};
export const commands = {
    ...Object.fromEntries(toolNames().map((n)=>[
            n,
            toolCommand(n)
        ])),
    ...page,
    context: async (params, ctx)=>{
        const env = await envOf(ctx);
        return contextFor(env, originOf({
            origin: params
        })) ?? null;
    },
    resources: async (_p, ctx)=>{
        const { store } = await envOf(ctx);
        await provide(ctx, store);
        return {
            count: store.list().length
        };
    },
    prune: async (_p, ctx)=>{
        new Audit(ctx.dataDir).prune();
        return null;
    }
};
