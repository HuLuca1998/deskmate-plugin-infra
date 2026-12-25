import { Audit } from "./audit.js";
import { originOf } from "./kit.js";
import { probe } from "./probe.js";
import { sshConfigHosts, sshRun, sshTunnel, tcpConnect } from "./ssh.js";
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
        tcp: tcpConnect,
        ...ctx.signal ? {
            signal: ctx.signal
        } : {}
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
        }))).then(()=>true, ()=>false);
}
async function changed(ctx, store) {
    const reported = await provide(ctx, store);
    await emit(ctx, "infra.changed");
    return reported;
}
function view(c, all, stored) {
    return {
        ...c,
        address: addressOf(c, all),
        kindLabel: KIND_LABEL[c.kind],
        passwords: stored[c.id] ?? []
    };
}
function toolCommand(name) {
    return async (params, ctx)=>{
        const env = await envOf(ctx);
        env.changed = ()=>changed(ctx, env.store);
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
            hosts: sshConfigHosts()
        }),
    "infra.save": async (p, ctx)=>{
        const a = rec(p);
        const { store } = await envOf(ctx);
        const pw = rec(a.passwords);
        const passwords = {};
        for (const role of [
            "read",
            "op"
        ]){
            const v = pw[role];
            if (v === null) passwords[role] = null;
            else if (typeof v === "string" && v !== "") passwords[role] = v;
        }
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
        const named = typeof d.name === "string" && d.name.trim() ? d : {
            ...d,
            name: "draft"
        };
        const draft = readConn(named, {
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
        return new Audit(ctx.dataDir).page(typeof a.day === "string" ? a.day : "", {
            ...typeof a.conn === "string" ? {
                conn: a.conn
            } : {},
            failedOnly: a.failedOnly === true
        });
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
