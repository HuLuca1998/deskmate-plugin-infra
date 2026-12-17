import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Audit } from "./audit.js";
import { originOf } from "./kit.js";
import { probe } from "./probe.js";
import { sshRun, sshTunnel, tcpConnect } from "./ssh.js";
import { ConnStore, readConn } from "./store.js";
import { addressOf, allTools, contextFor } from "./tools.js";
import { InputError, KIND_LABEL } from "./types.js";
const rec = (v)=>typeof v === "object" && v !== null && !Array.isArray(v) ? v : {};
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
export async function activate(ctx) {
    const store = new ConnStore(ctx.data, ctx.secrets);
    store.load(await ctx.data.get());
    const audit = new Audit(ctx.dataDir);
    let logTimer;
    const write = audit.write.bind(audit);
    audit.write = (e)=>{
        write(e);
        if (!logTimer) logTimer = setTimeout(()=>{
            logTimer = undefined;
            void ctx.broadcast("infra.logged", {}).catch(()=>{});
        }, 300);
    };
    const env = {
        store,
        audit,
        ssh: sshRun,
        tunnel: sshTunnel,
        tcp: tcpConnect
    };
    const provide = ()=>ctx.resources.provide(store.list().map((c)=>({
                id: c.id,
                kind: c.kind,
                name: c.name,
                note: `${addressOf(c, store.list())} · ${c.disabled ? "已停用" : c.mode === "operate" ? "可操作" : "只读"}${c.note ? ` · ${c.note}` : ""}`.slice(0, 200)
            }))).catch(()=>{});
    const changed = ()=>{
        void provide();
        void ctx.broadcast("infra.changed", {}).catch(()=>{});
    };
    await ctx.tools.register(allTools(env));
    await provide();
    ctx.context.provide((req)=>contextFor(env, originOf({
            origin: req
        })));
    const listAll = async ()=>{
        const stored = await store.stored();
        const all = store.list();
        return {
            connections: all.map((c)=>view(c, all, stored))
        };
    };
    const ops = {
        list: ()=>listAll(),
        sshHosts: ()=>({
                hosts: sshHosts()
            }),
        save: async (a)=>{
            const pw = rec(a.passwords);
            const passwords = {};
            for (const role of [
                "read",
                "op"
            ])if (role in pw) passwords[role] = pw[role] === null ? null : String(pw[role] ?? "");
            const c = await store.save(a.connection, passwords);
            changed();
            return {
                connection: c
            };
        },
        patch: async (a)=>{
            if (typeof a.id !== "string") throw new InputError("连接不对");
            const c = await store.patch(a.id, {
                ...a.mode === "read" || a.mode === "operate" ? {
                    mode: a.mode
                } : {},
                ...typeof a.disabled === "boolean" ? {
                    disabled: a.disabled
                } : {}
            });
            changed();
            return {
                connection: c
            };
        },
        remove: async (a)=>{
            if (typeof a.id !== "string") throw new InputError("连接不对");
            await store.remove(a.id);
            changed();
            return {
                removed: a.id
            };
        },
        test: async (a)=>{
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
        logDays: ()=>({
                days: audit.days()
            }),
        log: (a)=>({
                entries: audit.list(typeof a.day === "string" ? a.day : "", {
                    ...typeof a.conn === "string" ? {
                        conn: a.conn
                    } : {},
                    failedOnly: a.failedOnly === true
                })
            }),
        logDetail: (a)=>{
            const e = audit.detail(String(a.day ?? ""), String(a.id ?? ""));
            if (!e) throw new InputError("这条记录已经不在了");
            return {
                entry: e
            };
        },
        logClear: ()=>{
            audit.clear();
            void ctx.broadcast("infra.logged", {}).catch(()=>{});
            return {
                cleared: true
            };
        }
    };
    for (const [op, fn] of Object.entries(ops))ctx.handle(`infra.${op}`, async (params)=>{
        try {
            return await fn(rec(params));
        } catch (e) {
            return {
                failed: e instanceof Error ? e.message : String(e)
            };
        }
    });
    const prune = setInterval(()=>audit.prune(), 6 * 3600_000);
    prune.unref?.();
    void ctx.broadcast("infra.ready", {}).catch(()=>{});
}
