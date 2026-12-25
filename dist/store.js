import crypto from "node:crypto";
import { validHost, validSshUser } from "./ssh.js";
import { InputError } from "./types.js";
let queue = Promise.resolve();
function inTurn(run) {
    const next = queue.then(run, run);
    queue = next.catch(()=>{});
    return next;
}
export const secretKey = (id, role)=>`pw.${id}.${role}`;
const NAME = /^[a-z0-9][a-z0-9_-]{0,39}$/;
const ID = /^c[0-9a-f]{12}$/;
const KINDS = [
    "server",
    "mysql",
    "redis"
];
export const MAX_CONNECTIONS = 100;
const rec = (v)=>typeof v === "object" && v !== null && !Array.isArray(v) ? v : undefined;
function str(v, label, max, required = false) {
    if (v === undefined || v === null || v === "") {
        if (required) throw new InputError(`${label}不能空`);
        return undefined;
    }
    if (typeof v !== "string") throw new InputError(`${label}不对`);
    const t = v.trim();
    if (!t) {
        if (required) throw new InputError(`${label}不能空`);
        return undefined;
    }
    if (t.length > max) throw new InputError(`${label}太长（最多 ${max} 字）`);
    return t;
}
function token(v, label, max, required = false) {
    const t = str(v, label, max, required);
    if (t !== undefined && (/\s/.test(t) || t.startsWith("-"))) throw new InputError(`${label}不能有空格、不能以 - 开头`);
    return t;
}
function hostOf(v) {
    const h = token(v, "主机", 255, true);
    if (!validHost(h)) throw new InputError("主机只能用字母、数字和 . _ - : @ [ ]（域名、IP 或 ~/.ssh/config 里的别名）");
    return h;
}
function sshUser(v, label) {
    const u = token(v, label, 64);
    if (u !== undefined && !validSshUser(u)) throw new InputError(`${label}只能用字母、数字和 . _ + - \\（不带 @主机）`);
    return u;
}
function port(v, fallback) {
    if (v === undefined || v === null || v === "") return fallback;
    if (typeof v === "string" && !/^\d+$/.test(v.trim())) throw new InputError("端口要是 1–65535 的整数");
    const n = typeof v === "string" ? Number(v) : v;
    if (typeof n !== "number" || !Number.isInteger(n) || n < 1 || n > 65535) throw new InputError("端口要是 1–65535 的整数");
    return n;
}
const tlsOf = (v)=>v === "prefer" || v === "require" || v === "verify" ? v : "off";
const redisTlsOf = (v)=>v === "verify" ? "verify" : v === "require" || v === "prefer" ? "require" : "off";
const modeOf = (v)=>v === "operate" ? "operate" : "read";
export function readConn(raw, base) {
    const r = rec(raw);
    if (!r) throw new InputError("连接不对");
    const kind = r.kind;
    if (!KINDS.includes(kind)) throw new InputError("种类不对");
    const name = str(r.name, "名字", 40, true);
    if (!NAME.test(name)) throw new InputError("名字只用小写字母、数字、- 和 _，以字母或数字开头（AI 用它指定连接）");
    const common = {
        id: base.id,
        name,
        note: str(r.note, "备注", 500) ?? "",
        mode: modeOf(r.mode),
        disabled: r.disabled === true,
        createdAt: base.createdAt,
        updatedAt: base.now
    };
    const host = hostOf(r.host);
    const via = str(r.via, "经过的服务器", 20);
    if (via !== undefined && !ID.test(via)) throw new InputError("经过的服务器不对，重新选一台");
    if (kind === "server") {
        const user = sshUser(r.user, "账号");
        const opUser = sshUser(r.opUser, "操作账号");
        const identityFile = str(r.identityFile, "私钥路径", 1024);
        const opIdentityFile = str(r.opIdentityFile, "操作私钥路径", 1024);
        const p = port(r.port);
        return {
            ...common,
            kind,
            host,
            ...p ? {
                port: p
            } : {},
            ...user ? {
                user
            } : {},
            ...identityFile ? {
                identityFile
            } : {},
            ...opUser ? {
                opUser
            } : {},
            ...opIdentityFile ? {
                opIdentityFile
            } : {}
        };
    }
    if (kind === "mysql") {
        const database = token(r.database, "库名", 64);
        const opUser = token(r.opUser, "操作账号", 64);
        return {
            ...common,
            kind,
            host,
            port: port(r.port, 3306),
            user: token(r.user, "读账号", 64, true),
            ...database ? {
                database
            } : {},
            ...opUser ? {
                opUser
            } : {},
            ...via ? {
                via
            } : {},
            tls: tlsOf(r.tls)
        };
    }
    const db = r.db === undefined || r.db === "" ? 0 : Number(r.db);
    if (!Number.isInteger(db) || db < 0 || db > 255) throw new InputError("库号要是 0–255 的整数");
    const user = token(r.user, "ACL 用户", 64);
    const opUser = token(r.opUser, "操作用的 ACL 用户", 64);
    return {
        ...common,
        kind: "redis",
        host,
        port: port(r.port, 6379),
        db,
        ...user ? {
            user
        } : {},
        ...opUser ? {
            opUser
        } : {},
        ...via ? {
            via
        } : {},
        tls: redisTlsOf(r.tls)
    };
}
export class ConnStore {
    conns = [];
    data;
    secrets;
    constructor(data, secrets){
        this.data = data;
        this.secrets = secrets;
    }
    load(all) {
        const list = Array.isArray(all.connections) ? all.connections : [];
        this.conns = [];
        for (const raw of list){
            const r = rec(raw);
            if (!r || typeof r.id !== "string" || !ID.test(r.id)) continue;
            try {
                const c = readConn(r, {
                    id: r.id,
                    createdAt: Number(r.createdAt) || 0,
                    now: Number(r.updatedAt) || 0
                });
                if (!this.conns.some((x)=>x.name === c.name)) this.conns.push(c);
            } catch  {}
        }
    }
    list() {
        return [
            ...this.conns
        ];
    }
    get(id) {
        return this.conns.find((c)=>c.id === id);
    }
    byName(name) {
        return this.conns.find((c)=>c.name === name);
    }
    async persist() {
        await this.data.write("connections", this.conns);
    }
    save(raw, passwords = {}) {
        return inTurn(async ()=>{
            await this.reload();
            return this.saveNow(raw, passwords);
        });
    }
    edit(id, build) {
        return inTurn(async ()=>{
            await this.reload();
            const before = this.get(id);
            if (!before) throw new InputError("这个连接已经不在了");
            const { raw, passwords } = build(before);
            return this.saveNow(raw, passwords);
        });
    }
    patch(id, patch) {
        return inTurn(async ()=>{
            await this.reload();
            return this.patchNow(id, patch);
        });
    }
    remove(id) {
        return inTurn(async ()=>{
            await this.reload();
            return this.removeNow(id);
        });
    }
    async reload() {
        if (this.data.get) this.load(await this.data.get());
    }
    async saveNow(raw, passwords = {}) {
        const r = rec(raw);
        const id = typeof r?.id === "string" && r.id ? r.id : undefined;
        const before = id ? this.get(id) : undefined;
        if (id && !before) throw new InputError("这个连接已经不在了");
        if (!before && this.conns.length >= MAX_CONNECTIONS) throw new InputError(`最多 ${MAX_CONNECTIONS} 个连接`);
        const now = Date.now();
        const c = readConn(r, {
            id: before?.id ?? `c${crypto.randomBytes(6).toString("hex")}`,
            createdAt: before?.createdAt ?? now,
            now
        });
        if (before && before.kind !== c.kind) throw new InputError("种类不能改，删掉重建");
        if (this.conns.some((x)=>x.name === c.name && x.id !== c.id)) throw new InputError(`已经有叫 ${c.name} 的连接了`);
        if (c.kind !== "server" && c.via) {
            const via = this.get(c.via);
            if (!via || via.kind !== "server") throw new InputError("经过的服务器不在了，重新选一台");
        }
        for (const role of [
            "read",
            "op"
        ]){
            const v = passwords[role];
            if (v !== undefined && v !== null && (typeof v !== "string" || v.length > 4096)) throw new InputError("密码不对");
        }
        const changing = [
            "read",
            "op"
        ].filter((role)=>passwords[role] !== undefined);
        if (before) for (const role of changing)await this.secrets.set(secretKey(c.id, role), null);
        this.conns = before ? this.conns.map((x)=>x.id === c.id ? c : x) : [
            ...this.conns,
            c
        ];
        await this.persist();
        for (const role of changing){
            const v = passwords[role];
            if (typeof v === "string" && v !== "") await this.secrets.set(secretKey(c.id, role), v);
        }
        return c;
    }
    async patchNow(id, patch) {
        const c = this.get(id);
        if (!c) throw new InputError("这个连接已经不在了");
        const next = {
            ...c,
            ...patch.mode ? {
                mode: modeOf(patch.mode)
            } : {},
            ...typeof patch.disabled === "boolean" ? {
                disabled: patch.disabled
            } : {},
            updatedAt: Date.now()
        };
        this.conns = this.conns.map((x)=>x.id === id ? next : x);
        await this.persist();
        return next;
    }
    async removeNow(id) {
        const c = this.get(id);
        if (!c) return;
        const users = this.conns.filter((x)=>x.kind !== "server" && x.via === id);
        if (users.length) throw new InputError(`${users.map((u)=>u.name).join("、")} 经过这台服务器，先改掉它们`);
        this.conns = this.conns.filter((x)=>x.id !== id);
        await this.secrets.set(secretKey(id, "read"), null);
        await this.secrets.set(secretKey(id, "op"), null);
        await this.persist();
    }
    async password(id, role) {
        return await this.secrets.get(secretKey(id, role)) ?? "";
    }
    async stored() {
        const out = {};
        for (const k of (await this.secrets.keys())){
            const m = /^pw\.(c[0-9a-f]{12})\.(read|op)$/.exec(k);
            if (m) (out[m[1]] ??= []).push(m[2]);
        }
        return out;
    }
}
