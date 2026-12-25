import fs from "node:fs";
import path from "node:path";
const KEEP_DAYS = 30;
const KEEP_OUTPUT = 16 * 1024;
const DAY = /^\d{4}-\d{2}-\d{2}$/;
export const LIST_LIMIT = 2000;
const rec = (v)=>typeof v === "object" && v !== null && !Array.isArray(v) ? v : undefined;
const text = (v, max)=>typeof v === "string" ? v.slice(0, max) : undefined;
const num = (v)=>typeof v === "number" && Number.isFinite(v) ? v : 0;
export function readEntry(v) {
    const r = rec(v);
    if (!r || typeof r.id !== "string" || !/^[a-z0-9]{1,32}$/i.test(r.id)) return undefined;
    if (typeof r.at !== "number" || !Number.isFinite(r.at) || typeof r.tool !== "string") return undefined;
    const opt = (k, max)=>{
        const s = text(r[k], max);
        return s ? {
            [k]: s
        } : {};
    };
    return {
        id: r.id,
        at: r.at,
        tool: r.tool.slice(0, 64),
        ...opt("conn", 64),
        ...opt("connName", 64),
        ...opt("session", 200),
        ...opt("project", 200),
        summary: text(r.summary, 400) ?? "",
        args: rec(r.args) ?? {},
        ok: r.ok === true,
        ...opt("error", 600),
        ms: num(r.ms),
        size: num(r.size),
        truncated: r.truncated === true,
        output: typeof r.output === "string" ? r.output : "",
        ...r.pending === true ? {
            pending: true
        } : {}
    };
}
const dayOf = (t)=>{
    const d = new Date(t);
    const p = (n)=>String(n).padStart(2, "0");
    return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`;
};
export class Audit {
    dir;
    seq = Math.floor(Math.random() * 1000);
    constructor(dataDir){
        this.dir = path.join(dataDir, "log");
        fs.mkdirSync(this.dir, {
            recursive: true,
            mode: 0o700
        });
        try {
            fs.chmodSync(this.dir, 0o700);
            for (const f of fs.readdirSync(this.dir))if (f.endsWith(".jsonl")) fs.chmodSync(path.join(this.dir, f), 0o600);
        } catch  {}
        this.prune();
    }
    newId(at) {
        this.seq = (this.seq + 1) % 1000;
        return `${at.toString(36)}${this.seq.toString(36).padStart(2, "0")}`;
    }
    write(e) {
        const line = {
            ...e,
            output: e.output.length > KEEP_OUTPUT ? `${e.output.slice(0, KEEP_OUTPUT)}\n…（记录里只留前 16KB）` : e.output
        };
        try {
            fs.appendFileSync(path.join(this.dir, `${dayOf(e.at)}.jsonl`), `${JSON.stringify(line)}\n`, {
                mode: 0o600
            });
        } catch (err) {
            console.error(`[infra] 调用记录没写进去：${err instanceof Error ? err.message : String(err)}`);
        }
    }
    days() {
        try {
            return fs.readdirSync(this.dir).map((f)=>f.replace(/\.jsonl$/, "")).filter((d)=>DAY.test(d)).sort().reverse();
        } catch  {
            return [];
        }
    }
    read(day) {
        if (!DAY.test(day)) return [];
        let raw;
        try {
            raw = fs.readFileSync(path.join(this.dir, `${day}.jsonl`), "utf8");
        } catch  {
            return [];
        }
        const byId = new Map();
        for (const l of raw.split("\n")){
            if (!l) continue;
            let v;
            try {
                v = JSON.parse(l);
            } catch  {
                continue;
            }
            const e = readEntry(v);
            if (e) byId.set(e.id, e);
        }
        return [
            ...byId.values()
        ];
    }
    page(day, filter) {
        const all = this.read(day).filter((e)=>(!filter?.conn || e.conn === filter.conn) && (!filter?.failedOnly || !e.ok)).reverse();
        return {
            entries: all.slice(0, LIST_LIMIT).map(({ args: _a, output: _o, ...rest })=>rest),
            more: Math.max(0, all.length - LIST_LIMIT)
        };
    }
    list(day, filter) {
        return this.page(day, filter).entries;
    }
    detail(day, id) {
        return this.read(day).find((e)=>e.id === id);
    }
    clear() {
        for (const d of this.days())fs.rmSync(path.join(this.dir, `${d}.jsonl`), {
            force: true
        });
    }
    prune(now = Date.now()) {
        const cut = dayOf(now - KEEP_DAYS * 86400_000);
        for (const d of this.days())if (d < cut) fs.rmSync(path.join(this.dir, `${d}.jsonl`), {
            force: true
        });
    }
}
