import fs from "node:fs";
import path from "node:path";
const KEEP_DAYS = 30;
const KEEP_OUTPUT = 16 * 1024;
const DAY = /^\d{4}-\d{2}-\d{2}$/;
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
        } catch  {}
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
        try {
            return fs.readFileSync(path.join(this.dir, `${day}.jsonl`), "utf8").split("\n").flatMap((l)=>{
                try {
                    const v = JSON.parse(l);
                    return v && typeof v.id === "string" ? [
                        v
                    ] : [];
                } catch  {
                    return [];
                }
            });
        } catch  {
            return [];
        }
    }
    list(day, filter) {
        return this.read(day).filter((e)=>(!filter?.conn || e.conn === filter.conn) && (!filter?.failedOnly || !e.ok)).reverse().slice(0, 2000).map(({ args: _a, output: _o, ...rest })=>rest);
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
