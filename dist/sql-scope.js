import { dashComment, hasExecutableComment, scanQuoted, skipBlock, skipLine } from "./sql.js";
const WORD = /[A-Za-z0-9_$\u0080-\uffff]/;
const PLAIN_NUMBER = /^(?:\d+|\d+e\d+|0x[0-9a-f]+|0b[01]+)$/i;
function lex(s) {
    const out = [];
    for(let i = 0; i < s.length;){
        const c = s[i];
        if (c === "'" || c === '"') {
            const j = scanQuoted(s, i);
            out.push({
                t: "lit",
                start: i,
                end: j
            });
            i = j;
        } else if (c === "`") {
            const j = scanQuoted(s, i);
            out.push({
                t: "id",
                v: s.slice(i + 1, Math.max(j - 1, i + 1)).replaceAll("``", "`"),
                quoted: true,
                start: i,
                end: j
            });
            i = j;
        } else if (c === "-" && dashComment(s, i)) i = skipLine(s, i);
        else if (c === "#") i = skipLine(s, i);
        else if (c === "/" && s.startsWith("/*", i)) i = skipBlock(s, i);
        else if (c === "@") {
            let j = i + 1;
            if (s[j] === "@") j++;
            const q = s[j];
            if (q === "'" || q === '"' || q === "`") j = scanQuoted(s, j);
            else while(j < s.length && (WORD.test(s[j]) || s[j] === "."))j++;
            out.push({
                t: "lit",
                start: i,
                end: j
            });
            i = j;
        } else if (WORD.test(c)) {
            let j = i + 1;
            while(j < s.length && WORD.test(s[j]))j++;
            const run = s.slice(i, j);
            const dot = out.at(-1);
            const before = out.at(-2);
            const afterIdentDot = dot?.t === "p" && dot.v === "." && dot.end === i && before?.t === "id" && before.end === dot.start;
            if (afterIdentDot || !/^\d/.test(run)) out.push({
                t: "id",
                v: run,
                quoted: false,
                start: i,
                end: j
            });
            else if (PLAIN_NUMBER.test(run)) out.push({
                t: "lit",
                start: i,
                end: j
            });
            else return {
                ambiguous: run
            };
            i = j;
        } else if (/\s/.test(c)) i++;
        else {
            out.push({
                t: "p",
                v: c,
                start: i,
                end: i + 1
            });
            i++;
        }
    }
    return out;
}
const frame = (query, from = false)=>({
        query,
        from,
        expect: from,
        after: false,
        hint: false
    });
const ENDS_FROM = new Set([
    "where",
    "group",
    "having",
    "order",
    "limit",
    "union",
    "procedure",
    "set",
    "values"
]);
const HINT_WORDS = new Set([
    "index",
    "key",
    "for",
    "join",
    "order",
    "group",
    "by"
]);
const systemDb = (db)=>db.toLowerCase() === "information_schema" || db === "performance_schema" || db === "sys";
export function crossDatabaseProblem(stmt, bound) {
    if (!bound) return undefined;
    if (hasExecutableComment(stmt)) return "executable comments (/*! ... */) are not allowed on a connection bound to one database";
    const toks = lex(stmt);
    if (!Array.isArray(toks)) return `"${toks.ambiguous}" starts with a digit: on a connection bound to one database, put a space after numbers and quote such names with backticks`;
    const allowed = (db)=>db === bound || systemDb(db);
    const refuse = (db)=>`this connection is bound to database "${bound}"; "${db}." is not allowed (system schemas information_schema, performance_schema and sys are fine)`;
    const kw = (t)=>t?.t === "id" && !t.quoted ? t.v.toLowerCase() : undefined;
    const isP = (t, v)=>t?.t === "p" && t.v === v;
    const chain = (i, star)=>{
        const parts = [
            toks[i].v
        ];
        let j = i + 1;
        for(;;){
            const n = toks[j + 1];
            if (!isP(toks[j], ".")) break;
            if (n?.t === "id") parts.push(n.v);
            else if (star && isP(n, "*")) parts.push("*");
            else break;
            j += 2;
        }
        return {
            parts,
            next: j
        };
    };
    const head = kw(toks[0]);
    if (head === "show") {
        const why = showProblem(toks, kw, isP, chain, allowed);
        if (why !== undefined) return refuse(why);
    }
    const declared = new Set();
    const declare = (name)=>declared.add(name.toLowerCase());
    const pending = [];
    const stack = [
        frame(true)
    ];
    for(let i = 0; i < toks.length;){
        const t = toks[i];
        const f = stack.at(-1);
        if (t.t === "lit") {
            i++;
            continue;
        }
        if (t.t === "p") {
            if (t.v === "(") {
                if (f.hint) {
                    f.hint = false;
                    stack.push(frame(false));
                } else if (f.expect) {
                    f.expect = false;
                    f.after = true;
                    stack.push(frame(true, true));
                } else stack.push(frame(false));
            } else if (t.v === ")") {
                if (stack.length > 1) stack.pop();
            } else if (t.v === "," && f.from) {
                f.expect = true;
                f.after = false;
                f.hint = false;
            } else if (t.v === "{" && f.expect && kw(toks[i + 1]) === "oj") i++;
            i++;
            continue;
        }
        const k = kw(t);
        if (f.hint) {
            if (k !== undefined && HINT_WORDS.has(k)) {
                i++;
                continue;
            }
            f.hint = false;
        }
        if (k !== undefined) {
            let handled = true;
            if (k === "select") Object.assign(f, {
                query: true,
                from: false,
                expect: false,
                after: false
            });
            else if (k === "from") {
                if (f.query) Object.assign(f, {
                    from: true,
                    expect: true,
                    after: false
                });
            } else if (k === "join" || k === "straight_join" && f.from) Object.assign(f, {
                from: true,
                expect: true,
                after: false
            });
            else if (k === "table") Object.assign(f, {
                expect: true,
                after: false
            });
            else if (k === "update" || k === "delete") Object.assign(f, {
                query: true,
                from: true,
                expect: true,
                after: false
            });
            else if (k === "into") Object.assign(f, {
                from: false,
                expect: true,
                after: false
            });
            else if ((k === "insert" || k === "replace") && !isP(toks[i + 1], "(")) Object.assign(f, {
                query: true,
                from: false,
                expect: true,
                after: false
            });
            else if (ENDS_FROM.has(k)) Object.assign(f, {
                from: false,
                expect: false,
                after: false
            });
            else if (k === "on" || k === "using") Object.assign(f, {
                expect: false,
                after: false
            });
            else if ((k === "desc" || k === "describe" || k === "explain") && i === 0) f.expect = true;
            else if (k === "lateral" && f.expect) {} else if (k === "as" && f.after) {
                const alias = toks[i + 1];
                if (alias?.t === "id") {
                    declare(alias.v);
                    i++;
                }
            } else if (k === "partition" && f.after) {} else if ((k === "use" || k === "ignore" || k === "force") && f.after) f.hint = true;
            else if (k === "for" && kw(toks[i + 1]) === "system_time") i++;
            else handled = false;
            if (handled) {
                i++;
                continue;
            }
        }
        if (f.expect) {
            const c = chain(i, false);
            const db = c.parts.length > 1 ? c.parts[0] : undefined;
            if (db !== undefined && !allowed(db)) return refuse(db);
            declare(c.parts.at(-1));
            f.expect = false;
            f.after = true;
            i = c.next;
            continue;
        }
        const c = chain(i, true);
        if (c.parts.length === 1) {
            if (f.after) declare(t.v);
            i++;
            continue;
        }
        f.after = false;
        const first = c.parts[0];
        if (!allowed(first)) {
            if (c.parts.length > 2 || isP(toks[c.next], "(")) return refuse(first);
            pending.push(first);
        }
        i = c.next;
    }
    const stray = pending.find((name)=>!declared.has(name.toLowerCase()));
    return stray === undefined ? undefined : refuse(stray);
}
function showProblem(toks, kw, isP, chain, allowed) {
    let depth = 0;
    let tableFirst = false;
    let seen = 0;
    for(let i = 1; i < toks.length; i++){
        const t = toks[i];
        if (isP(t, "(")) depth++;
        else if (isP(t, ")")) depth--;
        if (depth > 0) continue;
        const k = kw(t);
        if (k === "where" || k === "like") break;
        if (k === "columns" || k === "fields" || k === "index" || k === "indexes" || k === "keys") tableFirst = true;
        const next = toks[i + 1];
        if ((k === "database" || k === "schema") && kw(toks[i - 1]) === "create") {
            let j = i + 1;
            while([
                "if",
                "not",
                "exists"
            ].includes(kw(toks[j]) ?? ""))j++;
            const name = toks[j];
            if (name?.t === "id" && !allowed(name.v)) return name.v;
        }
        if ((k === "from" || k === "in") && next?.t === "id") {
            const c = chain(i + 1, false);
            const first = c.parts[0];
            const isTable = tableFirst && seen === 0;
            if ((!isTable || c.parts.length > 1) && !allowed(first)) return first;
            seen++;
            i = c.next - 1;
        }
    }
    return undefined;
}
