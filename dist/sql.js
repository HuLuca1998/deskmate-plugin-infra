function scanQuoted(s, start) {
    const q = s[start];
    for(let i = start + 1; i < s.length; i++){
        const c = s[i];
        if (c === "\\" && q !== "`") i++;
        else if (c === q) {
            if (s[i + 1] === q) {
                i++;
                continue;
            }
            return i + 1;
        }
    }
    return s.length;
}
const skipLine = (s, i)=>{
    const j = s.indexOf("\n", i);
    return j < 0 ? s.length : j;
};
const skipBlock = (s, i)=>{
    const j = s.indexOf("*/", i + 2);
    return j < 0 ? s.length : j + 2;
};
const dashComment = (s, i)=>s.startsWith("--", i) && (i + 2 >= s.length || s.codePointAt(i + 2) <= 0x20);
export function hasExecutableComment(s) {
    for(let i = 0; i < s.length;){
        const c = s[i];
        if (c === "'" || c === '"' || c === "`") i = scanQuoted(s, i);
        else if (c === "-" && dashComment(s, i)) i = skipLine(s, i);
        else if (c === "#") i = skipLine(s, i);
        else if (s.startsWith("/*", i)) {
            if (s.startsWith("/*!", i) || /^\/\*M!/i.test(s.slice(i, i + 4))) return true;
            i = skipBlock(s, i);
        } else i++;
    }
    return false;
}
function parseDelimiter(s) {
    const m = /^delimiter[ \t]+([^\r\n]+)/i.exec(s);
    const d = m?.[1]?.trim();
    return m && d ? {
        delim: d,
        skip: m[0].length
    } : undefined;
}
export function splitSql(script) {
    const out = [];
    let buf = "";
    let delim = ";";
    const flush = ()=>{
        const t = buf.trim();
        if (t) out.push(t);
        buf = "";
    };
    for(let i = 0; i < script.length;){
        if (buf.trim() === "") {
            const d = parseDelimiter(script.slice(i));
            if (d) {
                delim = d.delim;
                buf = "";
                i += d.skip;
                continue;
            }
        }
        const c = script[i];
        if (c === "'" || c === '"' || c === "`") {
            const j = scanQuoted(script, i);
            buf += script.slice(i, j);
            i = j;
        } else if (c === "-" && dashComment(script, i)) i = skipLine(script, i);
        else if (c === "#") i = skipLine(script, i);
        else if (c === "/" && script.startsWith("/*", i)) {
            const j = skipBlock(script, i);
            buf += script.startsWith("/*!", i) ? script.slice(i, j) : " ";
            i = j;
        } else if (script.startsWith(delim, i)) {
            flush();
            i += delim.length;
        } else {
            buf += c;
            i++;
        }
    }
    flush();
    return out;
}
export function stripLiterals(s) {
    let b = "";
    for(let i = 0; i < s.length;){
        const c = s[i];
        if (c === "'" || c === '"') {
            b += " ";
            i = scanQuoted(s, i);
        } else if (c === "`") {
            const j = scanQuoted(s, i);
            b += s.slice(i + 1, Math.max(j - 1, i + 1)).replaceAll("``", "`");
            i = j;
        } else if (c === "-" && dashComment(s, i)) i = skipLine(s, i);
        else if (c === "#") i = skipLine(s, i);
        else if (c === "/" && s.startsWith("/*", i)) {
            b += " ";
            i = skipBlock(s, i);
        } else {
            b += c;
            i++;
        }
    }
    return b;
}
export function firstWord(stmt) {
    let s = stmt.replace(/^[\s(]+/, "");
    while(s.startsWith("/*")){
        const end = s.indexOf("*/");
        if (end < 0) return "";
        s = s.slice(end + 2).replace(/^[\s(]+/, "");
    }
    return (/^[^\s(;]+/.exec(s)?.[0] ?? "").toLowerCase();
}
const isIdent = (c)=>c !== undefined && /[A-Za-z0-9_$]/.test(c);
function hasWord(bare, word) {
    for(let i = 0;;){
        const j = bare.indexOf(word, i);
        if (j < 0) return false;
        if (!isIdent(bare[j - 1]) && !isIdent(bare[j + word.length])) return true;
        i = j + word.length;
    }
}
const READ_HEADS = new Set([
    "select",
    "show",
    "desc",
    "describe",
    "explain",
    "values",
    "table",
    "help"
]);
const WRITE_WORDS = [
    "insert",
    "update",
    "delete",
    "replace",
    "merge",
    "create",
    "drop",
    "alter",
    "truncate",
    "grant"
];
export function readOnlyProblem(stmt) {
    if (hasExecutableComment(stmt)) return "executable comments (/*! ... */) are not allowed in read-only queries: the server runs what is inside them";
    const head = firstWord(stmt);
    const bare = stripLiterals(stmt).toLowerCase();
    if (head === "with") {
        const w = WRITE_WORDS.find((k)=>hasWord(bare, k));
        if (w) return `WITH ... ${w.toUpperCase()} changes data`;
    } else if (!READ_HEADS.has(head)) {
        return `${head ? head.toUpperCase() : "this statement"} is not a read-only statement (allowed: SELECT, SHOW, DESC, EXPLAIN, VALUES, TABLE, WITH ... SELECT)`;
    }
    if (hasWord(bare, "into")) return "SELECT ... INTO is not allowed in read-only queries";
    if (/\bfor\s+(update|share)\b/.test(bare) || /\block\s+in\s+share\s+mode\b/.test(bare)) return "locking reads (FOR UPDATE / FOR SHARE) are not allowed in read-only queries";
    return undefined;
}
export function qualifiedDatabases(stmt) {
    const s = stripLiterals(stmt).replace(/\s*\.\s*/g, ".");
    const tokens = s.match(/[A-Za-z0-9_$-][A-Za-z0-9_$.-]*/g) ?? [];
    const out = [];
    const kw = new Set([
        "from",
        "join",
        "into",
        "update",
        "table"
    ]);
    for(let i = 0; i + 1 < tokens.length; i++){
        if (!kw.has(tokens[i].toLowerCase())) continue;
        const next = tokens[i + 1];
        const dot = next.indexOf(".");
        if (dot <= 0 || /^[0-9]/.test(next)) continue;
        out.push(next.slice(0, dot));
    }
    return out;
}
const SYSTEM_DBS = new Set([
    "information_schema",
    "performance_schema",
    "sys",
    "mysql"
]);
export function crossDatabaseProblem(stmt, bound) {
    if (!bound) return undefined;
    for (const db of qualifiedDatabases(stmt)){
        const low = db.toLowerCase();
        if (low !== bound.toLowerCase() && !SYSTEM_DBS.has(low)) return `this connection is bound to database "${bound}"; "${db}." is not allowed`;
    }
    return undefined;
}
export const quoteIdent = (name)=>`\`${name.replaceAll("`", "``")}\``;
export const quoteString = (s)=>`'${s.replaceAll("\\", "\\\\").replaceAll("'", "''").replaceAll("\0", "\\0")}'`;
