#!/usr/bin/env node
/**
 * 零依赖构建脚本：用 Node 25 原生 stripTypeScriptTypes 把 src/*.ts 和 ui/*.ts 编成干净 ESM 产物落入 dist/，
 * 并复制 HTML/CSS 静态资源。产物提交进仓库供 Deskmate 直接热安装（docs/rules/16-plugins.md）。
 * 清单里给 agent 的 tools 和它们的命令超时从 src/tools.ts 生成，不手抄（插件接口 3.0，adr-034 §2.2）。
 */
import fs from "node:fs";
import path from "node:path";
import { stripTypeScriptTypes } from "node:module";
import { fileURLToPath } from "node:url";
import { manifestTools, TOOL_TIMEOUTS } from "../src/tools.ts";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const DIST = path.join(ROOT, "dist");
const DIST_UI = path.join(DIST, "ui");

fs.rmSync(DIST, { recursive: true, force: true });
fs.mkdirSync(DIST_UI, { recursive: true });

function compileTs(srcPath, outPath) {
  const code = fs.readFileSync(srcPath, "utf8");
  const stripped = stripTypeScriptTypes(code, { mode: "transform" })
    // 把相对引用里的 .ts 后缀改写成 .js，让浏览器与沙箱宿主页面直接加载 ESM
    .replace(/(from\s+["']\.[^"']+)\.ts(["'])/g, "$1.js$2")
    .replace(/(import\s+["']\.[^"']+)\.ts(["'])/g, "$1.js$2");
  fs.writeFileSync(outPath, stripped);
}

for (const file of fs.readdirSync(path.join(ROOT, "src"))) {
  if (!file.endsWith(".ts") || file.endsWith(".test.ts")) continue;
  compileTs(
    path.join(ROOT, "src", file),
    path.join(DIST, file.replace(/\.ts$/, ".js")),
  );
}

for (const file of fs.readdirSync(path.join(ROOT, "ui"))) {
  const srcPath = path.join(ROOT, "ui", file);
  if (file.endsWith(".ts") && !file.endsWith(".test.ts")) {
    compileTs(srcPath, path.join(DIST_UI, file.replace(/\.ts$/, ".js")));
  } else if (file.endsWith(".html") || file.endsWith(".css")) {
    fs.copyFileSync(srcPath, path.join(DIST_UI, file));
  }
}

// 清单：tools 整段换成源码里的；commands 里工具的超时换成 TOOL_TIMEOUTS（宿主默认 60 秒够的不写），别的命令（页面调的）手写的留着
const MANIFEST = path.join(ROOT, "deskmate-plugin.json");
const manifest = JSON.parse(fs.readFileSync(MANIFEST, "utf8"));
const tools = manifestTools();
const names = new Set(tools.map((t) => t.name));
const others = Object.entries(manifest.commands ?? {}).filter(([name]) => !names.has(name));
const next = {};
for (const [k, v] of Object.entries(manifest)) {
  if (k === "tools" || k === "commands") continue;
  if (k === "contributes") {
    next.tools = tools;
    next.on = manifest.on;
    next.commands = { ...Object.fromEntries(others), ...Object.fromEntries(Object.entries(TOOL_TIMEOUTS).map(([n, timeout]) => [n, { timeout }])) };
  }
  if (k !== "on") next[k] = v;
}
fs.writeFileSync(MANIFEST, `${JSON.stringify(next, null, 2)}\n`);

console.log("Built deskmate-plugin-infra into dist/");
