/**
 * docker inspect / compose config 的打码：三个出口（docker_inspect、server_query 的 docker inspect、compose config）一个口径，
 * 解析不了的时候也不把原文吐出去。
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { Audit } from "./audit.ts";
import { compactInspect, maskArgs, maskSecretsText, redactInspectText } from "./inspect.ts";
import type { Env } from "./kit.ts";
import { checkQuery } from "./query-rules.ts";
import { ConnStore } from "./store.ts";
import { allTools } from "./tools.ts";

const INSPECT = [
  {
    Name: "/web",
    Path: "/app/server",
    Args: ["--db-password=hunter2", "--port", "8080", "--api-token", "tok-123"],
    State: { Status: "running", Running: true, ExitCode: 0, OOMKilled: false, StartedAt: "2026-01-01T00:00:00Z", FinishedAt: "" },
    RestartCount: 2,
    HostConfig: { RestartPolicy: { Name: "always" } },
    Config: {
      Image: "app:1",
      Entrypoint: ["/app/server"],
      Cmd: ["--db-password=hunter2", "--port", "8080", "--api-token", "tok-123", "--dsn", "mysql://app:s3cretpw@db:3306/app"],
      Env: ["PATH=/usr/bin", "SECRET=abc-secret", "DSN=postgres://u:dsn-pw@h/db", "PLAIN_NAME=plain-value"],
      Labels: { "com.docker.compose.project": "shop" },
    },
    NetworkSettings: { Ports: {}, Networks: {} },
  },
];
const SECRETS = ["hunter2", "tok-123", "s3cretpw", "abc-secret", "dsn-pw", "plain-value"];
const clean = (text: string, what: string) => {
  for (const s of SECRETS) assert.ok(!text.includes(s), `${what} 里出现了 ${s}：\n${text}`);
};

test("docker_inspect：环境变量只留名字，命令行里像密码的参数和连接串打码", () => {
  const out = compactInspect(JSON.stringify(INSPECT));
  clean(out, "容器详情");
  assert.match(out, /name: web/);
  assert.match(out, /env \(names only\): PATH SECRET DSN PLAIN_NAME/);
  assert.match(out, /command: \/app\/server --db-password=\*\*\* --port 8080 --api-token \*\*\* --dsn mysql:\/\/app:\*\*\*@db:3306\/app/);
  assert.match(out, /restart: policy=always count=2/);
  // 没有环境变量、没有命令的容器
  assert.doesNotMatch(compactInspect(JSON.stringify([{ Name: "/x", Config: {}, State: {} }])), /env/);
});

test("docker_inspect 解析不了时不吐原文：前面有 sudo 的警告照样认；截断的、报错的只回那几行话", () => {
  const noisy = `sudo: unable to resolve host web01\n${JSON.stringify(INSPECT, null, 2)}`;
  const a = compactInspect(noisy);
  assert.match(a, /name: web/, "警告行后面的 JSON 照常解析");
  clean(a, "带警告行的输出");
  const cut = `${JSON.stringify(INSPECT, null, 2).slice(0, 900)}\n… [output cut at 512KB; narrow it down]`;
  assert.ok(cut.includes("hunter2"), "截断点在密码之后，原文里有密码");
  const b = compactInspect(cut);
  clean(b, "截断的输出");
  assert.match(b, /did not return JSON/);
  // 一整行的 JSON 被截断：这一行不能当成「报错的话」回出去
  const oneLine = `${JSON.stringify([{ Config: { Env: ["PLAIN_NAME=plain-value", "SECRET=abc-secret"] }, Name: "/web" }]).slice(0, 60)}`;
  assert.ok(oneLine.includes("plain-value"));
  clean(compactInspect(oneLine), "截断的单行 JSON");
  const c = compactInspect("Error: No such object: web\n[]");
  assert.match(c, /No such object: web/);
  const d = compactInspect('WARNING: something --password=hunter2 happened\n{"broken":');
  clean(d, "报错行");
});

test("server_query 的 docker inspect：JSON 照同一个口径收；带 --format 的、截断的按文本打码", () => {
  const out = redactInspectText(JSON.stringify(INSPECT, null, 2));
  clean(out, "inspect JSON");
  const back = JSON.parse(out);
  assert.deepEqual(back[0].Config.Env, ["PATH=***", "SECRET=***", "DSN=***", "PLAIN_NAME=***"]);
  assert.equal(back[0].Config.Image, "app:1");
  assert.equal(back[0].RestartCount, 2);
  clean(redactInspectText(`WARNING: x\n${JSON.stringify(INSPECT)}`), "带警告行的 inspect JSON");
  clean(redactInspectText(`${JSON.stringify(INSPECT, null, 2).slice(0, 900)}\n… [output cut]`), "截断的 inspect JSON");
  assert.equal(redactInspectText("12345\n"), "12345\n", "普通的 --format 输出不动");
  assert.equal(redactInspectText("[--db-password=hunter2 --port 8080]"), "[--db-password=*** --port 8080]");
});

test("compose config：插值后的密码、连接串打码，别的配置不动", () => {
  const yaml = ["services:", "  web:", "    image: nginx:1.27", "    environment:", "      DB_PASSWORD: hunter2", '      API_TOKEN: "tok-123"', "      PORT: \"8080\"", "      DATABASE_URL: mysql://app:s3cretpw@db:3306/app", "    command:", "      - --secret-key=abc-secret"].join("\n");
  const out = maskSecretsText(yaml);
  clean(out, "compose config");
  assert.match(out, /image: nginx:1\.27/);
  assert.match(out, /PORT: "8080"/);
  assert.match(out, /DB_PASSWORD: \*\*\*/);
  assert.match(out, /mysql:\/\/app:\*\*\*@db:3306\/app/);
  assert.deepEqual(maskArgs(["--password", "hunter2", "-p", "8080:80", "--name=web", "MYSQL_PWD=hunter2"]), ["--password", "***", "-p", "8080:80", "--name=web", "MYSQL_PWD=***"]);
});

test("server_query 的 docker inspect --format：打印 Env、整个 .Config、整个对象的模板不收；点名字段的照常", () => {
  const no = (argv: string[]) => assert.ok("error" in checkQuery(argv), `${argv.join(" ")} 应该拒绝`);
  const ok = (argv: string[]) => assert.ok("argv" in checkQuery(argv), `${argv.join(" ")} 应该放行`);
  no(["docker", "inspect", "-f", "{{.Config.Env}}", "web"]);
  no(["docker", "inspect", "--format", "{{range .Config.Env}}{{println .}}{{end}}", "web"]);
  no(["docker", "inspect", "--format={{json .Config.Env}}", "web"]);
  no(["docker", "inspect", "-f{{.Config.Env}}", "web"]);
  no(["docker", "inspect", "-f", "{{json .Config}}", "web"]);
  no(["docker", "inspect", "-f", "{{.Config}}", "web"]);
  no(["docker", "inspect", "-f", "{{json .}}", "web"]);
  no(["docker", "inspect", "-f", "{{.}}", "web"]);
  no(["docker", "container", "inspect", "-f", "{{index .Config \"Env\"}}", "web"]);
  ok(["docker", "inspect", "-f", "{{.State.Pid}}", "web"]);
  ok(["docker", "inspect", "--format", "{{.NetworkSettings.IPAddress}} {{.Config.Image}}", "web"]);
  ok(["docker", "inspect", "web"]);
});

test("三个出口接上了：docker_inspect、server_query 的 inspect 和 compose config 回给 AI 和记进记录的都没有密码", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "infra-inspect-"));
  const m = new Map<string, string>();
  const store = new ConnStore({ write: async () => {} }, { get: async (k) => m.get(k) ?? null, set: async (k, v) => void (v === null ? m.delete(k) : m.set(k, v)), keys: async () => [...m.keys()] });
  let reply = "";
  const env: Env = {
    store,
    audit: new Audit(dir),
    ssh: async () => ({ out: Buffer.from(reply), truncated: false, code: 0, sshError: "", timedOut: false, ms: 1 }),
    tunnel: () => {
      throw new Error("no tunnel");
    },
    tcp: async () => {
      throw new Error("no tcp");
    },
  };
  const web = await store.save({ kind: "server", name: "web", host: "10.0.0.5" });
  const origin = { origin: { project: "p", resources: [web.id] } };
  const run = async (name: string, args: Record<string, unknown>) => {
    const t = allTools(env).find((x) => x.name === name);
    assert.ok(t);
    return (await t.run(args, origin)).content.map((c) => c.text).join("");
  };
  reply = `sudo: unable to resolve host web01\n${JSON.stringify(INSPECT)}`;
  clean(await run("docker_inspect", { container: "web" }), "docker_inspect");
  reply = JSON.stringify(INSPECT, null, 2);
  const q = await run("server_query", { argv: ["docker", "inspect", "web"] });
  clean(q, "server_query docker inspect");
  assert.match(q, /"SECRET=\*\*\*"/);
  clean(await run("server_query", { argv: ["docker", "container", "inspect", "web"] }), "server_query docker container inspect");
  reply = "services:\n  web:\n    environment:\n      DB_PASSWORD: hunter2\n      DATABASE_URL: mysql://app:s3cretpw@db/app\n";
  clean(await run("server_query", { argv: ["docker", "compose", "-f", "/srv/app/compose.yml", "config"] }), "server_query compose config");
  // 别的命令的输出不动
  reply = "DB_PASSWORD=visible-on-purpose\n";
  assert.match(await run("server_query", { argv: ["cat", "/srv/app/.env"] }), /visible-on-purpose/);
  const log = fs.readdirSync(path.join(dir, "log")).map((f) => fs.readFileSync(path.join(dir, "log", f), "utf8")).join("");
  clean(log, "调用记录");
});
