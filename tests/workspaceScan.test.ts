import { mkdtemp, mkdir, readFile, realpath, rm, symlink, writeFile } from "node:fs/promises";
import path from "node:path";
import { tmpdir } from "node:os";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { scanWorkspace, parsePolicy, PolicyError, toSarif, reviewPrompt } from "../src";
import { runScanCli } from "../src/scanCli";

let root: string;
beforeEach(async () => {
  root = await realpath(await mkdtemp(path.join(tmpdir(), "workspace-scan-")));
  await mkdir(path.join(root, ".vscode"));
});
afterEach(async () => { await rm(root, { recursive: true, force: true }); });

const put = (name: string, text: string) => writeFile(path.join(root, name), text);
const command = async (...args: string[]) => {
  const print = vi.fn(), error = vi.fn();
  const code = await runScanCli(args, print, error);
  return { code, stdout: print.mock.calls[0]?.[0], stderr: error.mock.calls[0]?.[0] };
};
const tasks = ".vscode/tasks.json";
const settings = ".vscode/settings.json";
const example = '{"tasks":[{"type":"shell","command":"npm run build"}]}';

it("scans five JSONC targets without opening referenced files or copying private values", async () => {
  await put(settings, '{\n// comment\n"editor.tabSize":2, "liveServer.port":3000,\n}');
  await put(tasks, example);
  await put(".vscode/launch.json", '{"configurations":[{"preLaunchTask":"build","runtimeExecutable":"tool"}]}');
  await put(".vscode/mcp.json", '{"servers":{"sample":{"command":"local-tool","env":{"FAKE":"redact-this-value"}}}}');
  await put("team.code-workspace", '{"folders":[{"path":".."}],"settings":{"python.defaultInterpreterPath":"bin/tool"}}');
  await put("ignored.json", "{");
  const result = await scanWorkspace(root);
  expect(result.scannedFiles).toHaveLength(5);
  expect(result.summary).toEqual({ high: 6, medium: 1, info: 1 });
  expect(result.findings).toContainEqual(expect.objectContaining({
    file: settings, jsonPath: "$.editor.tabSize", line: 3, column: 1, severity: "info"
  }));
  expect(result.findings.every(f => f.id && f.evidence && f.file && f.reason && f.jsonPath)).toBe(true);
  expect(JSON.stringify(result)).not.toContain("redact-this-value");
  expect(reviewPrompt([result])).not.toContain(root);
  expect((await scanWorkspace(root, { profile: "minimal" })).summary).toEqual({ high: 6, medium: 0, info: 0 });
  expect((await scanWorkspace(root, { ignore: [".vscode/**"] })).scannedFiles).toEqual(["team.code-workspace"]);
  expect((await scanWorkspace(root, { only: tasks })).findings).toHaveLength(1);
});

it("keeps safe, suspicious and invalid input distinguishable", async () => {
  await put(settings, '{"files.trimTrailingWhitespace":true}');
  expect((await scanWorkspace(root)).findings).toEqual([]);
  expect((await scanWorkspace(root, { profile: "paranoid" })).summary.info).toBe(1);
  await put(tasks, '{"tasks":[{"command":"tool","dependsOn":["prepare"],"options":{"env":{"A":"opaque"}}}]}');
  expect((await scanWorkspace(root)).summary).toEqual({ high: 2, medium: 1, info: 0 });
  for (const data of ["{", "[]", '{"tasks":[], "tasks":[]}']) {
    await put(tasks, data);
    expect((await scanWorkspace(root)).findings[0]).toMatchObject({ id: "WG-PARSE-001", file: tasks, severity: "high" });
  }
});

it("checks the original metadata rules offline and reports SARIF locations", async () => {
  await mkdir(path.join(root, ".github", "workflows"), { recursive: true });
  await put(".github/workflows/ci.yml", "on: push\npermissions: write-all\njobs: {}\n");
  await put("team work.code-workspace", '{"tasks":{"tasks":[{"type":"shell","command":"npm run build"}]}}');
  const report = await scanWorkspace(root);
  expect(report.findings.some(f => f.file.endsWith("ci.yml"))).toBe(true);
  const sarif = toSarif(report);
  expect(sarif.version).toBe("2.1.0");
  const run = sarif.runs[0];
  expect(run.results.length).toBe(report.findings.length);
  for (const result of run.results) {
    expect(run.tool.driver.rules.some(r => r.id === result.ruleId)).toBe(true);
    expect(result.locations[0].physicalLocation.region.startLine).toBeGreaterThan(0);
  }
  expect(JSON.stringify(run)).toContain("team%20work.code-workspace");
});

it("only applies exact explicit exceptions, with no project-controlled defaults", async () => {
  await put(tasks, example);
  const entry = { id: "WG-TASK-001", file: tasks, jsonPath: "$.tasks[0].command", match: "npm run build" };
  const make = (key: string, val: unknown) => parsePolicy(JSON.stringify({ version: 1, [key]: val }));
  await put("workspace-guard.policy.json", JSON.stringify({ version: 1, allowedFindings: [entry] }));
  expect((await scanWorkspace(root)).summary.high).toBe(1);
  expect((await scanWorkspace(root, { policy: make("allowedFindings", [entry]) })).summary.high).toBe(0);
  for (const change of [{ id: "WG-TASK-002" }, { file: "other.json" }, { jsonPath: "$.other" }, { match: "npm" }]) {
    expect((await scanWorkspace(root, { policy: make("allowedFindings", [{ ...entry, ...change }]) })).summary.high).toBe(1);
  }
  const policy = make("allowedCommands", ["npm run build"]);
  expect((await scanWorkspace(root, { policy })).summary.high).toBe(0);
  await put(tasks, '{"tasks":[{"type":"shell","command":"npm run build","args":["--other"]}]}');
  expect((await scanWorkspace(root, { policy })).summary.high).toBe(1);
  for (const bad of ['{"version":2}', '{"version":1,"allowedCommands":["*"]}', '{"version":1,"other":true}',
    '{"version":1,"version":1}', '{"version":1,"allowedFindings":[{}]}', '{"version":1,"allowedCommands":null}']) {
    expect(() => parsePolicy(bad)).toThrow(PolicyError);
  }
});

it("checks command status, explain, policy errors and output collision protection", async () => {
  const file = path.join(root, "report.json"), policy = path.join(root, "rules.json");
  expect((await command("scan", root)).code).toBe(0);
  await put(tasks, example);
  expect((await command("scan", root, "--fail-on", "high")).code).toBe(1);
  expect((await command("scan", root, "--fail-on", "none", "--format", "json", "--output", file)).code).toBe(0);
  expect(JSON.parse(await readFile(file, "utf8"))).toEqual(await scanWorkspace(root));
  expect((await command("scan", root, "--output", file)).code).toBe(2);
  expect((await command("explain", file)).stdout).toContain("WG-TASK-001");
  expect(JSON.parse((await command("scan", root, "--format", "sarif")).stdout)).toEqual(toSarif(await scanWorkspace(root)));
  expect((await command("scan", root, "--profile", "other")).code).toBe(2);
  expect((await command("scan", root, "--policy", policy)).code).toBe(3);
  expect((await command("policy", "init", policy)).code).toBe(0);
  expect((await command("policy", "validate", policy)).code).toBe(0);
  await writeFile(policy, '{"version":1,"allowedCommands":["npm run build"]}');
  expect((await command("scan", root, "--offline", "--policy", policy)).code).toBe(0);
  await writeFile(policy, "bad");
  expect((await command("policy", "validate", policy)).code).toBe(3);
});

it("reports large files as incomplete", async () => {
  await put(tasks, " ".repeat(1024 * 1024 + 1));
  await expect(scanWorkspace(root)).rejects.toThrow(/limits/);
});

it.skipIf(process.platform === "win32")("does not follow linked files or config folders", async () => {
  await put("ignored.json", example);
  await symlink(path.join(root, "ignored.json"), path.join(root, tasks));
  await expect(scanWorkspace(root)).rejects.toThrow(/regular file/);
  await rm(path.join(root, tasks));
  await symlink(root, path.join(root, ".github"), "dir");
  await expect(scanWorkspace(root)).rejects.toThrow(/linked/);
});
