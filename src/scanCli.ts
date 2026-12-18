#!/usr/bin/env node
import { promises as fs } from "node:fs";
import { emptyPolicy, loadPolicy, PolicyError } from "./core/scanPolicy";
import { levels, meetsThreshold, profiles, scanWorkspace, type Profile } from "./core/workspaceScan";
import { toSarif, toText } from "./core/formatScan";

const usage = [
  "workspace-guard scan <folder> [--format text|json|sarif] [--profile minimal|balanced|paranoid]",
  "  [--fail-on high|medium|info|none] [--policy path] [--ignore glob] [--output new-file] [--offline] [--no-color]",
  "workspace-guard explain <report.json>",
  "workspace-guard policy init|validate [file]"
].join("\n");

export async function runScanCli(args: string[], print = console.log, error = console.error): Promise<number> {
  try {
    const [cmd, ...rest] = args;
    if (args.includes("--help") || args.includes("-h")) { print(usage); return 0; }
    if (cmd === "policy") {
      const [action, file = "workspace-guard.policy.json"] = rest;
      if (rest.length > 2 || !["init", "validate"].includes(action)) throw new Error(usage);
      if (action === "init") {
        await fs.writeFile(file, JSON.stringify(emptyPolicy, null, 2) + "\n", { flag: "wx", mode: 0o600 });
      } else {
        await loadPolicy(file);
      }
      print(action === "init" ? "Policy created." : "Policy valid.");
      return 0;
    }
    if (cmd === "explain" && rest.length === 1) {
      const report = JSON.parse(await fs.readFile(rest[0], "utf8"));
      if (report?.tool !== "workspace-guard" || !Array.isArray(report.findings)) throw new Error("Invalid report.");
      print(toText(report));
      return 0;
    }
    if (cmd !== "scan") throw new Error(usage);
    const opts = new Map<string, string>();
    const ignore: string[] = [];
    let folder: string | undefined;
    for (let i = 0; i < rest.length; i++) {
      const key = rest[i];
      if (key === "--offline" || key === "--no-color") continue;
      if (!key.startsWith("-") && !folder) { folder = key; continue; }
      if (!["--format", "--profile", "--output", "--fail-on", "--policy", "--ignore"].includes(key) ||
          !rest[i + 1] || rest[i + 1].startsWith("--") || opts.has(key)) throw new Error(usage);
      if (key === "--ignore") ignore.push(rest[++i]);
      else opts.set(key, rest[++i]);
    }
    const format = opts.get("--format") ?? "text";
    const profile = (opts.get("--profile") ?? "balanced") as Profile;
    const threshold = (opts.get("--fail-on") ?? "high") as keyof typeof levels;
    if (!folder || !["text", "json", "sarif"].includes(format) ||
        !profiles.includes(profile) || !Object.hasOwn(levels, threshold)) throw new Error(usage);
    const policy = opts.get("--policy");
    const report = await scanWorkspace(folder, { profile, ignore, policy: policy ? await loadPolicy(policy) : undefined });
    const output = format === "text" ? toText(report) : JSON.stringify(format === "json" ? report : toSarif(report), null, 2);
    const file = opts.get("--output");
    if (file) await fs.writeFile(file, output + "\n", { flag: "wx", mode: 0o600 });
    else print(output);
    return meetsThreshold(report, threshold) ? 1 : 0;
  } catch (problem) {
    error(problem instanceof Error ? problem.message : "Scan failed.");
    return problem instanceof PolicyError ? 3 : 2;
  }
}

if (require.main === module) {
  void runScanCli(process.argv.slice(2)).then(code => { process.exitCode = code; });
}
