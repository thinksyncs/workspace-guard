import { parseTree, type ParseError, type Node } from "jsonc-parser";
import type { Finding, Profile, Severity } from "./workspaceScan";
import { isAllowed, type Policy } from "./scanPolicy";

const risky = /\b(curl|wget|invoke-webrequest|bash|sh|cmd|pwsh|powershell|python\d*|node|npx|docker|ssh|scp|base64)\b|-(?:enc|encodedcommand)\b|\$\{(?:env|input|workspaceFolder|command)[:}]|https?:\/\/|\\\\|^\.\.?[/\\]/i;
const executable = /(?:interpreter|executable|runtime|command|path|pythonPath|typescript\.tsdk|go\.alternateTools|terminal\.(?:integrated\.(?:profiles|defaultProfile|automationProfile)|external))/i;
const preview = /(?:preview|notebook|webview|liveServer|remote\.|forwardPorts|git\.|terminal\.|extensions\.)/i;
const visual = /(?:theme|formatter|^editor\.)/i;
const nameFor = (file: string) => file.endsWith(".code-workspace") ? "workspace" : file.split("/").pop()!.split(".")[0];

function properties(node: Node): [string, Node][] {
  return node.type === "object" ? (node.children ?? []).map(p => [p.children![0].value, p.children![1]]) : [];
}
function strings(node: Node): string[] {
  if (node.type === "string") return [node.value];
  if (node.type === "array") return (node.children ?? []).flatMap(strings);
  if (node.type === "object") return properties(node).flatMap(([, child]) => strings(child));
  return [];
}

export function scanConfig(file: string, input: string, profile: Profile, policy: Policy): Finding[] {
  const text = input.replace(/^\uFEFF/, "");
  const starts = [0];
  for (let i = 0; i < text.length; i++) if (text[i] === "\n") starts.push(i + 1);
  const findings: Finding[] = [];
  function report(id: string, severity: Severity, at: number, jsonPath: string,
                  reason: string, suggestedAction: string, value?: string, command?: string) {
    let low = 0, high = starts.length;
    while (high > low + 1) {
      const mid = (low + high) >>> 1;
      if (starts[mid] <= at) low = mid; else high = mid;
    }
    // Report structure, never raw environment entries, command arguments or URLs.
    const item: Finding = {
      id, severity, category: id.split("-")[1].toLowerCase(), file, jsonPath,
      line: low + 1, column: at - starts[low] + 1,
      reason, evidence: jsonPath + " (" + reason + ")", message: reason, suggestedAction,
      confidence: severity === "medium" ? "medium" : "high"
    };
    if (!isAllowed(policy, item, value, command)) findings.push(item);
  }
  const invalid = (at: number, why: string) => report("WG-PARSE-001", "high", at, "$", why,
    "Correct the configuration and scan it again before trusting this workspace.");
  const errors: ParseError[] = [];
  let root: Node | undefined;
  try {
    root = parseTree(text, errors, { allowTrailingComma: true });
  } catch {
    invalid(0, "Configuration exceeds the parser depth limit.");
    return findings;
  }
  if (errors.length || !root || root.type !== "object") {
    invalid(errors[0]?.offset ?? 0, "Expected a valid JSONC object.");
    return findings;
  }
  let budget = 50000;
  function visit(node: Node, area: string, path: string, depth: number) {
    if (depth > 64 || --budget < 0 || findings.length > 2048) throw new RangeError();
    if (node.type === "array") {
      node.children?.forEach((child, i) => visit(child, area, path + "[" + i + "]", depth + 1));
      return;
    }
    const pairs = properties(node);
    const keys = new Set<string>();
    const args = pairs.find(([key]) => key === "args")?.[1];
    const shell = pairs.some(([key, child]) => key === "type" && child.value === "shell");
    for (const [key, child] of pairs) {
      const at = child.parent!.offset;
      if (keys.has(key)) invalid(at, "Duplicate configuration key.");
      keys.add(key);
      const location = path + (/^[\w.-]+$/.test(key) ? "." + key : "[" + JSON.stringify(key) + "]");
      const value = child.type === "string" ? String(child.value) : undefined;
      const signal = () => strings(child).some(part => risky.test(part));
      const emit = (id: string, level: Severity, reason: string, action: string, command?: string) =>
        report(id, level, at, location, reason, action, value, command);
      if (area === "settings") {
        if (executable.test(key)) {
          emit("WG-SET-001", "high", "Workspace overrides an executable or path.",
            "Check the tool source and move personal paths to user settings.");
        } else if (preview.test(key) || signal()) {
          emit("WG-SET-002", "medium", "Workspace changes preview, connection or tooling behavior.",
            "Check destinations and preview settings before enabling this feature.");
        } else if (profile === "paranoid" || visual.test(key)) {
          emit("WG-SET-003", "info", "Workspace preference.", "Review whether this preference belongs in the project.");
        }
      } else if (area === "tasks" && key === "command") {
        const exact = value && (!args || (args.type === "array" && !args.children?.length)) ? value : undefined;
        if (shell || signal()) {
          emit("WG-TASK-001", "high", "Shell or external tool command.",
            "Review the command and arguments manually before running the task.", exact);
        } else {
          emit("WG-TASK-002", "medium", "Task starts a process.", "Verify the executable and its source.", exact);
        }
      } else if (area === "tasks" && key === "type" && shell && !pairs.some(([name]) => name === "command")) {
        emit("WG-TASK-003", "high", "Shell task delegates execution.", "Review the task provider and platform overrides.");
      } else if (area === "tasks" && (key === "dependsOn" || (key === "runOn" && value === "folderOpen"))) {
        emit("WG-TASK-004", "high", "Chained or automatic task.", "Inspect every linked task and disable automatic execution.");
      } else if (area === "launch" && /^(preLaunchTask|postDebugTask|runtimeExecutable|program|debugServer|pipeTransport)$/.test(key)) {
        emit("WG-LAUNCH-001", "high", "Debugger can start or delegate to another program.",
          "Verify the target, linked tasks and debug adapter.");
      } else if (area === "mcp" && /^(command|url)$/.test(key)) {
        emit("WG-MCP-001", "high", "MCP server command or endpoint.",
          "Confirm who operates the server and what it can access.");
      } else if (["tasks", "mcp", "launch"].includes(area) && /^(envFile|env|headers|args|runtimeArgs|cwd|shell|executable)$/.test(key)) {
        if (key !== "args" || signal() || profile === "paranoid") {
          emit("WG-EXEC-001", key === "cwd" && !signal() ? "medium" : "high",
            "Launch inputs, environment or working directory can change execution.",
            "Review the source of these inputs without sharing their values.");
        }
      }
      let next = area;
      if (area === "workspace" && depth === 0) {
        if (!["settings", "tasks", "launch", "mcp"].includes(key)) continue;
        next = key;
      } else if (area === "settings" && key === "mcp") {
        next = "mcp";
      } else if (["env", "headers"].includes(key)) {
        continue;
      }
      if (child.type === "object" || child.type === "array") visit(child, next, location, depth + 1);
    }
  }
  try {
    visit(root, nameFor(file), "$", 0);
  } catch (err) {
    if (!(err instanceof RangeError)) throw err;
    invalid(0, "Configuration exceeds the scan complexity limit.");
  }
  return findings;
}
