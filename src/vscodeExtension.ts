import * as vscode from "vscode";
import path from "node:path";
import { promises as fs } from "node:fs";
import { scanWorkspace, meetsThreshold, supported, type Profile, type ScanResult, type levels } from "./core/workspaceScan";
import { loadPolicy } from "./core/scanPolicy";
import { reviewPrompt, toText } from "./core/formatScan";

const ns = "workspaceGuard";
const settings = () => vscode.workspace.getConfiguration(ns);
const severity = () => ({
  high: vscode.DiagnosticSeverity.Error,
  medium: vscode.DiagnosticSeverity.Warning,
  info: vscode.DiagnosticSeverity.Information
});

function locations() {
  const roots = new Map<string, string | undefined>();
  for (const folder of vscode.workspace.workspaceFolders ?? []) {
    if (folder.uri.scheme === "file") roots.set(folder.uri.fsPath, undefined);
  }
  const file = vscode.workspace.workspaceFile;
  if (file?.scheme === "file" && file.fsPath.endsWith(".code-workspace")) {
    const parent = path.dirname(file.fsPath);
    if (!roots.has(parent)) roots.set(parent, path.basename(file.fsPath));
  }
  return roots;
}
function target(uri?: vscode.Uri) {
  if (uri?.scheme !== "file") return;
  for (const [root, only] of locations()) {
    const name = path.relative(root, uri.fsPath).split(path.sep).join("/");
    if (supported.test(name) && (!only || only === name)) return { root, name };
  }
}

async function policyFile() {
  const file = settings().get<string>("policyPath", "");
  if (!vscode.workspace.isTrusted || !path.isAbsolute(file)) throw new Error("Choose an external policy path in trusted user settings.");
  const resolved = await fs.realpath(file);
  for (const [root] of locations()) {
    const rel = path.relative(await fs.realpath(root), resolved);
    if (!path.isAbsolute(rel) && rel !== ".." && !rel.startsWith(".." + path.sep)) {
      throw new Error("Keep the selected policy outside the workspace.");
    }
  }
  return resolved;
}

export async function activate(context: vscode.ExtensionContext) {
  const problems = vscode.languages.createDiagnosticCollection(ns);
  const output = vscode.window.createOutputChannel("Workspace Guard");
  context.subscriptions.push(problems, output);
  let generation = 0;
  let reports: ScanResult[] = [];
  const clear = () => { problems.clear(); reports = []; output.clear(); };
  async function scan(current?: { root: string; name: string }) {
    const version = ++generation;
    const cfg = settings();
    if (!cfg.get("enable", true)) { clear(); return; }
    const trusted = vscode.workspace.isTrusted;
    const next: ScanResult[] = [];
    try {
      const policy = trusted && cfg.get("usePolicy", false) ? await loadPolicy(await policyFile()) : undefined;
      const roots = current ? new Map([[current.root, current.name]]) : locations();
      for (const [root, only] of roots) {
        next.push(await scanWorkspace(root, {
          only, policy, profile: cfg.get<Profile>("profile", "balanced"),
          include: trusted && !current ? cfg.get<string[]>("includeGlobs", []) : [],
          ignore: trusted && !current ? cfg.get<string[]>("excludeGlobs", []) : []
        }));
        if (version !== generation) return;
      }
      if (version !== generation) return;
      clear();
      reports = next;
      for (const report of reports) {
        output.appendLine(path.basename(report.workspaceRoot));
        output.appendLine(toText(report));
        const byFile = new Map<string, vscode.Diagnostic[]>();
        for (const item of report.findings) {
          const line = item.line - 1, col = item.column - 1;
          const diagnostic = new vscode.Diagnostic(new vscode.Range(line, col, line, col + 1),
            item.message + " " + item.suggestedAction, severity()[item.severity]);
          diagnostic.code = item.id;
          diagnostic.source = "Workspace Guard";
          const list = byFile.get(item.file) ?? [];
          list.push(diagnostic);
          byFile.set(item.file, list);
        }
        for (const [name, list] of byFile) {
          problems.set(vscode.Uri.file(path.join(report.workspaceRoot, name)), list);
        }
      }
      if (cfg.get("showNotifications", false) &&
        reports.some(r => meetsThreshold(r, cfg.get<keyof typeof levels>("failOn", "high")))) {
        void vscode.window.showWarningMessage("Workspace Guard found settings to review. See Problems.");
      }
    } catch (err) {
      if (version !== generation) return;
      clear();
      output.appendLine("Scan incomplete. " + (err instanceof Error ? err.message : "Cannot read configuration."));
      void vscode.window.showWarningMessage("Workspace Guard scan incomplete. See the output channel.");
    }
  }
  function auto() {
    if (settings().get("autoScan", true)) return scan();
    generation++;
    clear();
  }
  function register(id: string, fn: () => unknown) {
    context.subscriptions.push(vscode.commands.registerCommand(ns + "." + id, fn));
  }
  register("scanWorkspace", () => scan());
  register("scanCurrentFile", () => {
    const current = target(vscode.window.activeTextEditor?.document.uri);
    if (current) return scan(current);
    return vscode.window.showInformationMessage("Open a supported configuration file in this workspace.");
  });
  register("showFindings", () => output.show(true));
  register("exportFindingsJson", async () => {
    if (!reports.length) return vscode.window.showInformationMessage("Scan a workspace first.");
    const doc = await vscode.workspace.openTextDocument({
      content: JSON.stringify(reports.length === 1 ? reports[0] : reports, null, 2), language: "json"
    });
    return vscode.window.showTextDocument(doc, { preview: false });
  });
  register("copyPromptForCopilot", async () => {
    if (!reports.length) return vscode.window.showInformationMessage("Scan a workspace first.");
    await vscode.env.clipboard.writeText(reviewPrompt(reports));
    return vscode.window.showInformationMessage("Review prompt copied. Check file names before sharing.");
  });
  register("openPolicy", async () => {
    try {
      return await vscode.window.showTextDocument(vscode.Uri.file(await policyFile()));
    } catch {
      return vscode.window.showWarningMessage("Use a trusted workspace and configure an existing external policy file.");
    }
  });
  register("toggleAutoScan", async () => {
    const cfg = settings();
    await cfg.update("autoScan", !cfg.get("autoScan", true), vscode.ConfigurationTarget.Global);
  });
  context.subscriptions.push(
    vscode.workspace.onDidSaveTextDocument(doc => { if (target(doc.uri) && settings().get("autoScan", true)) return scan(); }),
    vscode.workspace.onDidChangeWorkspaceFolders(auto),
    vscode.workspace.onDidGrantWorkspaceTrust(auto),
    vscode.workspace.onDidChangeConfiguration(e => { if (e.affectsConfiguration(ns)) return auto(); }),
    new vscode.Disposable(() => { generation++; })
  );
  await auto();
}
