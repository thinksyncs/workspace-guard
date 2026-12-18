import { it, expect, vi } from "vitest";
import { mkdtemp, mkdir, realpath, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import type { ExtensionContext } from "vscode";
import { runScanCli } from "../src/scanCli";

const mock = vi.hoisted(() => {
  const commands = new Map<string, () => unknown>();
  const items = new Map<string, { code: string; range: { line: number } }[]>();
  const cfg = new Map<string, unknown>([["usePolicy", true], ["excludeGlobs", ["**/*"]]]);
  const file = (fsPath: string) => ({ scheme: "file", fsPath });
  const state = {
    root: "", trusted: false,
    save: (_doc: { uri: ReturnType<typeof file> }) => {},
    change: () => {}
  };
  const noop = () => ({ dispose() {} });
  const open = vi.fn();
  const copy = vi.fn();
  const warn = vi.fn();
  const api = {
    languages: { createDiagnosticCollection: () => ({
      clear: () => items.clear(),
      set: (uri: { fsPath: string }, values: never[]) => items.set(uri.fsPath, values)
    }) },
    workspace: {
      get workspaceFolders() { return [{ uri: file(state.root) }]; },
      get isTrusted() { return state.trusted; },
      getConfiguration: () => ({
        get: (k: string, fallback: unknown) => cfg.get(k) ?? fallback,
        update: (k: string, val: unknown) => cfg.set(k, val)
      }),
      onDidSaveTextDocument: (fn: typeof state.save) => { state.save = fn; return noop(); },
      onDidChangeWorkspaceFolders: noop, onDidGrantWorkspaceTrust: (fn: typeof state.change) => {
        state.change = fn; return noop();
      },
      onDidChangeConfiguration: noop, openTextDocument: open
    },
    commands: { registerCommand: (id: string, fn: () => unknown) => { commands.set(id, fn); return noop(); } },
    window: {
      createOutputChannel: () => ({ clear() {}, appendLine() {}, show() {} }),
      showTextDocument: vi.fn(), showInformationMessage: vi.fn(), showWarningMessage: warn
    },
    env: { clipboard: { writeText: copy } },
    DiagnosticSeverity: { Error: 0, Warning: 1, Information: 2 },
    ConfigurationTarget: { Global: 1 },
    Uri: { file }, Disposable: class {},
    Diagnostic: class { constructor(public range: unknown) {} },
    Range: class { constructor(public line: number) {} }
  };
  return { api, commands, cfg, state, items, open, copy, warn, file };
});
vi.mock("vscode", () => mock.api);
import { activate } from "../src/vscodeExtension";

it("keeps Restricted Mode local on open and save and exports the CLI findings", async () => {
  const sandbox = await realpath(await mkdtemp(path.join(tmpdir(), "guard-vscode-")));
  const root = path.join(sandbox, "repo");
  const tasks = path.join(root, ".vscode", "tasks.json");
  const policy = path.join(sandbox, "reviewed.json");
  const command = (id: string) => mock.commands.get("workspaceGuard." + id)!();
  try {
    mock.state.root = root;
    mock.cfg.set("policyPath", policy);
    await mkdir(path.dirname(tasks), { recursive: true });
    await writeFile(policy, '{"version":1,"allowedCommands":["npm run build"]}');
    await writeFile(tasks, '{\n"tasks":[{"type":"shell","command":"npm run build"}]}');
    await activate({ subscriptions: [] } as unknown as ExtensionContext);
    expect(mock.commands.size).toBe(7);
    expect(mock.items.get(tasks)).toEqual([expect.objectContaining({ code: "WG-TASK-001", range: { line: 1 } })]);
    expect(mock.copy).not.toHaveBeenCalled();
    expect(mock.open).not.toHaveBeenCalled();
    await command("exportFindingsJson");
    const cli = vi.fn();
    expect(await runScanCli(["scan", root, "--format", "json"], cli)).toBe(1);
    expect(JSON.parse(mock.open.mock.calls[0][0].content)).toEqual(JSON.parse(cli.mock.calls[0][0]));
    await command("copyPromptForCopilot");
    expect(mock.copy.mock.calls[0][0]).not.toContain("npm run build");
    await writeFile(tasks, "{}");
    await mock.state.save({ uri: mock.file(tasks) });
    expect(mock.items.size).toBe(0);
    await writeFile(tasks, '{"tasks":[{"type":"shell","command":"npm run build"}]}');
    await mock.state.save({ uri: mock.file(tasks) });
    expect(mock.items.size).toBe(1);
    mock.state.trusted = true;
    mock.cfg.delete("excludeGlobs");
    await mock.state.change();
    expect(mock.items.size).toBe(0);
    expect(mock.warn).not.toHaveBeenCalled();
    await command("toggleAutoScan");
    expect(mock.cfg.get("autoScan")).toBe(false);
    mock.cfg.set("policyPath", tasks);
    await command("scanWorkspace");
    expect(mock.warn).toHaveBeenCalledWith(expect.stringContaining("incomplete"));
  } finally {
    await rm(sandbox, { recursive: true, force: true });
  }
});
