import { constants, promises as fs } from "node:fs";
import path from "node:path";
import picomatch from "picomatch";
import { scanGithubMetadata, type GithubMetadataFinding } from "./githubMetadataScanner";
import { scanConfig } from "./configRules";
import { emptyPolicy, type Policy } from "./scanPolicy";

export type Severity = "high" | "medium" | "info";
export type Profile = "minimal" | "balanced" | "paranoid";
export interface Finding extends GithubMetadataFinding {
  jsonPath: string;
  line: number;
  column: number;
}
export interface ScanResult {
  tool: "workspace-guard";
  version: string;
  workspaceRoot: string;
  summary: Record<Severity, number>;
  scannedFiles: string[];
  findings: Finding[];
}
export interface ScanOptions {
  profile?: Profile;
  policy?: Policy;
  only?: string;
  include?: string[];
  ignore?: string[];
}
export const levels = { high: 3, medium: 2, info: 1, none: 4 };
export const profiles = ["minimal", "balanced", "paranoid"] as const;
export const supported = /^(?:\.vscode\/(?:settings|launch|tasks|mcp)\.json|[^/]+\.code-workspace|\.github\/(?:workflows\/[^/]+\.ya?ml|dependabot\.ya?ml|CODEOWNERS|ISSUE_TEMPLATE\/[^/]+|PULL_REQUEST_TEMPLATE(?:\/[^/]+|[^/]*)))$/i;

export function meetsThreshold(result: ScanResult, threshold: keyof typeof levels): boolean {
  return result.findings.some(item => levels[item.severity] >= levels[threshold]);
}

export async function scanWorkspace(directory: string, options: ScanOptions = {}): Promise<ScanResult> {
  const root = await fs.realpath(directory);
  const profile = options.profile ?? "balanced";
  if (!profiles.includes(profile)) throw new Error("Invalid scan profile.");
  const matcher = (patterns?: string[]) => patterns?.length
    ? picomatch(patterns, { dot: true, noext: true, nonegate: true, nobrace: true }) : undefined;
  const include = matcher(options.include);
  const ignore = matcher(options.ignore);
  const wanted = (name: string) => supported.test(name) && (!options.only || options.only === name) &&
    (!include || include(name)) && !ignore?.(name);
  const scannedFiles: string[] = [];
  const findings: Finding[] = [];
  const github = new Map<string, string>();
  let remaining = 8 * 1024 * 1024;
  const inspect = async (folder: string) => {
    const dir = path.join(root, folder);
    let entries;
    try {
      const stat = await fs.lstat(dir);
      if (!stat.isDirectory() || stat.isSymbolicLink()) throw new Error("Refusing a linked or invalid configuration directory: " + folder);
      entries = await fs.readdir(dir, { withFileTypes: true });
    } catch (e) {
      if (folder && (e as NodeJS.ErrnoException).code === "ENOENT") return;
      throw e;
    }
    for (const entry of entries.sort((a, b) => a.name.localeCompare(b.name, "en"))) {
      const name = path.posix.join(folder, entry.name);
      if (/^\.github\/(workflows|ISSUE_TEMPLATE|PULL_REQUEST_TEMPLATE)$/i.test(name) && (entry.isDirectory() || entry.isSymbolicLink())) {
        await inspect(name);
        continue;
      }
      if (!wanted(name)) continue;
      if (!entry.isFile() || scannedFiles.length >= 512) throw new Error("Expected a regular file within the scan limit: " + name);
      const file = path.join(root, name);
      if (await fs.realpath(file) !== file) throw new Error("Refusing a linked configuration path.");
      const handle = await fs.open(file, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
      let text: string;
      try {
        const stat = await handle.stat();
        if (!stat.isFile() || stat.size > 1024 * 1024 || stat.size > remaining) throw new Error("Configuration file exceeds scan limits: " + name);
        const bytes = Buffer.alloc(stat.size + 1);
        let n = 0;
        while (n < bytes.length) {
          const { bytesRead } = await handle.read(bytes, n, bytes.length - n, n);
          if (!bytesRead) break;
          n += bytesRead;
        }
        if (n !== stat.size) throw new Error("Configuration changed while scanning. Try again.");
        remaining -= n;
        text = new TextDecoder("utf-8", { fatal: true }).decode(bytes.subarray(0, n));
      } finally {
        await handle.close();
      }
      scannedFiles.push(name);
      if (name.startsWith(".github/")) github.set(name, text);
      else findings.push(...scanConfig(name, text, profile, options.policy ?? emptyPolicy));
    }
  };
  await inspect("");
  if (!options.only || options.only.startsWith(".vscode/")) await inspect(".vscode");
  if (!options.only || options.only.startsWith(".github/")) await inspect(".github");
  if (options.only && !scannedFiles.includes(options.only)) throw new Error("The selected file was not scanned.");
  if (github.size) {
    // Reuse the metadata rules over an in-memory view of bounded local files only.
    const relative = (p: string) => path.relative(root, p).split(path.sep).join("/");
    const result = await scanGithubMetadata(root, { resolveExternalWorkflows: false, fs: {
      readdir: async dir => {
        const prefix = relative(dir) + "/";
        const children = new Map<string, boolean>();
        for (const key of github.keys()) if (key.startsWith(prefix)) {
          const [name, sub] = key.slice(prefix.length).split("/");
          children.set(name, !!sub);
        }
        return [...children].map(([name, folder]) => ({ name, isDirectory: () => folder, isFile: () => !folder }));
      },
      readFile: async p => github.get(relative(p))!
    } });
    for (const item of result.findings) {
      const line = item.line ?? 1;
      findings.push({ ...item, jsonPath: "$", line, column: 1, evidence: item.id + " at line " + line });
    }
  }
  const visible = findings.filter(item => profile !== "minimal" || item.severity === "high");
  const summary = { high: 0, medium: 0, info: 0 };
  for (const item of visible) summary[item.severity]++;
  return { tool: "workspace-guard", version: "0.2.0", workspaceRoot: root, summary, scannedFiles, findings: visible };
}
