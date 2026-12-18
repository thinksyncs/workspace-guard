import { parseTree, getNodeValue, type Node, type ParseError } from "jsonc-parser";
import { readFile, lstat } from "node:fs/promises";
import type { Finding } from "./workspaceScan";

export interface Policy {
  version: 1;
  allowedFindings: { id: string; file: string; jsonPath: string; match: string }[];
  allowedCommands: string[];
}

export class PolicyError extends Error {}
export const emptyPolicy: Policy = { version: 1, allowedFindings: [], allowedCommands: [] };

function objectWithKeys(value: unknown, keys: string[]): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value) &&
    Object.keys(value).every(key => keys.includes(key));
}
function literal(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0 &&
    value.length <= 2048 && !/[\u0000-\u001f*?]/.test(value);
}
function checkKeys(node: Node): void {
  if (node.type === "object") {
    const names = node.children?.map(pair => pair.children![0].value) ?? [];
    if (new Set(names).size !== names.length || names.includes("__proto__")) {
      throw new PolicyError("The policy contains duplicate or invalid properties.");
    }
  }
  node.children?.forEach(checkKeys);
}

export function parsePolicy(text: string): Policy {
  const errors: ParseError[] = [];
  let root: Node | undefined;
  try {
    root = parseTree(text, errors, { allowTrailingComma: true });
    if (!root || errors.length) throw new PolicyError("Expected a JSON or JSONC policy.");
    checkKeys(root);
  } catch {
    throw new PolicyError("Invalid policy document. Check the syntax and duplicate properties.");
  }
  const raw: unknown = getNodeValue(root);
  if (!objectWithKeys(raw, ["$schema", "version", "allowedFindings", "allowedCommands"]) ||
      raw.version !== 1 || ("$schema" in raw && typeof raw.$schema !== "string")) {
    throw new PolicyError("Only version 1 and the documented policy fields are supported.");
  }
  const { allowedCommands = [], allowedFindings = [] } = raw;
  if (!Array.isArray(allowedCommands) || !allowedCommands.every(literal)) {
    throw new PolicyError("allowedCommands requires exact non-empty command strings.");
  }
  if (!Array.isArray(allowedFindings) || !allowedFindings.every(entry =>
    objectWithKeys(entry, ["id", "file", "jsonPath", "match"]) &&
    literal(entry.id) && /^WG-[A-Z]+-\d{3}$/.test(entry.id) &&
    literal(entry.file) && !/^[\\/]|:|\\|(^|\/)\.\.?(\/|$)/.test(entry.file) &&
    literal(entry.jsonPath) && entry.jsonPath.startsWith("$.") && literal(entry.match))) {
    throw new PolicyError("Every exception needs an exact id, relative file, jsonPath and match.");
  }
  return { version: 1, allowedCommands, allowedFindings };
}

export async function loadPolicy(file: string): Promise<Policy> {
  try {
    const stat = await lstat(file);
    if (!stat.isFile() || stat.size > 256 * 1024) throw new PolicyError("Expected a regular policy file up to 256 KiB.");
    return parsePolicy(await readFile(file, "utf8"));
  } catch (error) {
    if (error instanceof PolicyError) throw error;
    throw new PolicyError("Cannot read the selected policy file.");
  }
}

// The match value stays local. Displayed evidence is deliberately not a policy key.
export function isAllowed(policy: Policy, item: Finding, value?: string, command?: string): boolean {
  if (command && policy.allowedCommands.includes(command)) return true;
  if (!value) return false;
  return policy.allowedFindings.some(rule => rule.id === item.id && rule.file === item.file &&
    rule.jsonPath === item.jsonPath && rule.match === value);
}
