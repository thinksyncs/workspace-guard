# Workspace Guard

![HomeGuard icon](./assets/homeguard-icon.svg)

Workspace Guard reviews local VS Code configuration before you grant trust. Run the CLI before opening a folder or inspect the same findings in the Problems panel. The original HomeGuard launcher and GitHub metadata scanner remain available.

## Review a workspace

Build with Node.js 22.12 or newer.

```sh
npm ci
npm run build
node dist/src/scanCli.js scan ./example --fail-on high
node dist/src/scanCli.js scan ./example --format sarif --output review.sarif
node dist/src/scanCli.js scan ./example --format json --output review.json
node dist/src/scanCli.js explain review.json
```

The installed command is `workspace-guard`. Scan reads local JSONC files under `.vscode` (tasks, launch, mcp, settings), root `*.code-workspace` files and supported GitHub metadata. Referenced projects, environment files and external workflows are never opened by this command. The legacy metadata-only command has a separate opt-in network mode.

* The default balanced profile reports high, medium and informational rules. Minimal shows only high findings. Paranoid adds other settings and task inputs.
* Use `--fail-on high|medium|info|none` and repeat `--ignore 'glob'` for relative paths. Output is plain text by default. Offline mode is always active. Existing output files are never overwritten.
* Exit codes are 0 below threshold, 1 at or above threshold, 2 for a failed scan or bad option and 3 for invalid policy. Malformed JSONC produces a high diagnostic. Files must be regular, at most 1 MiB each, with a combined limit of 8 MiB and 512 files. A skipped or incomplete scan cannot establish safety.
* Evidence for settings is structural. Review paths, GitHub metadata and rule descriptions before sharing an export. Results are review prompts and can contain false positives or omissions.

### Explicit exceptions

Run `workspace-guard policy init /path/to/policy.json` once and check edits with `workspace-guard policy validate /path/to/policy.json`. Pass a reviewed file using `--policy`. Scanning does not automatically load a repository policy. Version 1 accepts exact values only. A command exception covers a literal command without additional arguments. Other findings such as automatic execution and environment changes remain visible.

```json
{
  "version": 1,
  "allowedFindings": [
    { "id": "WG-TASK-001", "file": ".vscode/tasks.json", "jsonPath": "$.tasks[0].command", "match": "npm run build" }
  ],
  "allowedCommands": []
}
```

### VS Code

After building, launch an Extension Development Host with this folder as the extension development path. Open a separate test folder. Save an edited task and inspect Problems. Under **Workspace Guard**, use **Scan Workspace**, **Scan Current File** (replaces the displayed report), **Show Findings**, **Export Findings as JSON** (opens an unsaved editor), **Copy Review Prompt for Copilot**, **Open Policy**, or **Toggle Auto Scan**. No prompt is sent. In a multi-root workspace the export is an array of reports.

In Restricted Mode the scanner ignores policy files and include/exclude settings. It never runs tasks, starts servers or edits a policy. In a trusted workspace, choose an absolute policy path outside the workspace in user settings and explicitly enable `workspaceGuard.usePolicy`. Change the profile, automatic scan, notification threshold and file filters in user settings.

## HomeGuard compatibility

The original tools provide:

- Path-risk evaluation for home and high-risk folders
- A `homeguard-code` wrapper around the `code` CLI
- A `.github` scanner for GitHub workflow and repository-metadata risks
- Extension-host helpers for workspace detection and guarded actions
- Telemetry hardening helpers with rollback support

## Project Layout

- `src/core/pathPolicy.ts`: path expansion, normalization, `realpath`, and risk classification
- `src/core/escapeFolder.ts`: escape-folder resolution and initialization
- `src/cli/homeguardCode.ts`: CLI planning and `code` process execution
- `src/extension/homeguardExtension.ts`: workspace detection and activation flow
- `src/extension/workspaceSafetyGuard.ts`: action-level guards for save/git/terminal/task/publish
- `src/core/telemetry.ts`: telemetry audit and hardening profile
- `src/core/settingsBackup.ts`: settings backup and rollback

## Install

```bash
npm install
```

## Build

```bash
npm run build
```

## Test

```bash
npm test
```

## CI

GitHub Actions runs three workflows:

- `Build`: `npm ci`, `npm test`, and `npm run build` on Linux, macOS, and Windows
- `Security`: weekly and on-change `npm audit --audit-level=high`
- `CodeQL`: weekly and on-change static analysis for JavaScript/TypeScript

OS-specific checks are enabled because this project has explicit platform-aware path handling for POSIX and Windows behavior.

## CLI Usage

`src/cli.ts` currently starts the wrapper in `redirect` mode.

```bash
npx homeguard-code ~
npx homeguard-code .
npx homeguard-code -- ~/work/projectA ~
```

Core CLI behaviors:

- Safe targets pass through unchanged
- Home-directory targets can warn, redirect, block, or audit
- High-risk folders warn without rewriting the target
- Redirect mode creates the escape folder before spawning VS Code

## GitHub Metadata Scan

Use the scanner to review high-risk repository metadata before enabling Actions or trusting repository automation:

```bash
npm run build
npx workspace-guard-scan .
npx workspace-guard-scan --resolve-external-workflows .
```

Current `.github` rules cover:

- `.github/workflows/*.yml`: `pull_request_target`, broad `permissions`, unpinned `uses`, dangerous `run`, `self-hosted`, and PR-head checkout in privileged workflows
- `.github/workflows/*.yml`: `docker://` actions without digest pin, external reusable workflows, `secrets: inherit`, scheduled/manual triggers, tainted `workflow_dispatch` inputs, tainted `env` values consumed by `run`, tainted values propagated via `$GITHUB_ENV` / `$GITHUB_OUTPUT`, tainted `needs.<job>.outputs.*`, and untrusted expressions flowing into shell execution or execution-sensitive `with:` inputs
- Local reusable workflows: caller-supplied tainted `with:` values are followed into callee `workflow_call` inputs so sink findings appear on the reusable workflow file, while constant caller inputs do not trigger extra findings
- External reusable workflows: optional `--resolve-external-workflows` fetches and scans referenced reusable workflows, and suppresses the “contents not local” finding when the callee was resolved successfully
- `.github/dependabot.yml`: `insecure-external-code-execution: allow`
- `.github/CODEOWNERS`: repository-wide catch-all review routing entries
- `.github/ISSUE_TEMPLATE/*` and `PULL_REQUEST_TEMPLATE*`: secret requests and risky shell instructions

## Library Entry Points

The package re-exports the main APIs from `src/index.ts`.

Useful entry points:

- `evaluatePathRisk`
- `scanGithubMetadata`
- `buildCliExecutionPlan`
- `runHomeguardCode`
- `activateHomeguardExtension`
- `createHomeguardCommandHandlers`
- `createWorkspaceSafetyGuard`
- `auditTelemetrySettings`
- `applyTelemetryHardening`

## Security Notes

This codebase does not have a browser/UI layer, so CSS/XSS-style issues are out of scope here.

The main security boundaries are local process execution and filesystem path handling:

- CLI execution uses `child_process.spawn(...)` without `shell: true`, so argument injection through shell parsing is avoided.
- Path comparisons go through normalization and `realpath`, which prevents simple symlink-based bypasses when checking whether a workspace resolves to the home directory or a high-risk folder.
- Ephemeral escape-folder names are sanitized before joining with `tmpdir()`, which avoids invalid filenames and blocks traversal-like suffixes from escaping the temp directory.
- Telemetry rollback now restores keys that were absent before hardening by explicitly unsetting them during rollback.

Trusted-input assumptions:

- `escapeFolder`, settings profiles, and extension host callbacks are treated as trusted local configuration.
- The library is designed for local editor safety, not sandboxing an untrusted caller.

## Memory and Lifecycle Notes

- `activateHomeguardExtension()` registers exactly one workspace-folder subscription and returns a `dispose()` function to release it.
- There are no background timers, caches, or long-lived queues in the current implementation.
- Logging writes directly to the provided output channel and does not retain historical buffers in memory.

Based on the current code, there is no obvious memory leak path as long as extension consumers call `dispose()` on activation results.

## Current Limitations

- Risk heuristics are intentionally conservative and regex-based for commands such as `rm -rf`, `git add -A`, and `npm publish`.
- Settings rollback depends on the store honoring `update(key, undefined)` as an unset operation.
- The project currently ships code and tests but no published VS Code extension package manifest.

## Related Docs

- `spec.md`
- `workspace-guard-spec-v0.2.md`
