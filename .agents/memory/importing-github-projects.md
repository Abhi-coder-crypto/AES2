---
name: Importing GitHub projects
description: What happens when a pnpm-workspace project is imported from GitHub — artifacts are not auto-registered and workflows don't exist.
---

When a project is imported from GitHub, existing `.replit-artifact/artifact.toml` files are present on disk but the Replit platform does NOT register them. `listArtifacts()` returns `[]` and `WorkflowsRestart` fails with "doesn't exist in config."

**Why:** `createArtifact()` is the registration step; it writes platform metadata. Importing only copies files — it doesn't call `createArtifact`.

**How to apply:**
1. Delete the artifact directories (back up `src/`, `package.json`, `tsconfig.json`, `build.mjs`, `vite.config.ts`, etc. to `/tmp` first).
2. Call `createArtifact()` for each artifact to register it and get managed workflows.
3. Copy the real source files back over the scaffold (exclude `.replit-artifact/` when copying back).
4. Clean up any scaffold files that conflict (e.g. scaffold `App.tsx`/`main.tsx` left in an Express server's `src/`).
5. Use `verifyAndReplaceArtifactToml` to update service config if the artifact type doesn't match (e.g. Express server registered as react-vite needs `paths=["/api"]` and the correct dev/prod run commands).
6. Start with `WorkflowsRestart` using the managed workflow names from `createArtifact().workflows`.

**Port note:** The port assigned by `createArtifact` replaces any hardcoded port in the original `artifact.toml`. Update the Express server's PORT accordingly — it reads from the `[services.env]` block.
