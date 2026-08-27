/**
 * Seats, replacing the constructed agents.
 *
 * `agents.ts` exported `providers.codex` — a `CodexAgent` built at import time
 * with a model, a `cwd`, and `skipGitRepoCheck` — and grouped it into
 * `cheapFast` / `smart` / `smartTool` pools. A flows step declares a seat *id*
 * and the host's `SeatResolver` turns it into a live model, so the pack
 * constructs nothing and carries no credential. `cwd` and the git-repo check
 * are the host's workspace and grants.
 */

/** The Codex seat every workflow in this pack used. */
export const codex = "openai:gpt-5.3-codex"

/**
 * The legacy pools. All three pointed at the same agent, so they are the same
 * seat here; they stay named because the workflows read as roles, not models.
 */
export const seats = {
  cheapFast: codex,
  smart: codex,
  smartTool: codex,
} as const
