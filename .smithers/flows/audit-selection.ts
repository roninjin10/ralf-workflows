/**
 * The bug-regression audit's selection rules.
 *
 * These ran inside the legacy render body on every tick: which hunters a mode
 * activates, which context sources it gathers, and whether the deep panel is
 * needed. None of them needed the renderer, so they live here as pure functions
 * the flow body names and the tests check directly. The rules are unchanged.
 */
import { categories, hunterDefinitions, contextSourceNames } from "../components/bug-regression-audit"

export type AuditMode = "quick" | "standard" | "deep"

export interface Classification {
  readonly classifications: ReadonlyArray<{
    readonly category: string
    readonly riskLevel: "high" | "medium" | "low"
  }>
}

const RISK_WEIGHT = { high: 3, medium: 2, low: 1 } as const
const CATEGORY_PRIORITY = new Map(categories.map((category, index) => [category, index]))

/** Quick mode hunts at most the three riskiest classified categories. */
export const quickHunterCategories = (classification: Classification): ReadonlyArray<string> => {
  const classified = new Set(classification.classifications.map((item) => item.category))
  const riskOf = (category: string) =>
    Math.max(
      0,
      ...classification.classifications
        .filter((item) => item.category === category)
        .map((item) => RISK_WEIGHT[item.riskLevel]),
    )
  return [...classified]
    .filter((category) => category !== "test-gap" && category !== "unknown")
    .sort(
      (left, right) =>
        riskOf(right) - riskOf(left) ||
        (CATEGORY_PRIORITY.get(left as never) ?? 99) - (CATEGORY_PRIORITY.get(right as never) ?? 99),
    )
    .slice(0, 3)
}

/** Which hunters run, given the mode and what the classifier found. */
export const activeHunters = (
  mode: AuditMode,
  classification: Classification | null,
): ReadonlyArray<(typeof hunterDefinitions)[number]> => {
  if (classification === null) return hunterDefinitions
  const classified = new Set(classification.classifications.map((item) => item.category))
  const quick = quickHunterCategories(classification)
  return hunterDefinitions.filter((hunter) => {
    if (mode === "deep") return true
    if (mode === "quick") {
      return quick.length > 0 ? quick.includes(hunter.category) : classified.has(hunter.category)
    }
    if (classified.has(hunter.category)) return true
    return hunter.category === "correctness"
  })
}

/** Quick mode skips the runtime context source. */
export const activeContextSources = (mode: AuditMode): ReadonlyArray<string> =>
  mode === "quick"
    ? contextSourceNames.filter((name) => name !== "runtime")
    : [...contextSourceNames]

/** Only deep mode convenes the panel. */
export const needsDeepPanel = (mode: AuditMode): boolean => mode === "deep"

/** Only non-quick modes route each classified item to a category reviewer. */
export const needsRouteReviews = (mode: AuditMode): boolean => mode !== "quick"

/** The check suite always runs `git diff --check`, then whatever the caller configured. */
export const checkCommands = (configured: ReadonlyArray<string>): ReadonlyArray<string> => [
  ...new Set(["git diff --check", ...configured]),
]
