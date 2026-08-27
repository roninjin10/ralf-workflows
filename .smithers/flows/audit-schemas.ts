/**
 * Step output contracts for the bug-regression audit, as `effect/Schema`
 * mirrors of `components/bug-regression-audit/schemas.ts`.
 *
 * The zod schemas stay: the components are Smithers-free and their own tests
 * type against them. These are what the flows steps declare, and the engine
 * decodes an agent's answer against them with one correction re-prompt — which
 * is why the zod `.default(...)` calls have no counterpart here. A default was
 * how the legacy engine tolerated a short answer; a contract is what the step
 * asks for.
 */
import { Schema } from "effect"

export const AuditMode = Schema.Literals(["quick", "standard", "deep"])
export const Verdict = Schema.Literals(["bugs_found", "no_clear_bugs", "inconclusive"])
export const Severity = Schema.Literals(["critical", "high", "medium", "low"])
export const Confidence = Schema.Literals(["high", "medium", "low"])
export const Category = Schema.Literals([
  "correctness",
  "api-contract",
  "state-data",
  "async-concurrency",
  "security-permissions",
  "test-gap",
  "unknown",
])

const Strings = Schema.Array(Schema.String)

export const FileRef = Schema.Struct({
  path: Schema.String,
  line: Schema.NullOr(Schema.Number),
  symbol: Schema.NullOr(Schema.String),
})

export const Finding = Schema.Struct({
  id: Schema.String,
  title: Schema.String,
  severity: Severity,
  confidence: Confidence,
  category: Category,
  affectedFiles: Schema.Array(FileRef),
  bugHypothesis: Schema.String,
  evidence: Schema.String,
  whyThisIsNewOrRegressionRisk: Schema.String,
  reproductionIdea: Schema.String,
  suggestedTest: Schema.String,
  suggestedFixDirection: Schema.String,
})

export const DiscardedFinding = Schema.Struct({
  id: Schema.String,
  title: Schema.String,
  reasonDiscarded: Schema.String,
  originalCategory: Schema.NullOr(Category),
})

export const CheckResult = Schema.Struct({
  command: Schema.String,
  purpose: Schema.String,
  result: Schema.Literals(["passed", "failed", "skipped", "not_run"]),
  exitCode: Schema.NullOr(Schema.Number),
  summary: Schema.String,
  outputExcerpt: Schema.String,
})

export const CoverageGap = Schema.Struct({
  area: Schema.String,
  missingTest: Schema.String,
  risk: Schema.String,
})

export const LearnedRuleCandidate = Schema.Struct({
  rule: Schema.String,
  reason: Schema.String,
  source: Schema.Literals([
    "accepted-finding",
    "dismissed-finding",
    "missed-bug",
    "manual-edit",
    "audit-observation",
  ]),
})

/**
 * The diff bundle travels through the flow as opaque data: it is produced by a
 * deterministic step and consumed by the report writer, and no agent decides
 * any of its fields, so mirroring its twelve nested shapes would add a second
 * place to keep in sync for no enforcement.
 */
export const DiffBundle = Schema.Unknown

export const ChangeMap = Schema.Struct({
  summary: Schema.String,
  changedFiles: Schema.Array(
    Schema.Struct({
      path: Schema.String,
      status: Schema.String,
      likelyBehaviorChange: Schema.String,
      symbols: Strings,
      riskCategories: Schema.Array(Category),
      nearbyTests: Strings,
      contractsOrSchemas: Strings,
      runtimeSurfaces: Strings,
    }),
  ),
  crossFileRisks: Strings,
  testSurface: Strings,
  likelyBlastRadius: Strings,
  assumptions: Strings,
  limitations: Strings,
})

export const RulesRecall = Schema.Struct({
  appliedRules: Strings,
  antiRules: Strings,
  priorAcceptedPatterns: Strings,
  priorDismissedPatterns: Strings,
  memoryLimitations: Strings,
})

export const RiskClassification = Schema.Struct({
  classifications: Schema.Array(
    Schema.Struct({
      itemId: Schema.String,
      category: Category,
      reason: Schema.String,
      riskLevel: Schema.Literals(["high", "medium", "low"]),
      changedFiles: Strings,
      reviewFocus: Strings,
    }),
  ),
  skippedItems: Strings,
})

export const CategoryReview = Schema.Struct({
  itemId: Schema.String,
  category: Category,
  riskLevel: Schema.Literals(["high", "medium", "low"]),
  observations: Strings,
  recommendedContext: Strings,
  hunterPromptAdditions: Strings,
})

export const ContextGather = Schema.Struct({
  sourceName: Schema.String,
  filesRead: Strings,
  keyEvidence: Strings,
  relevantSnippets: Schema.Array(
    Schema.Struct({
      file: Schema.String,
      lineStart: Schema.Number,
      lineEnd: Schema.Number,
      summary: Schema.String,
    }),
  ),
  limitations: Strings,
})

export const ContextBundle = Schema.Struct({
  summary: Schema.String,
  filesRead: Strings,
  callsites: Strings,
  tests: Strings,
  contracts: Strings,
  runtimeSurfaces: Strings,
  highRiskAreas: Strings,
  limitations: Strings,
})

export const CandidateBatch = Schema.Struct({
  source: Schema.String,
  category: Category,
  summary: Schema.String,
  candidates: Schema.Array(Finding),
  weakSignals: Strings,
  discardedSignals: Schema.Array(DiscardedFinding),
  coverageGaps: Schema.Array(CoverageGap),
  learnedRuleCandidates: Schema.Array(LearnedRuleCandidate),
})

export const CheckEvidence = Schema.Struct({
  summary: Schema.String,
  commandsRun: Schema.Array(CheckResult),
  skippedCommands: Strings,
  limitations: Strings,
})

export const SynthesizedFindings = Schema.Struct({
  summary: Schema.String,
  candidateFindings: Schema.Array(Finding),
  discardedCandidates: Schema.Array(DiscardedFinding),
  coverageGaps: Schema.Array(CoverageGap),
  learnedRuleCandidates: Schema.Array(LearnedRuleCandidate),
  limitations: Strings,
})

export const ValidationArgument = Schema.Struct({
  position: Schema.Literals(["for", "against"]),
  credibleFindingIds: Strings,
  challengedFindingIds: Strings,
  argument: Schema.String,
  evidenceRefs: Strings,
  concerns: Strings,
})

export const ValidationReport = Schema.Struct({
  verdict: Verdict,
  summary: Schema.String,
  findings: Schema.Array(Finding),
  discardedFindings: Schema.Array(DiscardedFinding),
  coverageGaps: Schema.Array(CoverageGap),
  learnedRuleCandidates: Schema.Array(LearnedRuleCandidate),
  limitations: Strings,
})

export const ConfidenceSummary = Schema.Struct({
  retained: Schema.Number,
  downgraded: Schema.Number,
  discarded: Schema.Number,
  threshold: Confidence,
})

export const AuditReport = Schema.Struct({
  verdict: Verdict,
  summary: Schema.String,
  findings: Schema.Array(Finding),
  discardedFindings: Schema.Array(DiscardedFinding),
  checksRun: Schema.Array(CheckResult),
  coverageGaps: Schema.Array(CoverageGap),
  learnedRuleCandidates: Schema.Array(LearnedRuleCandidate),
  limitations: Strings,
  diffBundle: DiffBundle,
  confidenceSummary: ConfidenceSummary,
  reportPath: Schema.String,
})

export const FeedbackMemoryUpdate = Schema.Struct({
  rememberedRules: Schema.Array(LearnedRuleCandidate),
  rememberedAntiRules: Schema.Array(LearnedRuleCandidate),
  notes: Strings,
})

/** The intake is produced by a deterministic step; it travels as opaque data. */
export const DiffIntake = Schema.Unknown

export const AuditInput = Schema.Struct({
  repoPath: Schema.optional(Schema.String),
  baseRef: Schema.optional(Schema.String),
  headRef: Schema.optional(Schema.String),
  includeUncommitted: Schema.optional(Schema.Boolean),
  auditMode: Schema.optional(AuditMode),
  maxFindings: Schema.optional(Schema.Number),
  outputDir: Schema.optional(Schema.String),
  checkCommands: Schema.optional(Strings),
  configPath: Schema.optional(Schema.String),
  ignoreGlobs: Schema.optional(Strings),
  ignoreRegexes: Schema.optional(Strings),
  includeGenerated: Schema.optional(Schema.Boolean),
  maxDiffTokens: Schema.optional(Schema.Number),
  contextLines: Schema.optional(Schema.Number),
  minConfidence: Schema.optional(Confidence),
  feedback: Schema.optional(Schema.Unknown),
})
