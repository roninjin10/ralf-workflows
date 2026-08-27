/**
 * Step output contracts for the lighthouse check, mirroring
 * `lib/lighthouse/schemas.ts` in `effect/Schema`.
 *
 * The plan, the runs, and the summaries are produced by deterministic steps and
 * consumed by prompts and the report writer, so they travel as opaque data
 * rather than being mirrored field by field: no agent decides them, and a
 * second copy of a twenty-field shape is a second place to drift.
 */
import { Schema } from "effect"

const Strings = Schema.Array(Schema.String)

export const Opaque = Schema.Unknown

export const ReviewerFinding = Schema.Struct({
  title: Schema.String,
  severity: Schema.Literals(["blocking", "major", "minor", "note"]),
  rationale: Schema.String,
  requiredChange: Schema.String,
})

export const CodebaseReview = Schema.Struct({
  summary: Schema.String,
  framework: Schema.String,
  packageManager: Schema.String,
  importantFiles: Strings,
  likelyRootCauses: Schema.Array(
    Schema.Struct({
      issue: Schema.String,
      evidence: Schema.String,
      files: Strings,
      suggestedDirection: Schema.String,
    }),
  ),
  verificationCommands: Strings,
  constraints: Strings,
  missingContext: Strings,
})

export const RemediationPlan = Schema.Struct({
  summary: Schema.String,
  riskLevel: Schema.Literals(["low", "medium", "high", "critical"]),
  requiresHumanApproval: Schema.Boolean,
  workItems: Schema.Array(
    Schema.Struct({
      priority: Schema.Literals(["p0", "p1", "p2", "p3"]),
      title: Schema.String,
      lighthouseEvidence: Schema.String,
      codebaseEvidence: Schema.String,
      filesExpectedToChange: Strings,
      implementationApproach: Schema.String,
      verification: Strings,
      requiresApproval: Schema.Boolean,
    }),
  ),
  outOfScope: Strings,
  approvalRationale: Schema.String,
})

export const PanelistReview = Schema.Struct({
  role: Schema.String,
  approved: Schema.Boolean,
  findings: Schema.Array(ReviewerFinding),
  summary: Schema.String,
})

export const PlanReview = Schema.Struct({
  approved: Schema.Boolean,
  iterationNeeded: Schema.Boolean,
  criticalityApproved: Schema.Boolean,
  codebaseFitApproved: Schema.Boolean,
  requiredChanges: Strings,
  summary: Schema.String,
})

export const ApprovalPolicy = Schema.Struct({
  requiresHumanApproval: Schema.Boolean,
  reason: Schema.String,
})

export const HumanApproval = Schema.Struct({
  approved: Schema.Boolean,
  feedback: Schema.String,
  requiredChanges: Strings,
})

export const PlanGate = Schema.Struct({
  ready: Schema.Boolean,
  shouldImplement: Schema.Boolean,
  feedbackForNextPlan: Strings,
  reason: Schema.String,
})

export const ImplementationResult = Schema.Struct({
  status: Schema.Literals(["implemented", "skipped", "failed"]),
  summary: Schema.String,
  filesChanged: Strings,
  notes: Strings,
})

export const VerificationResult = Schema.Struct({
  passed: Schema.Boolean,
  commands: Schema.Array(Schema.Unknown),
  missingCommands: Strings,
  summary: Schema.String,
})

export const ImplementationReview = Schema.Struct({
  approved: Schema.Boolean,
  complete: Schema.Boolean,
  codebaseFitApproved: Schema.Boolean,
  requiredChanges: Strings,
  summary: Schema.String,
})

export const LighthouseComparison = Schema.Struct({
  status: Schema.Literals(["great", "needs-iteration", "blocked", "not-run"]),
  greatEnough: Schema.Boolean,
  categoryDeltas: Schema.Record(Schema.String, Schema.NullOr(Schema.Number)),
  metricDeltas: Schema.Record(Schema.String, Schema.NullOr(Schema.Number)),
  improvements: Strings,
  regressions: Strings,
  remainingIssues: Strings,
  recommendation: Schema.String,
})

export const FinalReportReview = Schema.Struct({
  approved: Schema.Boolean,
  qualityScore: Schema.Number,
  summary: Schema.String,
  requiredChanges: Strings,
  improvedMarkdown: Schema.String,
})

export const FinalReport = Schema.Struct({
  status: Schema.Literals(["completed", "plan-only", "blocked", "failed"]),
  reportPath: Schema.String,
  artifactDirectory: Schema.String,
  summary: Schema.String,
  beforeAfterSummary: Schema.String,
  implementedChanges: Strings,
  remainingIssues: Strings,
  verificationSummary: Schema.String,
  limitations: Strings,
  markdown: Schema.String,
})

/**
 * The caller's input.
 *
 * `coerceLighthouseInput` in `lib/lighthouse` still applies every default and
 * validation the zod schema declared, so this states only what a caller may
 * pass; the flow calls that coercion in its first step.
 */
export const LighthouseInput = Schema.Struct({
  localUrl: Schema.optional(Schema.String),
  prodUrl: Schema.optional(Schema.String),
  localServeCommand: Schema.optional(Schema.String),
  staticDistDir: Schema.optional(Schema.String),
  maxPlanReviewIterations: Schema.optional(Schema.Number),
  maxImplementationIterations: Schema.optional(Schema.Number),
})
