/**
 * Step output contracts for the PR audit, mirroring
 * `components/bug-regression-audit-pr/schemas.ts` in `effect/Schema`.
 */
import { Schema } from "effect"

import { AuditMode, AuditReport } from "./audit-schemas.ts"

const Strings = Schema.Array(Schema.String)

export const PublishMode = Schema.Literals(["dry-run", "summary-comment", "review"])
export const PrStatus = Schema.Literals([
  "prepared",
  "posted",
  "no_findings",
  "inconclusive",
  "failed",
])

export const PrMetadata = Schema.Struct({
  owner: Schema.String,
  repo: Schema.String,
  number: Schema.Number,
  url: Schema.String,
  title: Schema.String,
  baseSha: Schema.String,
  headSha: Schema.String,
  effectiveBaseSha: Schema.String,
  baseRefName: Schema.String,
  headRefName: Schema.String,
  isDraft: Schema.Boolean,
  cloneUrl: Schema.String,
})

export const PrResolution = Schema.Struct({
  status: Schema.Literals(["resolved", "failed"]),
  pr: PrMetadata,
  summary: Schema.String,
  limitations: Strings,
})

export const Checkout = Schema.Struct({
  status: Schema.Literals(["ready", "failed"]),
  checkoutPath: Schema.String,
  auditOutputDir: Schema.String,
  effectiveBaseSha: Schema.String,
  summary: Schema.String,
  commandsRun: Strings,
  limitations: Strings,
})

export const PullRequestFile = Schema.Struct({
  filename: Schema.String,
  previousFilename: Schema.NullOr(Schema.String),
  status: Schema.String,
  patch: Schema.NullOr(Schema.String),
})

export const PreparedInlineComment = Schema.Struct({
  findingId: Schema.String,
  title: Schema.String,
  severity: Schema.String,
  confidence: Schema.String,
  path: Schema.String,
  line: Schema.Number,
  side: Schema.Literal("RIGHT"),
  body: Schema.String,
  dedupeKey: Schema.String,
})

export const UnanchoredFinding = Schema.Struct({
  findingId: Schema.String,
  title: Schema.String,
  reason: Schema.String,
  affectedFiles: Schema.Array(
    Schema.Struct({
      path: Schema.String,
      line: Schema.NullOr(Schema.Number),
      symbol: Schema.NullOr(Schema.String),
    }),
  ),
})

export const CommentPlan = Schema.Struct({
  inlineComments: Schema.Array(PreparedInlineComment),
  summaryComment: Schema.String,
  unanchoredFindings: Schema.Array(UnanchoredFinding),
  filesConsidered: Schema.Array(PullRequestFile),
  limitations: Strings,
})

export const PublishedResult = Schema.Struct({
  reviewUrl: Schema.optional(Schema.String),
  summaryCommentUrl: Schema.optional(Schema.String),
  skippedDuplicateCount: Schema.Number,
})

export const PublishResult = Schema.Struct({
  mode: PublishMode,
  failed: Schema.Boolean,
  published: Schema.NullOr(PublishedResult),
  limitations: Strings,
})

export const PrAuditOutput = Schema.Struct({
  status: PrStatus,
  pr: PrMetadata,
  audit: AuditReport,
  inlineComments: Schema.Array(PreparedInlineComment),
  summaryComment: Schema.String,
  unanchoredFindings: Schema.Array(UnanchoredFinding),
  published: Schema.NullOr(PublishedResult),
  reportPath: Schema.String,
  limitations: Strings,
})

export const PrAuditInput = Schema.Struct({
  pr: Schema.String,
  auditMode: Schema.optional(AuditMode),
  maxFindings: Schema.optional(Schema.Number),
  checkCommands: Schema.optional(Strings),
  outputDir: Schema.optional(Schema.String),
  checkoutDir: Schema.optional(Schema.String),
  publishMode: Schema.optional(PublishMode),
  dedupe: Schema.optional(Schema.Boolean),
  postNoFindingsSummary: Schema.optional(Schema.Boolean),
})
