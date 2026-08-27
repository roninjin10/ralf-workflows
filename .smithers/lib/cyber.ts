/**
 * The cyber-security audit's schemas, guardrails, prompts, and step bodies.
 *
 * Everything here lived in `workflows/cyber-security-audit.tsx`, above and
 * inside the `<Workflow>`. None of it needed the renderer: the zod shapes, the
 * method brief, the depth guidance, the redaction rules, the git readers, the
 * report renderers, and the bodies of the deterministic tasks. It moves here so
 * the flow file is about topology, and so the long quality gate is testable
 * without an engine. The logic is unchanged.
 */
// smithers-source: authored
// smithers-metadata-version: 1
// smithers-display-name: Cyber Security Audit
// smithers-description: Run a read-only cyber security audit and write a markdown report covering architecture, assets, CIA impact, code, supply chain, CI/CD, runtime, and AI-generated code.
// smithers-tags: cyber-security, audit, appsec, threat-modeling, devsecops, ai-code, read-only, report-only
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, realpathSync, writeFileSync } from "node:fs";
import { dirname, relative, resolve, isAbsolute } from "node:path";
import { z } from "zod/v4";

export const stringList = z.array(z.string());
export const nonEmptyStringList = z.array(z.string()).min(1);
export const ciaAxis = z.enum(["confidentiality", "integrity", "availability"]);
export const ciaAxisList = z.array(ciaAxis).min(1);
export const impactLevel = z.enum(["none", "low", "medium", "high", "critical"]);


export const ciaImpact = z.object({
  confidentiality: z.object({
    level: impactLevel,
    affectedAssets: stringList,
    risk: z.string(),
    evidence: z.string(),
  }),
  integrity: z.object({
    level: impactLevel,
    affectedAssets: stringList,
    risk: z.string(),
    evidence: z.string(),
  }),
  availability: z.object({
    level: impactLevel,
    affectedAssets: stringList,
    risk: z.string(),
    evidence: z.string(),
  }),
});

export const asset = z.object({
  name: z.string(),
  category: z.enum([
    "user-data",
    "credential",
    "identity",
    "database",
    "storage",
    "source-code",
    "build-artifact",
    "runtime",
    "admin-surface",
    "financial",
    "ai-context",
    "integration",
    "other",
  ]),
  sensitivity: impactLevel,
  exposure: z.enum(["public", "authenticated", "internal", "privileged", "unknown"]),
  ownerOrBoundary: z.string(),
  dataHandled: stringList,
  relatedComponents: stringList,
  entryPoints: stringList,
  ciaCriticality: z.object({
    confidentiality: impactLevel,
    integrity: impactLevel,
    availability: impactLevel,
  }),
  worstCaseImpact: z.string(),
  evidence: z.string(),
});

export const architectureComponent = z.object({
  name: z.string(),
  kind: z.enum([
    "frontend",
    "api",
    "backend-service",
    "database",
    "storage",
    "queue",
    "worker",
    "auth-provider",
    "ci-cd",
    "deployment",
    "third-party",
    "ai-system",
    "other",
  ]),
  role: z.string(),
  technology: z.string(),
  trustZone: z.string(),
  assetsHandled: stringList,
  ingress: stringList,
  egress: stringList,
  authBoundary: z.string(),
  failureModes: stringList,
  evidence: z.string(),
});

export const integration = z.object({
  name: z.string(),
  type: z.string(),
  evidence: z.string(),
  dataShared: stringList,
  privileges: stringList,
  inboundFlows: stringList,
  outboundFlows: stringList,
  keyRisks: stringList,
  localEvidenceAvailable: z.boolean(),
  needsExternalInspection: z.boolean(),
  externalInspectionNotes: z.string(),
});

export const dangerousPath = z.object({
  title: z.string(),
  severity: z.enum(["critical", "high", "medium", "low", "info"]),
  attackerStartingPoint: z.string(),
  path: stringList,
  affectedAssets: stringList,
  ciaImpact: ciaAxisList,
  whyDangerous: z.string(),
  evidence: z.string(),
  controlsToVerify: stringList,
});

export const riskLead = z.object({
  title: z.string(),
  severity: z.enum(["critical", "high", "medium", "low", "info"]),
  ciaImpact: ciaAxisList,
  evidence: z.string(),
  impact: z.string(),
  validationNeeded: z.string(),
  mappedFrameworks: stringList,
});

export const finding = z.object({
  title: z.string(),
  severity: z.enum(["critical", "high", "medium", "low", "info"]),
  confidence: z.enum(["proven", "likely", "possible", "scanner-lead"]),
  ciaImpact: ciaAxisList,
  affectedAssets: stringList,
  exploitScenario: z.string(),
  preconditions: z.string(),
  evidence: z.string(),
  impact: z.string(),
  rootCause: z.string(),
  frameworkMapping: stringList,
  recommendedFix: z.string(),
  verificationSteps: stringList,
  residualRisk: z.string(),
});

export const threatModelScoping = z.object({
  priorityAttackVectors: stringList,
  focusAreas: stringList,
  repositoryContext: z.string(),
  auditPriorities: stringList,
  requiredEvidence: stringList,
  outOfScope: stringList,
  assumptions: stringList,
  commitHistoryRequested: z.boolean(),
  commitHistorySince: z.string(),
  validationConcurrency: z.number(),
});

export const commandRecord = z.object({
  command: z.string(),
  purpose: z.string(),
  status: z.enum(["ran", "skipped", "missing-tool", "failed", "not-applicable"]),
  summary: z.string(),
  artifactPath: z.string(),
});

export const commitHistoryIntake = z.object({
  requested: z.boolean(),
  since: z.string(),
  repoPath: z.string(),
  isGitRepository: z.boolean(),
  commandsRun: commandRecord.array(),
  commitsReviewed: z.array(
    z.object({
      hash: z.string(),
      date: z.string(),
      subject: z.string(),
      filesChanged: stringList,
    }),
  ),
  changedFiles: stringList,
  changedSecuritySurfaces: z.array(
    z.object({
      surface: z.string(),
      files: stringList,
      reason: z.string(),
      priority: z.enum(["p0", "p1", "p2", "p3"]),
      recommendedAuditFocus: stringList,
    }),
  ),
  assumptions: stringList,
  limitations: stringList,
});

export const validationDisposition = z.enum(["keep", "downgrade", "reject", "needs-human-confirmation"]);
export const validationStatus = z.enum(["reproduced", "partially-reproduced", "not-reproduced", "blocked", "not-safe-to-validate"]);

export const findingValidationJob = z.object({
  findingId: z.string().regex(/^validate-finding-\d{3}-/, {
    message: "findingId must be the exact validation node id, not a progress/status placeholder",
  }),
  findingTitle: z.string().min(10),
  originalSeverity: z.enum(["critical", "high", "medium", "low", "info"]),
  validationStatus,
  recommendedDisposition: validationDisposition,
  confidenceAfterValidation: z.enum(["proven", "likely", "possible", "scanner-lead"]),
  ciaImpactConfirmed: ciaAxisList,
  affectedAssetsConfirmed: nonEmptyStringList,
  commandsRun: commandRecord.array().min(1),
  evidenceChecked: nonEmptyStringList,
  exactEvidence: z.array(
    z.string().regex(/(?:^|[\s`(])[\w./()[\]-]+:\d+(?:-\d+)?/, {
      message: "exactEvidence entries must contain file:line or file:start-end evidence",
    }),
  ).min(1),
  exploitabilityAssessment: z.string().min(40),
  ciaAssessment: z.string().min(40),
  falsePositiveNotes: z.string().min(10),
  environmentOrAccessBlockers: stringList,
  safetyNotes: z.string().min(20),
});

export const findingValidationSummary = z.object({
  totalManualFindings: z.number(),
  totalValidationJobs: z.number(),
  jobs: findingValidationJob.array(),
  keptFindings: stringList,
  downgradedOrRejectedFindings: stringList,
  needsHumanConfirmation: stringList,
  coverageMetrics: z.object({
    reproducedOrPartial: z.number(),
    notReproduced: z.number(),
    blockedOrUnsafe: z.number(),
    jobsWithLineEvidence: z.number(),
  }),
  limitations: stringList,
});

export const phaseEvaluation = z.object({
  phase: z.string(),
  status: z.enum(["pass", "warn", "fail"]),
  score: z.number(),
  checks: stringList,
  issues: stringList,
  replayRecommendation: z.string(),
});

export const qualityGateSchema = z.object({
  overallStatus: z.enum(["pass", "warn", "fail"]),
  overallScore: z.number(),
  phaseEvaluations: phaseEvaluation.array(),
  strongestSignals: stringList,
  improvementNotes: stringList,
  replayRecommendations: stringList,
});

export type Finding = z.infer<typeof finding>;
export type Asset = z.infer<typeof asset>;
export type Integration = z.infer<typeof integration>;
export type DangerousPath = z.infer<typeof dangerousPath>;
export type CiaImpact = z.infer<typeof ciaImpact>;
export type FindingValidationJob = z.infer<typeof findingValidationJob>;
export type FindingValidationSummary = z.infer<typeof findingValidationSummary>;
export type AnnotatedFinding = Finding & {
  validationStatus?: "not-validated" | z.infer<typeof validationStatus>;
  validationSummary?: string;
};
export type QualityGate = z.infer<typeof qualityGateSchema>;



export const methodBrief = `
Audit method to apply:
- Start with architecture and threat modeling, not scanner output.
- Build an explicit asset inventory before assigning severity: identify data, identities, credentials, databases, storage, admin surfaces, CI/CD authority, runtime systems, source-to-production paths, and third-party integrations.
- Classify every meaningful risk by the CIA triad: confidentiality, integrity, and availability. Severity must explain which assets are harmed and how.
- Identify the most dangerous paths through the system: cross-tenant data access, privilege escalation, production compromise, secret leakage, data deletion/corruption, and availability or cost abuse.
- Treat scanners as evidence generators. A scanner alert is not a finding until cyber impact is explained.
- Map issues to NIST SSDF, OWASP SAMM, OWASP ASVS, OWASP WSTG, OWASP Top 10 2025, OWASP API Top 10, OWASP CI/CD Top 10, CISA Secure by Design, Microsoft SDL, SLSA, and OpenSSF Scorecard where relevant.
- Review code, architecture, CI/CD, dependencies, secrets, deployment, runtime controls, logging, incident response, and AI-specific risks.
	- For integrations such as Supabase, Firebase, Clerk, Stripe, GitHub, Vercel, cloud providers, email, analytics, and LLM platforms, inspect local code/config evidence and record what external project settings would need direct inspection later. Do not assume external access exists.
	- For AI-generated code, treat security-sensitive code as untrusted until independently reviewed.
	- For LLM/RAG/agentic features, review prompt injection, data leakage, tool permissions, RAG ACLs, output handling, excessive agency, and unbounded consumption.
	- Use local repository evidence only during audit execution. Do not browse the web or do external research from inside the audit workflow.
	- Agent phases are read-only. Do not edit files, create files, redirect command output to files, run formatters, run autofix commands, install packages, update lockfiles, or otherwise mutate the audited repository.
	- The only allowed write in the entire workflow is the run-scoped final audit report written to scopePolicy.reportPath.
	- Never include concrete secret, token, password, key, cookie, or credential values in structured output. Redact values as [REDACTED] while preserving variable names, file paths, and line numbers.
	- Do not perform credential attacks, destructive fuzzing, exploit chaining, persistence, data exfiltration, or high-volume scans.
	- Active network scanning is allowed only when allowActiveScanning is true and a targetUrl is provided.
	`;

export const auditDepthGuidance = (mode: "quick" | "standard" | "deep") => {
  if (mode === "quick") {
    return `
Audit depth for this run: quick.
- Keep each phase bounded and evidence-driven.
- Prioritize the top externally reachable trust boundaries, secrets, authz/authn, webhooks, file handling, CI/CD, and storage/database controls.
- Prefer top 5-8 highest-impact assets, top 3-5 dangerous paths, and top 5-8 findings unless a critical pattern requires one more item.
- Do not re-read broad UI/component trees unless they touch auth, data, third-party script execution, or deployment/security configuration.
`;
  }

  if (mode === "deep") {
    return `
Audit depth for this run: deep.
- Broaden coverage beyond the highest-risk paths after core trust boundaries are reviewed.
- Include secondary business logic, operational resilience, dependency governance, logging/monitoring, incident response, and AI/future-feature risks.
- Preserve more scanner leads and human-confirmation items when evidence is incomplete but the potential blast radius is high.
`;
  }

  return `
Audit depth for this run: standard.
- Cover all major trust boundaries and high-impact assets without attempting exhaustive line-by-line review of every file.
- Favor concrete findings with direct evidence over speculative breadth.
	`;
};

export const qualityMinimums = (mode: "quick" | "standard" | "deep") => {
  if (mode === "deep") {
    return {
      assets: 6,
      components: 4,
      dataFlows: 3,
      dangerousPaths: 3,
      entryPoints: 2,
      criticalFlows: 4,
      architectureRisks: 3,
      scannerPlan: 3,
      manualReviewPlan: 3,
      evidenceCommands: 8,
      backlogItems: 4,
    };
  }

  if (mode === "quick") {
    return {
      assets: 3,
      components: 2,
      dataFlows: 2,
      dangerousPaths: 2,
      entryPoints: 1,
      criticalFlows: 2,
      architectureRisks: 1,
      scannerPlan: 2,
      manualReviewPlan: 2,
      evidenceCommands: 5,
      backlogItems: 2,
    };
  }

  return {
    assets: 4,
    components: 3,
    dataFlows: 2,
    dangerousPaths: 2,
    entryPoints: 1,
    criticalFlows: 3,
    architectureRisks: 2,
    scannerPlan: 2,
    manualReviewPlan: 2,
    evidenceCommands: 6,
    backlogItems: 3,
  };
};

export const recordsAbsence = (text: string) => /\b(no|none|not found|not detected|absent|unknown|static|library|docs-only)\b/i.test(text);

export const format = (value: unknown) => JSON.stringify(value, null, 2);

export const resolvePath = (workspaceRoot: string, value: string) =>
  isAbsolute(value) ? resolve(value) : resolve(workspaceRoot, value);

export const isInside = (root: string, candidate: string) => {
  const rel = relative(root, candidate);
  return rel === "" || (!rel.startsWith("..") && !isAbsolute(rel));
};

export const realpathForMaybeMissing = (candidate: string) => {
  let ancestor = candidate;
  while (!existsSync(ancestor)) {
    const parent = dirname(ancestor);
    if (parent === ancestor) {
      return candidate;
    }
    ancestor = parent;
  }

  return resolve(realpathSync(ancestor), relative(ancestor, candidate));
};

export const uniqueList = (items: string[]) =>
  Array.from(new Set(items.map((item) => item.trim()).filter(Boolean)));

export const boundedList = (items: string[], max: number) => uniqueList(items).slice(0, max);

export const validationConcurrency = (value: number) => Math.min(4, Math.max(1, Number.isFinite(value) ? value : 2));

export const slugifyToken = (value: string, fallback: string, maxLength = 56) =>
  value
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-|-$/g, "")
    .slice(0, maxLength) || fallback;

export const slugify = (value: string) => slugifyToken(value, "finding");

export const timestampForFilename = (date: Date) =>
  date.toISOString().replace(/[-:]/g, "").replace(".", "").replace("T", "-");

export const auditReportFilename = (runId: string, timestamp: string) =>
  `audit-report-${timestamp}-${slugifyToken(runId, "run", 48)}.md`;

export const findingValidationId = (entry: Pick<Finding, "title">, index: number) =>
  `validate-finding-${String(index + 1).padStart(3, "0")}-${slugify(entry.title)}`;

export const command = (parts: string[]) => parts.map((part) => (/\s/.test(part) ? JSON.stringify(part) : part)).join(" ");

export const runGit = (repoPath: string, args: string[], purpose: string) => {
  const gitCommand = command(["git", "-C", repoPath, ...args]);
  try {
    const output = execFileSync("git", ["-C", repoPath, ...args], {
      encoding: "utf8",
      maxBuffer: 1024 * 1024 * 6,
      stdio: ["ignore", "pipe", "pipe"],
    });

    return {
      record: {
        command: gitCommand,
        purpose,
        status: "ran" as const,
        summary: output.trim().slice(0, 4000) || "Command completed with no output.",
        artifactPath: "",
      },
      output,
    };
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    return {
      record: {
        command: gitCommand,
        purpose,
        status: "failed" as const,
        summary: message.slice(0, 4000),
        artifactPath: "",
      },
      output: "",
    };
  }
};

export const parseGitLogNameOnly = (output: string) => {
  const commits: Array<{ hash: string; date: string; subject: string; filesChanged: string[] }> = [];
  let current: { hash: string; date: string; subject: string; filesChanged: string[] } | null = null;

  for (const rawLine of output.split("\n")) {
    const line = rawLine.trim();
    if (!line) {
      continue;
    }

    const header = line.split("\t");
    if (/^[0-9a-f]{7,40}$/i.test(header[0] || "") && header.length >= 3) {
      if (current) {
        commits.push({ ...current, filesChanged: boundedList(current.filesChanged, 60) });
      }
      current = { hash: header[0], date: header[1], subject: header.slice(2).join("\t"), filesChanged: [] };
      continue;
    }

    current?.filesChanged.push(line);
  }

  if (current) {
    commits.push({ ...current, filesChanged: boundedList(current.filesChanged, 60) });
  }

  return commits;
};

export const classifyChangedSecuritySurfaces = (files: string[]) => {
  const surfaceRules: Array<{
    surface: string;
    pattern: RegExp;
    reason: string;
    priority: "p0" | "p1" | "p2" | "p3";
    recommendedAuditFocus: string[];
  }> = [
    {
      surface: "authentication and session handling",
      pattern: /(auth|session|login|logout|oauth|oidc|stack|clerk|nextauth|middleware)/i,
      reason: "Recent changes touch identity, session, or request-gating code.",
      priority: "p0",
      recommendedAuditFocus: ["auth bypass", "session validation", "redirect and callback integrity"],
    },
    {
      surface: "authorization and tenant isolation",
      pattern: /(permission|policy|role|owner|tenant|organization|workspace|admin|access)/i,
      reason: "Recent changes touch authorization, ownership, tenant, or admin semantics.",
      priority: "p0",
      recommendedAuditFocus: ["IDOR", "cross-tenant access", "privilege escalation"],
    },
    {
      surface: "database schema and migrations",
      pattern: /(schema|migration|prisma|drizzle|sql|database|db)/i,
      reason: "Recent changes touch persistent data shape or migration behavior.",
      priority: "p1",
      recommendedAuditFocus: ["data integrity", "RLS or app-side authorization", "destructive migration risk"],
    },
    {
      surface: "file storage and upload/download flows",
      pattern: /(upload|download|file|storage|bucket|s3|minio|blob|presigned|avatar|media)/i,
      reason: "Recent changes touch object storage, file metadata, or transfer paths.",
      priority: "p1",
      recommendedAuditFocus: ["object ownership", "file type validation", "storage ACLs", "cost abuse"],
    },
    {
      surface: "webhooks and third-party integrations",
      pattern: /(webhook|stripe|lemon|billing|payment|github|vercel|supabase|firebase|resend|email)/i,
      reason: "Recent changes touch inbound or outbound integration boundaries.",
      priority: "p1",
      recommendedAuditFocus: ["signature verification", "idempotency", "least privilege", "secret handling"],
    },
    {
      surface: "CI/CD, deployment, and supply chain",
      pattern: /(\.github|workflow|action|docker|vercel|netlify|deploy|build|package\.json|pnpm-lock|bun\.lock|yarn\.lock|package-lock)/i,
      reason: "Recent changes touch source-to-production or dependency surfaces.",
      priority: "p2",
      recommendedAuditFocus: ["secret exposure", "untrusted build inputs", "dependency risk", "deployment authority"],
    },
    {
      surface: "AI, LLM, and agent/tool boundaries",
      pattern: /(ai|llm|openai|anthropic|prompt|rag|embedding|vector|agent|tool)/i,
      reason: "Recent changes touch AI context, prompts, tools, or model integrations.",
      priority: "p2",
      recommendedAuditFocus: ["prompt injection", "data leakage", "tool permission boundaries", "cost abuse"],
    },
    {
      surface: "runtime availability and background jobs",
      pattern: /(cron|queue|worker|job|rate|limit|cache|redis|timeout|retry)/i,
      reason: "Recent changes touch background execution, resource controls, or availability-sensitive code.",
      priority: "p2",
      recommendedAuditFocus: ["denial of service", "retry storms", "job authorization", "resource exhaustion"],
    },
  ];

  return surfaceRules
    .map((rule) => ({ ...rule, files: boundedList(files.filter((file) => rule.pattern.test(file)), 20) }))
    .filter((rule) => rule.files.length > 0)
    .map(({ surface, files: matchedFiles, reason, priority, recommendedAuditFocus }) => ({
      surface,
      files: matchedFiles,
      reason,
      priority,
      recommendedAuditFocus,
    }));
};

export const bulletList = (items: string[]) =>
  items.length > 0 ? items.map((item) => `- ${item}`).join("\n") : "- None recorded";

export const containsUnredactedSecretValue = (text: string) =>
  /(?:[?&]|\b)(?:access_token|refresh_token|id_token|token|api[_-]?key|secret|password|signature|sig)=(?!\[(?:REDACTED|REDACTED_SECRET)\])[^&\s`'")]+/i.test(
    text,
  ) ||
  /\b[A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|PRIVATE_KEY|ACCESS_KEY|DATABASE_URL)[A-Z0-9_]*=(?![\s`'")\].,;]|$|\[REDACTED\])[^`\s'")\],;]+/.test(
    text,
  ) ||
  /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^:\s@]+:[^@\s]+@/i.test(text) ||
  /\bBearer\s+(?!<secret>|<token>|\$\{|\[REDACTED\])([A-Za-z0-9._~+/=-]{8,})/i.test(text);

export const redactSensitiveText = (text: string) =>
  text
    .replace(
      /((?:[?&]|\b)(?:access_token|refresh_token|id_token|token|api[_-]?key|secret|password|signature|sig)=)(?!\[(?:REDACTED|REDACTED_SECRET)\])[^&\s`'")]+/gi,
      "$1[REDACTED]",
    )
    .replace(
      /\b([A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|PRIVATE_KEY|ACCESS_KEY|DATABASE_URL)[A-Z0-9_]*=)(?![\s`'")\].,;]|$|\[REDACTED\])[^`\s'")\],;]+/g,
      "$1[REDACTED]",
    )
    .replace(
      /\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^:\s@]+:)[^@\s]+@/gi,
      "$1[REDACTED]@",
    )
    .replace(
      /\b(Bearer\s+)(?!<secret>|<token>|\$\{|\[REDACTED\])([A-Za-z0-9._~+/=-]{8,})/gi,
      "$1[REDACTED]",
    );

export const formatCia = (cia: CiaImpact) =>
  [
    `- Confidentiality: ${cia.confidentiality.level}. ${cia.confidentiality.risk} Evidence: ${cia.confidentiality.evidence}`,
    `- Integrity: ${cia.integrity.level}. ${cia.integrity.risk} Evidence: ${cia.integrity.evidence}`,
    `- Availability: ${cia.availability.level}. ${cia.availability.risk} Evidence: ${cia.availability.evidence}`,
  ].join("\n");

export const renderAsset = (entry: Asset) =>
  `- ${entry.name} (${entry.category}, ${entry.sensitivity}, ${entry.exposure}): ${entry.worstCaseImpact} Evidence: ${entry.evidence}`;

export const renderIntegration = (entry: Integration) =>
  `- ${entry.name} (${entry.type}): ${entry.keyRisks.join("; ") || "No key risks recorded"}. Evidence: ${entry.evidence}. External inspection: ${entry.externalInspectionNotes}`;

export const renderDangerousPath = (entry: DangerousPath) =>
  [
    `### ${entry.severity.toUpperCase()}: ${entry.title}`,
    `CIA: ${entry.ciaImpact.join(", ")}`,
    `Starting point: ${entry.attackerStartingPoint}`,
    `Path: ${entry.path.join(" -> ")}`,
    `Affected assets: ${entry.affectedAssets.join(", ")}`,
    `Why dangerous: ${entry.whyDangerous}`,
    `Evidence: ${entry.evidence}`,
    `Controls to verify:\n${bulletList(entry.controlsToVerify)}`,
  ].join("\n\n");

export const renderFinding = (entry: AnnotatedFinding) =>
  [
    `### ${entry.severity.toUpperCase()}: ${entry.title}`,
    `Confidence: ${entry.confidence}`,
    ...(entry.validationStatus
      ? [
          `Validation: ${entry.validationStatus}${entry.validationSummary ? `. ${entry.validationSummary}` : ""}`,
        ]
      : []),
    `CIA: ${entry.ciaImpact.join(", ")}`,
    `Affected assets: ${entry.affectedAssets.join(", ")}`,
    `Evidence: ${entry.evidence}`,
    `Exploit scenario: ${entry.exploitScenario}`,
    `Preconditions: ${entry.preconditions}`,
    `Impact: ${entry.impact}`,
    `Root cause: ${entry.rootCause}`,
    `Recommended fix: ${entry.recommendedFix}`,
    `Verification steps:\n${bulletList(entry.verificationSteps)}`,
    `Residual risk: ${entry.residualRisk}`,
    `Framework mapping: ${entry.frameworkMapping.join(", ")}`,
  ].join("\n\n");

export const renderValidationJob = (entry: FindingValidationJob) =>
  [
    `### ${entry.findingTitle}`,
    `Status: ${entry.validationStatus}`,
    `Disposition: ${entry.recommendedDisposition}`,
    `Confidence after validation: ${entry.confidenceAfterValidation}`,
    `CIA confirmed: ${entry.ciaImpactConfirmed.join(", ")}`,
    `Assets confirmed: ${entry.affectedAssetsConfirmed.join(", ")}`,
    `Evidence checked:\n${bulletList(entry.evidenceChecked)}`,
    `Exact evidence:\n${bulletList(entry.exactEvidence)}`,
    `Exploitability: ${entry.exploitabilityAssessment}`,
    `CIA assessment: ${entry.ciaAssessment}`,
    `False-positive notes: ${entry.falsePositiveNotes}`,
    `Blockers:\n${bulletList(entry.environmentOrAccessBlockers)}`,
    `Safety notes: ${entry.safetyNotes}`,
  ].join("\n\n");

export const renderValidationSummary = (summary: FindingValidationSummary) =>
  [
    `${summary.totalValidationJobs}/${summary.totalManualFindings} manual findings received validation jobs.`,
    `Reproduced or partial: ${summary.coverageMetrics.reproducedOrPartial}. Not reproduced: ${summary.coverageMetrics.notReproduced}. Blocked or unsafe: ${summary.coverageMetrics.blockedOrUnsafe}. Jobs with line evidence: ${summary.coverageMetrics.jobsWithLineEvidence}.`,
    "Kept findings:",
    bulletList(summary.keptFindings),
    "Downgraded or rejected findings:",
    bulletList(summary.downgradedOrRejectedFindings),
    "Needs human confirmation:",
    bulletList(summary.needsHumanConfirmation),
    "Validation limitations:",
    bulletList(summary.limitations),
    "Validation jobs:",
    summary.jobs.map(renderValidationJob).join("\n\n") || "- None recorded",
  ].join("\n\n");

export const hasLineEvidence = (text: string) => /(?:^|[\s`(])[\w./()[\]-]+:\d+(?:-\d+)?/.test(text);

export const downgradedSeverity = (severity: Finding["severity"]): Finding["severity"] => {
  const nextSeverity: Record<Finding["severity"], Finding["severity"]> = {
    critical: "high",
    high: "medium",
    medium: "low",
    low: "info",
    info: "info",
  };
  return nextSeverity[severity];
};

export const findingCategory = (entry: Pick<Finding, "title" | "evidence">) => {
  const text = `${entry.title} ${entry.evidence}`.toLowerCase();
  if (/\b(auth|authorization|access control|idor|bola|tenant|owner|permission|privilege)\b/i.test(text)) {
    return "access-control";
  }
  if (/\b(webhook|signature|hmac|replay|event id|idempotency)\b/i.test(text)) {
    return "webhook-integrity";
  }
  if (/\b(secret|token|password|credential|cookie|session|log|telemetry)\b/i.test(text)) {
    return "secret-handling";
  }
  if (/\b(upload|download|file|storage|bucket|object|presigned|attachment)\b/i.test(text)) {
    return "file-storage";
  }
  if (/\b(cron|job|worker|scheduler|admin|reconcile|background)\b/i.test(text)) {
    return "admin-job-auth";
  }
  if (/\b(migration|deploy|ci|cd|build|release|pipeline|artifact)\b/i.test(text)) {
    return "source-to-production";
  }
  if (/\b(dependency|package|lockfile|supply-chain|slsa|openssl|npm|pnpm|yarn|bun)\b/i.test(text)) {
    return "supply-chain";
  }
  if (/\b(sql injection|injection|command injection|xss|csrf|ssrf|deserialization)\b/i.test(text)) {
    return "injection-or-request-forgery";
  }
  if (/\b(ai|llm|prompt|rag|embedding|agent|tool call|model)\b/i.test(text)) {
    return "ai-boundary";
  }
  return entry.title.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
};

export const mergeValidatedFindings = (manualFindings: Finding[], _reportFindings: Finding[]) => {
  return manualFindings;
};

export const validationByTitle = (summary?: FindingValidationSummary) => {
  const byTitle = new Map<string, FindingValidationJob>();
  for (const job of summary?.jobs ?? []) {
    byTitle.set(slugify(job.findingTitle), job);
  }
  return byTitle;
};

export const applyValidationToFindings = (findings: Finding[], summary?: FindingValidationSummary): AnnotatedFinding[] => {
  const byTitle = validationByTitle(summary);
  const applied: AnnotatedFinding[] = [];

  for (const entry of findings) {
    const job = byTitle.get(slugify(entry.title));
    if (!job) {
      applied.push({
        ...entry,
        validationStatus: "not-validated",
        validationSummary: "No validation job matched this finding.",
      });
      continue;
    }

    if (job.recommendedDisposition === "reject") {
      continue;
    }

    applied.push({
      ...entry,
      severity: job.recommendedDisposition === "downgrade" ? downgradedSeverity(entry.severity) : entry.severity,
      confidence: job.confidenceAfterValidation,
      ciaImpact: job.ciaImpactConfirmed,
      affectedAssets: job.affectedAssetsConfirmed.length > 0 ? job.affectedAssetsConfirmed : entry.affectedAssets,
      validationStatus: job.validationStatus,
      validationSummary: `${job.recommendedDisposition}. ${job.exploitabilityAssessment}`,
    });
  }

  return applied;
};

export type PhaseCheck = {
  label: string;
  pass: boolean;
  issue: string;
};

export const evaluatePhase = (phase: string, checks: PhaseCheck[], replayRecommendation: string) => {
  const passed = checks.filter((check) => check.pass).length;
  const score = checks.length === 0 ? 0 : Math.round((passed / checks.length) * 100);
  const status = score >= 85 ? ("pass" as const) : score >= 60 ? ("warn" as const) : ("fail" as const);

  return {
    phase,
    status,
    score,
    checks: checks.map((check) => `${check.pass ? "PASS" : "FAIL"}: ${check.label}`),
    issues: checks.filter((check) => !check.pass).map((check) => check.issue),
    replayRecommendation: status === "pass" ? "No replay needed." : replayRecommendation,
  };
};

export const renderQualityGate = (quality: QualityGate) =>
  [
    `Overall: ${quality.overallStatus.toUpperCase()} (${quality.overallScore}/100)`,
    "Phase evaluations:",
    quality.phaseEvaluations
      .map(
        (phase) =>
          `- ${phase.phase}: ${phase.status.toUpperCase()} (${phase.score}/100). ${phase.issues.length > 0 ? phase.issues.join("; ") : "No blocking issues."}`,
      )
      .join("\n") || "- None recorded",
    "Strongest signals:",
    bulletList(quality.strongestSignals),
    "Improvement notes:",
    bulletList(quality.improvementNotes),
    "Replay recommendations:",
    bulletList(quality.replayRecommendations),
  ].join("\n\n");

export const renderMarkdownReport = (report: {
  executiveSummary: string;
  scope: string;
  assetInventory: Asset[];
  integrationInventory: Integration[];
  ciaImpactSummary: CiaImpact;
  mostDangerousPaths: DangerousPath[];
  externalInspectionPlan: Array<{
    system: string;
    reason: string;
    whatToInspect: string[];
    localEvidence: string;
    connectorOrAccessNeeded: string;
    priority: "p0" | "p1" | "p2" | "p3";
  }>;
  architectureMap: string;
  threatModelSummary: string;
  cyberImpactNarrative: string;
  findings: AnnotatedFinding[];
  prioritizedBacklog: Array<{
    priority: "p0" | "p1" | "p2" | "p3";
    workItem: string;
    rootCauseAddressed: string;
    expectedRiskReduction: string;
  }>;
  reAuditPlan: string[];
  scannerCoverage: string[];
  limitations: string[];
}, quality?: QualityGate, validation?: FindingValidationSummary) =>
  redactSensitiveText([
    "# Cyber Security Audit Report",
    "## Executive Summary",
    report.executiveSummary,
    "## Scope",
    report.scope,
    "## Architecture Inventory",
    report.architectureMap,
    "## Asset Inventory",
    report.assetInventory.map(renderAsset).join("\n") || "- None recorded",
    "## Integration Inventory",
    report.integrationInventory.map(renderIntegration).join("\n") || "- None recorded",
    "## CIA Impact Summary",
    formatCia(report.ciaImpactSummary),
    "## Most Dangerous Paths",
    report.mostDangerousPaths.map(renderDangerousPath).join("\n\n") || "- None recorded",
    ...(validation ? ["## Finding Validation", renderValidationSummary(validation)] : []),
    "## Findings",
    report.findings.map(renderFinding).join("\n\n") || "- No validated findings recorded",
    "## Prioritized Backlog",
    report.prioritizedBacklog
      .map(
        (item) =>
          `- ${item.priority}: ${item.workItem}. Root cause: ${item.rootCauseAddressed}. Risk reduction: ${item.expectedRiskReduction}`,
      )
      .join("\n") || "- None recorded",
    "## External Inspection Plan",
    report.externalInspectionPlan
      .map(
        (item) =>
          `- ${item.priority}: ${item.system}. ${item.reason} Inspect: ${item.whatToInspect.join("; ")}. Local evidence: ${item.localEvidence}. Access needed: ${item.connectorOrAccessNeeded}`,
      )
      .join("\n") || "- None recorded",
    "## Threat Model Summary",
    report.threatModelSummary,
    "## Cyber Impact Narrative",
    report.cyberImpactNarrative,
    "## Scanner Coverage",
    bulletList(report.scannerCoverage),
    "## Limitations",
    bulletList(report.limitations),
    ...(quality ? ["## Workflow Quality Gate", renderQualityGate(quality)] : []),
    "## Re-audit Plan",
    bulletList(report.reAuditPlan),
  ].join("\n\n"));


/**
 * The step shapes, unchanged from the legacy `createSmithers` registry.
 *
 * The engine no longer turns these into SQLite tables; they stay as the
 * documented contract, and `flows/cyber-schemas.ts` mirrors the ones an agent
 * fills in.
 */
export const auditSchemas = {
  input: z.object({
    repoPath: z.string().default("."),
    auditMode: z.enum(["quick", "standard", "deep"]).default("standard"),
    targetUrl: z.string().optional(),
    allowActiveScanning: z.boolean().default(false),
    allowOutOfWorkspacePaths: z.boolean().default(false),
    appProfile: z.string().optional(),
    outputDir: z.string().default(".smithers/audit-reports"),
    priorityAttackVectors: stringList.default([]),
    focusAreas: stringList.default([]),
    repositoryContext: z.string().default(""),
    scanCommitHistorySince: z.string().default(""),
    validationConcurrency: z.number().int().min(1).max(4).default(2),
  }),
  scopePolicy: z.object({
    runId: z.string(),
    workspaceRoot: z.string(),
    repoPathInput: z.string(),
    outputDirInput: z.string(),
    repoPath: z.string(),
    outputDir: z.string(),
    reportTimestamp: z.string(),
    reportFilename: z.string(),
    reportPath: z.string(),
    repoPathInsideWorkspace: z.boolean(),
    outputDirInsideWorkspace: z.boolean(),
    activeScanningAllowed: z.boolean(),
    targetUrl: z.string(),
    targetHost: z.string(),
    policySummary: z.string(),
    guardrails: stringList,
    warnings: stringList,
  }),
  threatModelScoping,
  commitHistoryIntake,
  auditIntake: z.object({
    repoPath: z.string(),
    auditMode: z.enum(["quick", "standard", "deep"]),
    targetUrl: z.string(),
    activeScanningAllowed: z.boolean(),
    projectSummary: z.string(),
    technologyStack: stringList,
    packageManagers: stringList,
    entryPoints: stringList,
    exposedSurfaces: stringList,
    dataStores: stringList,
    authModel: z.string(),
    deploymentModel: z.string(),
    ciCdSurfaces: stringList,
    sensitiveAssets: stringList,
    aiUsageSignals: stringList,
    securityDocsFound: stringList,
    assumptions: stringList,
    unknowns: stringList,
    recommendedManualFocus: stringList,
  }),
  assetArchitectureMap: z.object({
    architectureSummary: z
      .string()
      .min(40, "architectureSummary must describe the inspected system")
      .regex(/^(?!.*\b(i will|i.ll|pending|placeholder|todo)\b).+$/i, {
        message: "architectureSummary must be the completed map, not a plan or placeholder",
      }),
    assets: asset.array().min(3, "assetArchitectureMap must include multiple concrete assets"),
    components: architectureComponent.array().min(2, "assetArchitectureMap must include multiple concrete components"),
    integrations: integration.array(),
    dataFlows: z.array(
      z.object({
        name: z.string(),
        source: z.string(),
        destination: z.string(),
        data: stringList,
        trustBoundary: z.string(),
        authentication: z.string(),
        authorization: z.string(),
        confidentialityRisk: z.string(),
        integrityRisk: z.string(),
        availabilityRisk: z.string(),
        evidence: z.string(),
      }),
    ).min(2, "assetArchitectureMap must include multiple concrete data flows"),
    ciaOverview: ciaImpact.refine(
      (overview) =>
        overview.confidentiality.level !== "none" ||
        overview.integrity.level !== "none" ||
        overview.availability.level !== "none",
      { message: "assetArchitectureMap CIA overview must classify at least one axis above none" },
    ),
    mostDangerousPaths: dangerousPath.array().min(2, "assetArchitectureMap must include multiple concrete dangerous paths"),
    externalInspectionPlan: z.array(
      z.object({
        system: z.string(),
        reason: z.string(),
        whatToInspect: stringList,
        localEvidence: z.string(),
        connectorOrAccessNeeded: z.string(),
        priority: z.enum(["p0", "p1", "p2", "p3"]),
      }),
    ),
    assumptions: stringList,
    unknowns: stringList,
  }),
  assetMapQuality: phaseEvaluation,
  threatModel: z.object({
    architectureSummary: z.string(),
    components: z.array(
      z.object({
        name: z.string(),
        role: z.string(),
        trustLevel: z.string(),
        sensitiveDataHandled: stringList,
      }),
    ),
    trustBoundaries: z.array(
      z.object({
        name: z.string(),
        crossing: z.string(),
        attackerControl: z.string(),
        controlsToVerify: stringList,
      }),
    ),
    criticalFlows: z.array(
      z.object({
        name: z.string(),
        actors: stringList,
        assets: stringList,
        entryPoints: stringList,
        trustBoundaries: stringList,
        ciaImpact: ciaAxisList.min(1),
        abuseCases: stringList,
        controlsToVerify: stringList,
        riskHypothesis: z.string(),
      }),
    ),
    topArchitectureRisks: riskLead.array(),
    scannerPlan: z.array(
      z.object({
        category: z.string(),
        purpose: z.string(),
        suggestedCommands: stringList,
        activeScan: z.boolean(),
        runOnlyIf: z.string(),
      }),
    ),
    manualReviewPlan: stringList,
  }),
  automatedEvidence: z.object({
    scanLimits: stringList,
    commandsRun: z.array(
      z.object({
        command: z.string(),
        purpose: z.string(),
        status: z.enum(["ran", "skipped", "missing-tool", "failed", "not-applicable"]),
        summary: z.string(),
        artifactPath: z.string(),
      }),
    ),
    toolsMissing: stringList,
    artifactsCreated: stringList,
    scannerLeads: riskLead.array(),
    supplyChainObservations: stringList,
    ciCdObservations: stringList,
    activeScanObservations: stringList,
  }),
  manualReview: z.object({
    reviewPasses: z.array(
      z.object({
        area: z.string(),
        filesReviewed: stringList,
        observations: stringList,
        potentialFindings: riskLead.array(),
      }),
    ),
    validatedFindings: finding.array(),
    falsePositivesOrWeakLeads: stringList,
    needsHumanConfirmation: stringList,
    skippedAreas: stringList,
  }),
  findingValidationJob,
  findingValidationSummary,
  auditReport: z.object({
    executiveSummary: z.string(),
    scope: z.string(),
    reportPath: z.string(),
    artifactDirectory: z.string(),
    assetInventory: asset.array(),
    integrationInventory: integration.array(),
    ciaImpactSummary: ciaImpact,
    mostDangerousPaths: dangerousPath.array(),
    externalInspectionPlan: z.array(
      z.object({
        system: z.string(),
        reason: z.string(),
        whatToInspect: stringList,
        localEvidence: z.string(),
        connectorOrAccessNeeded: z.string(),
        priority: z.enum(["p0", "p1", "p2", "p3"]),
      }),
    ),
    architectureMap: z.string(),
    threatModelSummary: z.string(),
    cyberImpactNarrative: z.string(),
    reportMarkdown: z.string(),
    findings: finding.array(),
    prioritizedBacklog: z.array(
      z.object({
        priority: z.enum(["p0", "p1", "p2", "p3"]),
        workItem: z.string(),
        rootCauseAddressed: z.string(),
        expectedRiskReduction: z.string(),
      }),
    ),
    reAuditPlan: stringList,
    scannerCoverage: stringList,
    limitations: stringList,
  }),
  reportFile: z.object({
    reportPath: z.string(),
    artifactDirectory: z.string(),
    bytes: z.number(),
    status: z.enum(["written"]),
  }),
  qualityGate: qualityGateSchema,
};

