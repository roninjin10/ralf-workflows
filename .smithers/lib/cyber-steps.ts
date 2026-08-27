/**
 * The audit's step bodies, lifted out of the legacy `<Task>` children.
 *
 * Each was an inline closure over the render body's `ctx` and its accumulated
 * outputs. A flows action attaches its implementation separately, so each is a
 * function of one `AuditState` — the same values, carried rather than re-read
 * from an output table on every tick.
 *
 * The bodies are unchanged apart from that one substitution.
 */
import { execFileSync } from "node:child_process";
import { z } from "zod/v4";
import { existsSync, mkdirSync, realpathSync, writeFileSync } from "node:fs";
import { dirname, isAbsolute, relative, resolve } from "node:path";

import {
  applyValidationToFindings,
  architectureComponent,
  asset,
  auditDepthGuidance,
  auditReportFilename,
  boundedList,
  bulletList,
  ciaAxis,
  ciaAxisList,
  ciaImpact,
  classifyChangedSecuritySurfaces,
  command,
  commandRecord,
  commitHistoryIntake as commitHistoryIntakeSchema,
  containsUnredactedSecretValue,
  dangerousPath,
  downgradedSeverity,
  evaluatePhase,
  finding,
  findingCategory,
  findingValidationId,
  findingValidationJob,
  findingValidationSummary as findingValidationSummarySchema,
  format,
  formatCia,
  hasLineEvidence,
  impactLevel,
  integration,
  isInside,
  mergeValidatedFindings,
  methodBrief,
  nonEmptyStringList,
  parseGitLogNameOnly,
  phaseEvaluation,
  qualityGateSchema,
  qualityMinimums,
  realpathForMaybeMissing,
  recordsAbsence,
  redactSensitiveText,
  renderAsset,
  renderDangerousPath,
  renderFinding,
  renderIntegration,
  renderMarkdownReport,
  renderQualityGate,
  renderValidationJob,
  renderValidationSummary,
  resolvePath,
  riskLead,
  runGit,
  slugify,
  slugifyToken,
  stringList,
  threatModelScoping as threatModelScopingSchema,
  timestampForFilename,
  uniqueList,
  validationByTitle,
  validationConcurrency,
  validationDisposition,
  validationStatus,
} from "./cyber.ts";
import type {
  AnnotatedFinding,
  Asset,
  CiaImpact,
  DangerousPath,
  Finding,
  FindingValidationJob,
  FindingValidationSummary,
  Integration,
  PhaseCheck,
  QualityGate,
} from "./cyber.ts";

/** Everything a step may read. The legacy body read these from `ctx`. */
export interface AuditState {
  readonly input: any;
  readonly runId: string;
  readonly scopePolicy?: any;
  readonly scoping?: any;
  readonly commitHistory?: any;
  readonly intake?: any;
  readonly assetArchitectureMap?: any;
  readonly assetMapQuality?: any;
  readonly threatModel?: any;
  readonly evidence?: any;
  readonly manualReview?: any;
  readonly validationJobs?: any[];
  readonly validationSummary?: any;
  readonly auditReport?: any;
  readonly qualityGate?: any;
}

export const scopePolicy = async (state: AuditState): Promise<any> => {
  const ctx = { input: state.input, runId: state.runId };
  const {
    assetArchitectureMap, assetMapQuality, auditReport, commitHistory, evidence, intake,
    manualReview, qualityGate, scopePolicy, scoping, threatModel, validationSummary,
  } = state;
  const validationJobs = state.validationJobs ?? [];
  void ctx; void assetArchitectureMap; void assetMapQuality; void auditReport; void commitHistory;
  void evidence; void intake; void manualReview; void qualityGate; void scopePolicy; void scoping;
  void threatModel; void validationJobs; void validationSummary;

          const workspaceRoot = realpathSync(process.cwd());
          const repoPathInput = ctx.input.repoPath || ".";
          const outputDirInput = ctx.input.outputDir || ".smithers/audit-reports";
          const allowOutOfWorkspacePaths = ctx.input.allowOutOfWorkspacePaths === true;
          const repoPathCandidate = resolvePath(workspaceRoot, repoPathInput);
          if (!existsSync(repoPathCandidate)) {
            throw new Error(`Repository path does not exist: ${repoPathCandidate}`);
          }
          const repoPath = realpathSync(repoPathCandidate);
          const outputDirCandidate = resolvePath(workspaceRoot, outputDirInput);
          const outputDirPlannedReal = realpathForMaybeMissing(outputDirCandidate);
          const repoPathInsideWorkspace = isInside(workspaceRoot, repoPath);
          const outputDirInsideWorkspace = isInside(workspaceRoot, outputDirPlannedReal);
          const warnings: string[] = [];

          if (!repoPathInsideWorkspace) {
            warnings.push(`repoPath resolves outside workspaceRoot: ${repoPath}`);
          }
          if (!outputDirInsideWorkspace) {
            warnings.push(`outputDir resolves outside workspaceRoot: ${outputDirPlannedReal}`);
          }
          if ((!repoPathInsideWorkspace || !outputDirInsideWorkspace) && !allowOutOfWorkspacePaths) {
            throw new Error(
              "Unsafe audit scope: repoPath and outputDir must resolve inside the workflow workspace unless allowOutOfWorkspacePaths is true.",
            );
          }

          mkdirSync(outputDirCandidate, { recursive: true });
          const outputDirReal = realpathSync(outputDirCandidate);
          const outputDirInsideWorkspaceFinal = isInside(workspaceRoot, outputDirReal);
          if (!outputDirInsideWorkspaceFinal && !allowOutOfWorkspacePaths) {
            throw new Error(`Refusing to use outputDir outside workspaceRoot: ${outputDirReal}`);
          }
          const reportTimestamp = timestampForFilename(new Date());
          const reportFilename = auditReportFilename(ctx.runId, reportTimestamp);
          const reportPath = resolve(outputDirReal, reportFilename);
          if (!isInside(outputDirReal, reportPath)) {
            throw new Error(`Refusing to use report path outside output directory: ${reportPath}`);
          }

          const targetUrl = ctx.input.targetUrl || "";
          let targetHost = "";
          let targetUrlValid = false;
          if (targetUrl) {
            try {
              const parsedUrl = new URL(targetUrl);
              targetUrlValid = parsedUrl.protocol === "http:" || parsedUrl.protocol === "https:";
              targetHost = parsedUrl.host;
              if (!targetUrlValid) {
                warnings.push(`targetUrl must use http or https for active scanning: ${targetUrl}`);
              }
            } catch {
              warnings.push(`targetUrl is not a valid URL: ${targetUrl}`);
            }
          }

          const activeScanningAllowed =
            ctx.input.allowActiveScanning === true && targetUrl !== "" && targetUrlValid;
          if (ctx.input.allowActiveScanning === true && !activeScanningAllowed) {
            warnings.push("Active scanning was requested but disabled because targetUrl is empty or invalid.");
          }

          return {
            runId: ctx.runId,
            workspaceRoot,
            repoPathInput,
            outputDirInput,
            repoPath,
            outputDir: outputDirReal,
            reportTimestamp,
            reportFilename,
            reportPath,
            repoPathInsideWorkspace,
            outputDirInsideWorkspace: outputDirInsideWorkspaceFinal,
            activeScanningAllowed,
            targetUrl,
            targetHost,
            policySummary: activeScanningAllowed
              ? `Repo-local audit with active scanning authorized for ${targetHost}.`
              : "Repo-local audit only. Active network scanning is disabled.",
            guardrails: [
              "Use scopePolicy.repoPath as the only repository root.",
              "Agent phases are read-only and must return structured output only.",
              "The only allowed write is the run-scoped final audit report at scopePolicy.reportPath.",
              "Do not read or write outside workspaceRoot unless allowOutOfWorkspacePaths was true at preflight.",
              "Do not run active network scanning unless scopePolicy.activeScanningAllowed is true.",
              "Do not browse the web or perform external research from inside the audit workflow.",
              "Redact concrete secret values in all outputs; preserve names and line references, not raw values.",
            ],
            warnings,
          };
        
};

export const threatModelScoping = async (state: AuditState): Promise<any> => {
  const ctx = { input: state.input, runId: state.runId };
  const {
    assetArchitectureMap, assetMapQuality, auditReport, commitHistory, evidence, intake,
    manualReview, qualityGate, scopePolicy, scoping, threatModel, validationSummary,
  } = state;
  const validationJobs = state.validationJobs ?? [];
  void ctx; void assetArchitectureMap; void assetMapQuality; void auditReport; void commitHistory;
  void evidence; void intake; void manualReview; void qualityGate; void scopePolicy; void scoping;
  void threatModel; void validationJobs; void validationSummary;

            const priorityAttackVectors = boundedList(ctx.input.priorityAttackVectors ?? [], 20);
            const focusAreas = boundedList(ctx.input.focusAreas ?? [], 20);
            const repositoryContext = (ctx.input.repositoryContext ?? "").trim();
            const defaultPriorities = [
              "authn/authz bypass and IDOR",
              "tenant or ownership boundary breaks",
              "secret, credential, token, and session leakage",
              "webhook and third-party integration integrity",
              "file upload/download and object storage abuse",
              "CI/CD and source-to-production compromise",
              "availability, cost, and background-job abuse",
            ];
            const auditPriorities = boundedList(
              [...priorityAttackVectors, ...focusAreas, ...(ctx.input.appProfile ? [ctx.input.appProfile] : []), ...defaultPriorities],
              30,
            );
            const outOfScope = [
              "Patch proposal generation, remediation branches, and code editing in the audited repository.",
              "Post-fix revalidation loops.",
              "Cross-run finding feedback memory.",
              "Live external-system inspection through provider dashboards or MCP connectors.",
              ...(scopePolicy.activeScanningAllowed
                ? []
                : ["Active network scanning and live target probing are out of scope for this run."]),
            ];

            return {
              priorityAttackVectors,
              focusAreas,
              repositoryContext,
              auditPriorities,
              requiredEvidence: [
                "exact local file and line evidence for validated findings",
                "asset and CIA impact mapping for each meaningful risk",
                "architecture and trust-boundary evidence before severity assignment",
                "scanner output treated as a lead until manually validated",
                "commit-history context when scanCommitHistorySince is provided",
              ],
              outOfScope,
              assumptions: [
                "The workflow is defensive and read-only against the audited repository.",
                "External provider settings are inferred from local code/config unless explicitly connected in a later workflow version.",
                repositoryContext || "No additional repository context was supplied by the operator.",
              ],
              commitHistoryRequested: Boolean(ctx.input.scanCommitHistorySince),
              commitHistorySince: ctx.input.scanCommitHistorySince ?? "",
              validationConcurrency: validationConcurrency(ctx.input.validationConcurrency ?? 2),
            };
          
};

export const commitHistoryIntake = async (state: AuditState): Promise<any> => {
  const ctx = { input: state.input, runId: state.runId };
  const {
    assetArchitectureMap, assetMapQuality, auditReport, commitHistory, evidence, intake,
    manualReview, qualityGate, scopePolicy, scoping, threatModel, validationSummary,
  } = state;
  const validationJobs = state.validationJobs ?? [];
  void ctx; void assetArchitectureMap; void assetMapQuality; void auditReport; void commitHistory;
  void evidence; void intake; void manualReview; void qualityGate; void scopePolicy; void scoping;
  void threatModel; void validationJobs; void validationSummary;

            const since = ctx.input.scanCommitHistorySince ?? "";
            const commandsRun: Array<z.infer<typeof commandRecord>> = [];
            const revParse = runGit(
              scopePolicy.repoPath,
              ["rev-parse", "--is-inside-work-tree"],
              "Verify that commit-history scanning is running inside a git repository.",
            );
            commandsRun.push(revParse.record);
            const isGitRepository = revParse.record.status === "ran" && revParse.output.trim() === "true";

            if (!isGitRepository) {
              return {
                requested: true,
                since,
                repoPath: scopePolicy.repoPath,
                isGitRepository,
                commandsRun,
                commitsReviewed: [],
                changedFiles: [],
                changedSecuritySurfaces: [],
                assumptions: [],
                limitations: ["Commit-history scanning was requested, but the audited path is not a git repository."],
              };
            }

            const log = runGit(
              scopePolicy.repoPath,
              ["log", "--since", since, "--date=iso-strict", "--pretty=format:%H%x09%ad%x09%s", "--name-only", "--max-count=80"],
              "Review recent commits and changed files inside the requested scan window.",
            );
            commandsRun.push(log.record);

            const commitsReviewed = parseGitLogNameOnly(log.output).slice(0, 80);
            const changedFiles = boundedList(
              commitsReviewed.flatMap((commit: any) => commit.filesChanged),
              250,
            );

            if (commitsReviewed.length > 0) {
              const hashes = commitsReviewed.slice(0, 12).map((commit: any) => commit.hash);
              const showStats = runGit(
                scopePolicy.repoPath,
                ["show", "--stat", "--oneline", "--find-renames", "--find-copies", ...hashes],
                "Inspect bounded commit stats for recently changed security-relevant surfaces.",
              );
              commandsRun.push(showStats.record);

              const riskyFiles = classifyChangedSecuritySurfaces(changedFiles)
                .flatMap((surface: any) => surface.files)
                .slice(0, 6);
              if (riskyFiles.length > 0) {
                const patchHistory = runGit(
                  scopePolicy.repoPath,
                  ["log", "--since", since, "--patch", "--max-count=5", "--", ...riskyFiles],
                  "Inspect bounded patch history for the highest-risk recently changed files.",
                );
                commandsRun.push({
                  ...patchHistory.record,
                  summary:
                    patchHistory.record.status === "ran"
                      ? `Inspected patch history for ${riskyFiles.length} high-risk changed files. Raw diff omitted from structured output.`
                      : patchHistory.record.summary,
                });
              }
            }

            return {
              requested: true,
              since,
              repoPath: scopePolicy.repoPath,
              isGitRepository,
              commandsRun,
              commitsReviewed,
              changedFiles,
              changedSecuritySurfaces: classifyChangedSecuritySurfaces(changedFiles),
              assumptions: [
                "Commit-history intake is used for audit prioritization, not as a replacement for full architecture review.",
              ],
              limitations:
                commitsReviewed.length > 0
                  ? ["Only bounded commit metadata and selected patch history were inspected to keep the workflow reliable."]
                  : [`No commits were found since ${since}.`],
            };
          
};

export const assetMapQuality = async (state: AuditState): Promise<any> => {
  const ctx = { input: state.input, runId: state.runId };
  const {
    assetArchitectureMap, assetMapQuality, auditReport, commitHistory, evidence, intake,
    manualReview, qualityGate, scopePolicy, scoping, threatModel, validationSummary,
  } = state;
  const validationJobs = state.validationJobs ?? [];
  void ctx; void assetArchitectureMap; void assetMapQuality; void auditReport; void commitHistory;
  void evidence; void intake; void manualReview; void qualityGate; void scopePolicy; void scoping;
  void threatModel; void validationJobs; void validationSummary;

	            const minimums = qualityMinimums(ctx.input.auditMode ?? "standard");
	            const architectureContext = [
	              assetArchitectureMap.architectureSummary,
	              ...assetArchitectureMap.assumptions,
	              ...assetArchitectureMap.unknowns,
	            ].join(" ");
	            const nonNoneCia =
	              assetArchitectureMap.ciaOverview.confidentiality.level !== "none" ||
	              assetArchitectureMap.ciaOverview.integrity.level !== "none" ||
              assetArchitectureMap.ciaOverview.availability.level !== "none";
            const completedSummary = !/\b(i will|i.ll|pending|placeholder|todo)\b/i.test(
              assetArchitectureMap.architectureSummary,
            );
            const noPlaceholderEntries = [
              ...assetArchitectureMap.assets.map((entry: any) => `${entry.name} ${entry.evidence}`),
              ...assetArchitectureMap.components.map((entry: any) => `${entry.name} ${entry.evidence}`),
              ...assetArchitectureMap.dataFlows.map((entry: any) => `${entry.name} ${entry.evidence}`),
              ...assetArchitectureMap.mostDangerousPaths.map((entry: any) => `${entry.title} ${entry.evidence}`),
            ].every((value: any) => !/\bplaceholder\b/i.test(value));

            const evaluation = evaluatePhase(
              "asset-architecture-map",
              [
	                {
	                  label: "Asset inventory is broad enough for severity assignment",
	                  pass: assetArchitectureMap.assets.length >= minimums.assets,
	                  issue: `Asset inventory has fewer than ${minimums.assets} assets for ${ctx.input.auditMode} mode.`,
	                },
	                {
	                  label: "Architecture components identified",
	                  pass: assetArchitectureMap.components.length >= minimums.components,
	                  issue: `Architecture component inventory has fewer than ${minimums.components} components for ${ctx.input.auditMode} mode.`,
	                },
	                {
	                  label: "Integrations identified or absence recorded",
	                  pass: assetArchitectureMap.integrations.length > 0 || recordsAbsence(architectureContext),
	                  issue: "Integration inventory is empty without an explicit absence/unknown note.",
	                },
	                {
	                  label: "Data flows and trust boundaries mapped",
	                  pass: assetArchitectureMap.dataFlows.length >= minimums.dataFlows,
	                  issue: `Data-flow mapping has fewer than ${minimums.dataFlows} flows for ${ctx.input.auditMode} mode.`,
	                },
                {
                  label: "CIA overview has non-empty risk classification",
                  pass: nonNoneCia,
                  issue: "CIA overview did not classify any axis above none.",
                },
	                {
	                  label: "Most dangerous paths identified",
	                  pass: assetArchitectureMap.mostDangerousPaths.length >= minimums.dangerousPaths,
	                  issue: `Fewer than ${minimums.dangerousPaths} dangerous paths were identified for ${ctx.input.auditMode} mode.`,
	                },
	                {
	                  label: "External inspection plan produced when needed",
	                  pass: assetArchitectureMap.externalInspectionPlan.length > 0 || recordsAbsence(architectureContext),
	                  issue: "External inspection plan is missing without an explicit no-external-systems note.",
	                },
                {
                  label: "Output is completed evidence, not a plan or placeholder",
                  pass: completedSummary && noPlaceholderEntries,
                  issue: "Asset map appears to contain planning or placeholder output.",
                },
              ],
              "Retry asset-architecture-map; do not proceed with threat modeling until assets, flows, and CIA map are complete.",
            );

            if (evaluation.status === "fail") {
              throw new Error(`Asset architecture map failed quality gate: ${evaluation.issues.join("; ")}`);
            }

            return evaluation;
          
};

export const findingValidationSummary = async (state: AuditState): Promise<any> => {
  const ctx = { input: state.input, runId: state.runId };
  const {
    assetArchitectureMap, assetMapQuality, auditReport, commitHistory, evidence, intake,
    manualReview, qualityGate, scopePolicy, scoping, threatModel, validationSummary,
  } = state;
  const validationJobs = state.validationJobs ?? [];
  void ctx; void assetArchitectureMap; void assetMapQuality; void auditReport; void commitHistory;
  void evidence; void intake; void manualReview; void qualityGate; void scopePolicy; void scoping;
  void threatModel; void validationJobs; void validationSummary;

            const jobs = validationJobs
              .map((job: any) => job.result)
              .filter((job: any): job is FindingValidationJob => job !== undefined);
            const jobsWithLineEvidence = jobs.filter((job: any) =>
              job.exactEvidence.some((line: any) => hasLineEvidence(line)),
            ).length;

            return {
              totalManualFindings: manualReview.validatedFindings.length,
              totalValidationJobs: jobs.length,
              jobs,
              keptFindings: jobs
                .filter((job: any) => job.recommendedDisposition === "keep")
                .map((job: any) => job.findingTitle),
              downgradedOrRejectedFindings: jobs
                .filter((job: any) => job.recommendedDisposition === "downgrade" || job.recommendedDisposition === "reject")
                .map((job: any) => `${job.recommendedDisposition}: ${job.findingTitle}`),
              needsHumanConfirmation: jobs
                .filter((job: any) => job.recommendedDisposition === "needs-human-confirmation")
                .map((job: any) => job.findingTitle),
              coverageMetrics: {
                reproducedOrPartial: jobs.filter((job: any) => job.validationStatus === "reproduced" || job.validationStatus === "partially-reproduced",
                ).length,
                notReproduced: jobs.filter((job: any) => job.validationStatus === "not-reproduced").length,
                blockedOrUnsafe: jobs.filter((job: any) => job.validationStatus === "blocked" || job.validationStatus === "not-safe-to-validate",
                ).length,
                jobsWithLineEvidence,
              },
              limitations:
                jobs.length === manualReview.validatedFindings.length
                  ? []
                  : [
                      `Validation job count (${jobs.length}) did not match manual finding count (${manualReview.validatedFindings.length}).`,
                    ],
            };
          
};

export const qualityGate = async (state: AuditState): Promise<any> => {
  const ctx = { input: state.input, runId: state.runId };
  const {
    assetArchitectureMap, assetMapQuality, auditReport, commitHistory, evidence, intake,
    manualReview, qualityGate, scopePolicy, scoping, threatModel, validationSummary,
  } = state;
  const validationJobs = state.validationJobs ?? [];
  void ctx; void assetArchitectureMap; void assetMapQuality; void auditReport; void commitHistory;
  void evidence; void intake; void manualReview; void qualityGate; void scopePolicy; void scoping;
  void threatModel; void validationJobs; void validationSummary;

	            const minimums = qualityMinimums(ctx.input.auditMode ?? "standard");
	            const mergedFindings = applyValidationToFindings(
	              mergeValidatedFindings(manualReview.validatedFindings, auditReport.findings),
	              validationSummary,
	            );
            const manualFindingCategories = new Set(manualReview.validatedFindings.map(findingCategory));
            const reportFindingCategories = new Set(auditReport.findings.map(findingCategory));
            const reportOnlyFindings = auditReport.findings.filter((entry: any) => !manualFindingCategories.has(findingCategory(entry)),
            );
            const reportPreview = renderMarkdownReport(
              { ...auditReport, findings: mergedFindings },
              undefined,
              validationSummary,
            );
            const manualLineEvidenceCount = manualReview.validatedFindings.filter((entry: any) =>
              hasLineEvidence(entry.evidence),
            ).length;
            const mergedLineEvidenceCount = mergedFindings.filter((entry: any) =>
              hasLineEvidence(entry.evidence),
            ).length;
            const validationLineEvidenceCount = validationSummary.jobs.filter((job: any) =>
              job.exactEvidence.some((line: any) => hasLineEvidence(line)),
            ).length;
            const rejectedValidationCount = validationSummary.jobs.filter((job: any) => job.recommendedDisposition === "reject",
            ).length;
            const activeScanSkipped =
              !scopePolicy.activeScanningAllowed &&
              evidence.commandsRun.some((command: any) =>
                  command.status === "skipped" &&
                  /nuclei|zap|testssl/i.test(command.command + command.summary),
              );
	            const nonNoneCia =
	              assetArchitectureMap.ciaOverview.confidentiality.level !== "none" ||
	              assetArchitectureMap.ciaOverview.integrity.level !== "none" ||
	              assetArchitectureMap.ciaOverview.availability.level !== "none";
	            const architectureContext = [
	              assetArchitectureMap.architectureSummary,
	              ...assetArchitectureMap.assumptions,
	              ...assetArchitectureMap.unknowns,
	              intake.projectSummary,
	              intake.authModel,
	              intake.deploymentModel,
	              ...intake.unknowns,
	            ].join(" ");
	            const scannerAvailabilityRecorded =
	              evidence.toolsMissing.length > 0 ||
	              evidence.commandsRun.some((entry: any) => /which|command -v|tool|scanner|availability/i.test(`${entry.command} ${entry.purpose} ${entry.summary}`));

	            const phaseEvaluations = [
              evaluatePhase(
                "scope-policy",
                [
                  {
                    label: "Repository path exists and was resolved before agent execution",
                    pass: existsSync(scopePolicy.repoPath),
                    issue: `Repository path does not exist: ${scopePolicy.repoPath}`,
                  },
                  {
                    label: "Output directory remains inside workflow workspace",
                    pass: scopePolicy.outputDirInsideWorkspace,
                    issue: "Output directory is outside the workflow workspace.",
                  },
                  {
                    label: "Agent guardrails explicitly require read-only structured output",
                    pass: scopePolicy.guardrails.some((guardrail: any) => /read-only/i.test(guardrail)),
                    issue: "Scope policy did not include an explicit read-only guardrail.",
                  },
                  {
                    label: "Active scanning is disabled unless explicitly authorized with a valid target",
                    pass: !ctx.input.allowActiveScanning || scopePolicy.activeScanningAllowed,
                    issue: "Active scanning was requested but the scope policy could not authorize it.",
                  },
                ],
                "Fix input scope and rerun from scope-policy.",
              ),
              evaluatePhase(
                "threat-model-scoping",
                [
                  {
                    label: "Operator scoping normalized into audit priorities",
                    pass: scoping.auditPriorities.length >= 5,
                    issue: "Threat-model scoping produced too few audit priorities.",
                  },
                  {
                    label: "Out-of-scope boundaries are explicit",
                    pass: scoping.outOfScope.length >= 3,
                    issue: "Threat-model scoping did not capture enough out-of-scope boundaries.",
                  },
                  {
                    label: "Evidence expectations are explicit",
                    pass: scoping.requiredEvidence.length >= 4,
                    issue: "Threat-model scoping did not capture evidence expectations.",
                  },
                ],
                "Retry threat-model-scoping to normalize operator priorities and out-of-scope boundaries.",
              ),
              ...(ctx.input.scanCommitHistorySince && commitHistory
                ? [
                    evaluatePhase(
                      "commit-history-intake",
                      [
                        {
                          label: "Commit-history request was handled",
                          pass: commitHistory.requested && commitHistory.commandsRun.length >= 1,
                          issue: "Commit-history intake did not record the requested scan attempt.",
                        },
                        {
                          label: "Git repository inspected or limitation recorded",
                          pass:
                            commitHistory.isGitRepository ||
                            commitHistory.limitations.some((item: any) => /not a git repository/i.test(item)),
                          issue: "Commit-history intake did not inspect git state or record a non-git limitation.",
                        },
                        {
                          label: "Commit-history commands were recorded when git metadata exists",
                          pass: !commitHistory.isGitRepository || commitHistory.commandsRun.length >= 2,
                          issue: "Commit-history intake recorded too few git commands.",
                        },
                        {
                          label: "Changed files or explicit no-commit limitation recorded",
                          pass:
                            !commitHistory.isGitRepository ||
                            commitHistory.changedFiles.length > 0 ||
                            commitHistory.limitations.length > 0,
                          issue: "Commit-history intake did not record changed files or a no-commit limitation.",
                        },
                        {
                          label: "Changed security surfaces classified when changed files exist",
                          pass: commitHistory.changedFiles.length === 0 || commitHistory.changedSecuritySurfaces.length > 0,
                          issue: "Commit-history intake did not classify changed security surfaces.",
                        },
                      ],
                      "Retry commit-history-intake with bounded git log/show inspection.",
                    ),
                  ]
                : []),
              evaluatePhase(
                "audit-intake",
                [
	                  {
	                    label: "Technology stack identified",
	                    pass: intake.technologyStack.length >= 1 || recordsAbsence(architectureContext),
	                    issue: "Technology stack inventory is empty without an explicit absence/unknown note.",
	                  },
	                  {
	                    label: "Entry points identified",
	                    pass: intake.entryPoints.length >= minimums.entryPoints || recordsAbsence(architectureContext),
	                    issue: `Entry point inventory has fewer than ${minimums.entryPoints} entries without an explicit absence/unknown note.`,
	                  },
	                  {
	                    label: "Data stores identified or absence recorded",
	                    pass: intake.dataStores.length > 0 || recordsAbsence(architectureContext),
	                    issue: "No data stores were identified and no explicit absence/unknown note was recorded.",
	                  },
                  {
                    label: "Auth and deployment models summarized",
                    pass: intake.authModel.trim().length > 0 && intake.deploymentModel.trim().length > 0,
                    issue: "Auth or deployment model summary is missing.",
                  },
                  {
                    label: "Manual focus list generated",
                    pass: intake.recommendedManualFocus.length >= 3,
                    issue: "Manual-review focus list is too thin.",
                  },
                ],
                "Retry audit-intake with stronger repository inventory instructions.",
              ),
              evaluatePhase(
                "asset-architecture-map",
                [
	                  {
	                    label: "Asset inventory is broad enough for severity assignment",
	                    pass: assetArchitectureMap.assets.length >= minimums.assets,
	                    issue: `Asset inventory has fewer than ${minimums.assets} assets for ${ctx.input.auditMode} mode.`,
	                  },
	                  {
	                    label: "Architecture components identified",
	                    pass: assetArchitectureMap.components.length >= minimums.components,
	                    issue: `Architecture component inventory has fewer than ${minimums.components} components for ${ctx.input.auditMode} mode.`,
	                  },
	                  {
	                    label: "Integrations identified or absence recorded",
	                    pass: assetArchitectureMap.integrations.length > 0 || recordsAbsence(architectureContext),
	                    issue: "Integration inventory is empty without an explicit absence/unknown note.",
	                  },
	                  {
	                    label: "Data flows and trust boundaries mapped",
	                    pass: assetArchitectureMap.dataFlows.length >= minimums.dataFlows,
	                    issue: `Data-flow mapping has fewer than ${minimums.dataFlows} flows for ${ctx.input.auditMode} mode.`,
	                  },
                  {
                    label: "CIA overview has non-empty risk classification",
                    pass: nonNoneCia,
                    issue: "CIA overview did not classify any axis above none.",
                  },
	                  {
	                    label: "Most dangerous paths identified",
	                    pass: assetArchitectureMap.mostDangerousPaths.length >= minimums.dangerousPaths,
	                    issue: `Fewer than ${minimums.dangerousPaths} dangerous paths were identified for ${ctx.input.auditMode} mode.`,
	                  },
	                  {
	                    label: "External inspection plan produced when needed",
	                    pass: assetArchitectureMap.externalInspectionPlan.length > 0 || recordsAbsence(architectureContext),
	                    issue: "External inspection plan is missing without an explicit no-external-systems note.",
	                  },
                ],
                "Retry asset-architecture-map; do not proceed with threat modeling until assets, flows, and CIA map are complete.",
              ),
              evaluatePhase(
                "threat-model",
                [
	                  {
	                    label: "Trust boundaries identified",
	                    pass: threatModel.trustBoundaries.length >= Math.min(3, minimums.criticalFlows),
	                    issue: "Threat model has too few trust boundaries for the selected audit mode.",
	                  },
	                  {
	                    label: "Critical flows identified",
	                    pass: threatModel.criticalFlows.length >= minimums.criticalFlows,
	                    issue: `Threat model has fewer than ${minimums.criticalFlows} critical flows for ${ctx.input.auditMode} mode.`,
	                  },
                  {
                    label: "Every critical flow has CIA impact",
                    pass: threatModel.criticalFlows.every((flow: any) => flow.ciaImpact.length > 0),
                    issue: "At least one critical flow lacks CIA impact.",
                  },
	                  {
	                    label: "Architecture risks generated",
	                    pass: threatModel.topArchitectureRisks.length >= minimums.architectureRisks,
	                    issue: `Threat model has fewer than ${minimums.architectureRisks} top architecture risks for ${ctx.input.auditMode} mode.`,
	                  },
	                  {
	                    label: "Scanner plan generated",
	                    pass: threatModel.scannerPlan.length >= minimums.scannerPlan,
	                    issue: `Scanner plan has fewer than ${minimums.scannerPlan} entries for ${ctx.input.auditMode} mode.`,
	                  },
	                  {
	                    label: "Manual-review plan generated",
	                    pass: threatModel.manualReviewPlan.length >= minimums.manualReviewPlan,
	                    issue: `Manual-review plan has fewer than ${minimums.manualReviewPlan} entries for ${ctx.input.auditMode} mode.`,
	                  },
                ],
                "Retry threat-model using the completed asset map and requiring critical-flow coverage.",
              ),
              evaluatePhase(
                "automated-evidence",
                [
	                  {
	                    label: "Evidence command coverage is sufficient",
	                    pass: evidence.commandsRun.length >= minimums.evidenceCommands,
	                    issue: `Automated evidence ran fewer than ${minimums.evidenceCommands} commands for ${ctx.input.auditMode} mode.`,
	                  },
	                  {
	                    label: "Scanner availability is explicitly handled",
	                    pass: scannerAvailabilityRecorded,
	                    issue: "Scanner availability was not recorded.",
	                  },
                  {
                    label: "No artifacts were created by read-only evidence collection",
                    pass: evidence.artifactsCreated.length === 0,
                    issue: "Automated evidence reported created artifacts.",
                  },
	                  {
	                    label: "Active scans are skipped when unauthorized",
	                    pass: scopePolicy.activeScanningAllowed || !ctx.input.allowActiveScanning || activeScanSkipped,
	                    issue: "Unauthorized active scan skips were not recorded.",
	                  },
                  {
                    label: "Scanner leads preserve CIA impact",
                    pass: evidence.scannerLeads.every((lead: any) => lead.ciaImpact.length > 0),
                    issue: "At least one scanner lead lacks CIA impact.",
                  },
                ],
                "Retry automated-evidence and require command/tool coverage plus explicit skip records.",
              ),
              evaluatePhase(
                "manual-review",
                [
                  {
                    label: "Manual review passes cover multiple risk areas",
                    pass: manualReview.reviewPasses.length >= 3,
                    issue: "Manual review covered too few distinct areas.",
                  },
	                  {
	                    label: "Manual review resolved findings or recorded why none were validated",
	                    pass:
	                      manualReview.validatedFindings.length > 0 ||
	                      manualReview.needsHumanConfirmation.length > 0 ||
	                      manualReview.falsePositivesOrWeakLeads.length > 0 ||
	                      manualReview.skippedAreas.length > 0,
	                    issue: "Manual review produced no findings, weak leads, human-confirmation items, or skipped-area explanation.",
	                  },
                  {
                    label: "Validated findings include affected assets and CIA impact",
                    pass: manualReview.validatedFindings.every((entry: any) => entry.affectedAssets.length > 0 && entry.ciaImpact.length > 0,
                    ),
                    issue: "At least one validated finding lacks affected assets or CIA impact.",
                  },
	                  {
	                    label: "Validated findings preserve line-level evidence",
	                    pass:
	                      manualReview.validatedFindings.length === 0 ||
	                      manualLineEvidenceCount / manualReview.validatedFindings.length >= 0.8,
	                    issue: "Fewer than 80% of validated findings include line-level evidence.",
	                  },
	                  {
	                    label: "Unconfirmed leads are separated from proven findings",
	                    pass:
	                      manualReview.needsHumanConfirmation.length > 0 ||
	                      manualReview.falsePositivesOrWeakLeads.length > 0 ||
	                      manualReview.validatedFindings.length === 0,
	                    issue: "Manual review did not record weak leads or human-confirmation items.",
	                  },
                ],
                "Retry manual-review with explicit line-evidence and confidence-separation requirements.",
              ),
              evaluatePhase(
                "finding-validation",
                [
                  {
                    label: "Every manual validated finding received a validation job",
                    pass: validationSummary.totalValidationJobs === manualReview.validatedFindings.length,
                    issue: "Validation job count does not match manual validated finding count.",
                  },
                  {
                    label: "Validation jobs preserve line-level evidence",
                    pass:
                      validationSummary.totalValidationJobs === 0 ||
                      validationLineEvidenceCount / validationSummary.totalValidationJobs >= 0.8,
                    issue: "Fewer than 80% of validation jobs include line-level evidence.",
                  },
                  {
                    label: "Validation jobs make an explicit disposition",
                    pass: validationSummary.jobs.every((job: any) => job.recommendedDisposition.length > 0),
                    issue: "At least one validation job lacks a disposition.",
                  },
                  {
                    label: "Validation confirms CIA impact",
                    pass: validationSummary.jobs.every((job: any) => job.ciaImpactConfirmed.length > 0),
                    issue: "At least one validation job lacks CIA impact confirmation.",
                  },
                  {
                    label: "Rejected or blocked findings are separated from kept findings",
                    pass:
                      validationSummary.downgradedOrRejectedFindings.length > 0 ||
                      validationSummary.needsHumanConfirmation.length > 0 ||
                      validationSummary.keptFindings.length === validationSummary.totalValidationJobs,
                    issue: "Validation summary did not separate kept, downgraded, rejected, or human-confirmation findings.",
                  },
                ],
                "Retry finding validation jobs with explicit falsification, line evidence, and disposition requirements.",
              ),
              evaluatePhase(
                "audit-report",
                [
                  {
                    label: "Report covers the manual validated finding set",
                    pass: manualReview.validatedFindings.every((entry: any) =>
                      reportFindingCategories.has(findingCategory(entry)),
                    ),
                    issue: "Report findings do not cover every manual-review finding category.",
                  },
                  {
                    label: "Report does not introduce unvalidated primary findings",
                    pass: reportOnlyFindings.length === 0,
                    issue: `Report introduced ${reportOnlyFindings.length} finding(s) that were not validated.`,
                  },
                  {
                    label: "Validated report retains all non-rejected manual findings",
                    pass: mergedFindings.length + rejectedValidationCount >= manualReview.validatedFindings.length,
                    issue: "Deterministic report merge dropped manual-review findings without validation rejection.",
                  },
	                  {
	                    label: "Merged report findings preserve line-level evidence where available",
	                    pass: mergedFindings.length === 0 || mergedLineEvidenceCount / mergedFindings.length >= 0.6,
	                    issue: "Merged report findings have insufficient line-level evidence.",
	                  },
	                  {
	                    label: "Prioritized backlog is actionable",
	                    pass: auditReport.prioritizedBacklog.length >= minimums.backlogItems,
	                    issue: `Prioritized backlog has fewer than ${minimums.backlogItems} items for ${ctx.input.auditMode} mode.`,
	                  },
	                  {
	                    label: "Scanner coverage and limitations are present",
                    pass: auditReport.scannerCoverage.length > 0 && auditReport.limitations.length > 0,
                    issue: "Scanner coverage or limitations are missing.",
                  },
	                  {
	                    label: "External inspection plan is preserved when needed",
	                    pass: auditReport.externalInspectionPlan.length > 0 || recordsAbsence(architectureContext),
	                    issue: "External inspection plan is missing from final report object without an explicit no-external-systems note.",
	                  },
                  {
                    label: "Deterministic report redacts secret-like values",
                    pass: !containsUnredactedSecretValue(reportPreview),
                    issue: "Rendered report still contains unredacted secret-like values.",
                  },
                  {
                    label: "Validation summary is available for final reporting",
                    pass: validationSummary.totalValidationJobs === manualReview.validatedFindings.length,
                    issue: "Final report does not have complete validation job coverage.",
                  },
                ],
                "Retry audit-report and deterministic report write; preserve manual evidence and structured limitations.",
              ),
            ];

            const overallScore = Math.round(
              phaseEvaluations.reduce((sum: any, phase: any) => sum + phase.score, 0) / phaseEvaluations.length,
            );
            const overallStatus =
              overallScore >= 85 ? ("pass" as const) : overallScore >= 60 ? ("warn" as const) : ("fail" as const);
            const replayRecommendations = phaseEvaluations
              .filter((phase: any) => phase.status !== "pass")
              .map((phase: any) => `${phase.phase}: ${phase.replayRecommendation}`);

            return {
              overallStatus,
              overallScore,
              phaseEvaluations,
              strongestSignals: [
                `${assetArchitectureMap.assets.length} assets, ${assetArchitectureMap.components.length} components, ${assetArchitectureMap.integrations.length} integrations, and ${assetArchitectureMap.dataFlows.length} data flows mapped.`,
                `${evidence.commandsRun.length} read-only evidence commands recorded; ${evidence.toolsMissing.length} scanner tools unavailable and recorded.`,
                `${manualReview.validatedFindings.length} validated findings with ${manualLineEvidenceCount} line-evidence-backed findings.`,
                `${validationSummary.totalValidationJobs} finding validation jobs completed with ${validationLineEvidenceCount} line-evidence-backed validation outputs.`,
                `${mergedFindings.length} final findings rendered from manual-review findings after applying validation disposition and severity adjustments.`,
              ],
              improvementNotes: [
                "Manual-review findings are treated as canonical for evidence-rich vulnerability details.",
                "Finding validation jobs independently try to falsify each manual finding before it reaches the final report.",
                "Unvalidated governance, dependency, telemetry, and external-control concerns stay in the inspection plan, limitations, backlog, or re-audit plan instead of primary findings.",
                "The quality gate is deterministic and can be used to decide whether to retry a weak phase before accepting the final report.",
              ],
              replayRecommendations:
                replayRecommendations.length > 0 ? replayRecommendations : ["No targeted replay recommended."],
            };
          
};

export const writeReportFile = async (state: AuditState): Promise<any> => {
  const ctx = { input: state.input, runId: state.runId };
  const {
    assetArchitectureMap, assetMapQuality, auditReport, commitHistory, evidence, intake,
    manualReview, qualityGate, scopePolicy, scoping, threatModel, validationSummary,
  } = state;
  const validationJobs = state.validationJobs ?? [];
  void ctx; void assetArchitectureMap; void assetMapQuality; void auditReport; void commitHistory;
  void evidence; void intake; void manualReview; void qualityGate; void scopePolicy; void scoping;
  void threatModel; void validationJobs; void validationSummary;

            const reportPath = scopePolicy.reportPath;
            if (!isInside(scopePolicy.outputDir, reportPath)) {
              throw new Error(`Refusing to write report outside output directory: ${reportPath}`);
            }

            mkdirSync(scopePolicy.outputDir, { recursive: true });
            const mergedReport = {
              ...auditReport,
              findings: applyValidationToFindings(
                mergeValidatedFindings(manualReview?.validatedFindings ?? [], auditReport.findings),
                validationSummary,
              ),
            };
            const markdown = renderMarkdownReport(mergedReport, qualityGate, validationSummary);
            const content = `${markdown.trim()}\n`;
            writeFileSync(reportPath, content, "utf8");

            return {
              reportPath,
              artifactDirectory: scopePolicy.outputDir,
              bytes: Buffer.byteLength(content, "utf8"),
              status: "written" as const,
            };
          
};

export const auditIntakePrompt = (state: AuditState): string => {
  const ctx = { input: state.input, runId: state.runId };
  const {
    assetArchitectureMap, assetMapQuality, auditReport, commitHistory, evidence, intake,
    manualReview, qualityGate, scopePolicy, scoping, threatModel, validationSummary,
  } = state;
  const validationJobs = state.validationJobs ?? [];
  void ctx; void assetArchitectureMap; void assetMapQuality; void auditReport; void commitHistory;
  void evidence; void intake; void manualReview; void qualityGate; void scopePolicy; void scoping;
  void threatModel; void validationJobs; void validationSummary;
  return `
You are doing the intake phase for a defensive cyber security audit workflow.

${methodBrief}
${auditDepthGuidance(ctx.input.auditMode)}

Scope policy from the preflight compute step:
${format(scopePolicy)}

Threat-model scoping from the operator:
${format(scoping)}

Commit-history intake:
${commitHistory ? format(commitHistory) : "Commit-history scanning was not requested for this run."}

Workflow input:
${format(ctx.input)}

Work to perform:
1. Inspect the repository at scopePolicy.repoPath without modifying it.
2. Identify languages, frameworks, package managers, lockfiles, build systems, CI/CD files, container/IaC files, deployment clues, auth providers, data stores, exposed routes, API specs, admin surfaces, and AI/LLM/agent usage signals.
3. Read existing security docs, architecture docs, README files, CI files, package manifests, and obvious entry points.
4. Reflect the scoping priorities and any recent commit-history security surfaces in recommendedManualFocus.
5. Produce a concise intake object. Use scopePolicy.repoPath as repoPath, scopePolicy.targetUrl as targetUrl, and scopePolicy.activeScanningAllowed as activeScanningAllowed. Use empty strings or arrays for unknowns; do not invent facts.

Operational guidance:
- Prefer rg, rg --files, git, sed, package manifests, config files, and route definitions.
- Keep intake shallow. Do not perform deep manual code review in this phase; defer detailed line-by-line review to manual-review.
- Sample representative files and small snippets instead of dumping whole source trees. If a file is large, read targeted sections only.
- Do not install tools or run active scans in this phase.
- Do not create artifacts or write files in this phase. Return structured output only.
`
};

export const assetArchitectureMapPrompt = (state: AuditState): string => {
  const ctx = { input: state.input, runId: state.runId };
  const {
    assetArchitectureMap, assetMapQuality, auditReport, commitHistory, evidence, intake,
    manualReview, qualityGate, scopePolicy, scoping, threatModel, validationSummary,
  } = state;
  const validationJobs = state.validationJobs ?? [];
  void ctx; void assetArchitectureMap; void assetMapQuality; void auditReport; void commitHistory;
  void evidence; void intake; void manualReview; void qualityGate; void scopePolicy; void scoping;
  void threatModel; void validationJobs; void validationSummary;
  return `
You are building the asset, architecture, integration, CIA, and dangerous-path map for a defensive cyber security audit.

${methodBrief}
${auditDepthGuidance(ctx.input.auditMode)}

Scope policy:
${format(scopePolicy)}

Threat-model scoping:
${format(scoping)}

Commit-history intake:
${commitHistory ? format(commitHistory) : "Commit-history scanning was not requested for this run."}

Workflow input:
${format(ctx.input)}

Audit intake:
${format(intake)}

Work to perform:
1. Inspect local repository evidence only. Use README/docs, package manifests, env examples, DB schemas/migrations, route definitions, auth middleware, storage code, CI/CD files, deployment config, webhook handlers, and integration SDK usage.
2. Produce a concrete asset inventory. Include data, identities, credentials, sessions/tokens, databases, storage buckets, admin surfaces, CI/CD authority, source code, build artifacts, runtime systems, AI context, and third-party integration assets when present.
3. Produce an architecture inventory. Name frontend, API/backend, database, auth provider, storage, queues/workers, jobs, deployment/runtime, CI/CD, and third-party systems. Capture evidence for each component; do not invent missing systems.
4. Map important data flows and trust boundaries. For each flow, explain authentication, authorization, and confidentiality/integrity/availability risk.
5. Build a CIA overview for the whole system. Be explicit about what could leak, what could be modified or forged, and what could be degraded or destroyed.
6. Rank the most dangerous paths through the system. Focus on cross-user or cross-tenant data access, privilege escalation, production compromise, secret leakage, data deletion/corruption, payment or webhook abuse, AI tool abuse, and availability/cost abuse.
7. Build an externalInspectionPlan for systems that cannot be fully audited from local repo evidence. Example: if Supabase is detected, record that later direct inspection should check RLS policies, auth settings, storage bucket ACLs, Edge Functions, exposed RPCs, service role key handling, and database roles. Do not attempt live connector/MCP inspection in this workflow version.

Output expectations:
- Every asset and component needs evidence.
	- Return the completed architecture map, not a plan for how you will inspect it.
	- Do not emit any JSON or structured object until the repository inspection is complete; intermediate progress messages that match the output schema can be captured as final output.
	- Do not return placeholder values such as "placeholder", "pending", empty inventories, or zero CIA impact after saying you will inspect.
	- Scale coverage to the repository. Small libraries, static sites, and clean repos should be mapped honestly instead of padded with invented integrations or assets.
	- For larger standard and deep application audits, use the intake evidence to produce enough coverage for downstream threat modeling: aim for 4-8 assets, 3-5 components, integrations when present, 2-4 data flows, and 2-3 dangerous paths.
	- Mark uncertainty in unknowns instead of guessing.
	- Use empty arrays where a category is not present.
	`
};

export const threatModelPrompt = (state: AuditState): string => {
  const ctx = { input: state.input, runId: state.runId };
  const {
    assetArchitectureMap, assetMapQuality, auditReport, commitHistory, evidence, intake,
    manualReview, qualityGate, scopePolicy, scoping, threatModel, validationSummary,
  } = state;
  const validationJobs = state.validationJobs ?? [];
  void ctx; void assetArchitectureMap; void assetMapQuality; void auditReport; void commitHistory;
  void evidence; void intake; void manualReview; void qualityGate; void scopePolicy; void scoping;
  void threatModel; void validationJobs; void validationSummary;
  return `
You are doing the architecture and threat-modeling phase for a defensive cyber security audit.

${methodBrief}
${auditDepthGuidance(ctx.input.auditMode)}

Scope policy:
${format(scopePolicy)}

Threat-model scoping:
${format(scoping)}

Commit-history intake:
${commitHistory ? format(commitHistory) : "Commit-history scanning was not requested for this run."}

Workflow input:
${format(ctx.input)}

Audit intake:
${format(intake)}

Asset and architecture map:
${format(assetArchitectureMap)}

Work to perform:
1. Build a concise threat model from the intake, the asset/architecture map, and any additional repo inspection needed.
2. Identify components, trust boundaries, sensitive data, user roles, service identities, privileged flows, tenant boundaries, integrations, and source-to-production paths.
3. Create critical flows for the highest-impact areas: authentication, authorization, tenant isolation, admin actions, payment or data-export flows, file handling, webhooks, background jobs, CI/CD publishing, deployment, and AI tool usage if present.
4. For each critical flow, produce realistic abuse cases, controls to verify, affected assets, and CIA impact.
5. Produce a scanner plan that is safe by default. Active network commands must be marked activeScan=true and run only if scopePolicy.activeScanningAllowed is true.

Do not reduce this to a generic checklist. Tie risks to this repository's actual architecture and evidence.
Avoid broad line-by-line code review in this phase; only inspect code to clarify architecture or produce flow evidence. Manual-review is responsible for detailed line-level validation.
`
};

export const automatedEvidencePrompt = (state: AuditState): string => {
  const ctx = { input: state.input, runId: state.runId };
  const {
    assetArchitectureMap, assetMapQuality, auditReport, commitHistory, evidence, intake,
    manualReview, qualityGate, scopePolicy, scoping, threatModel, validationSummary,
  } = state;
  const validationJobs = state.validationJobs ?? [];
  void ctx; void assetArchitectureMap; void assetMapQuality; void auditReport; void commitHistory;
  void evidence; void intake; void manualReview; void qualityGate; void scopePolicy; void scoping;
  void threatModel; void validationJobs; void validationSummary;
  return `
You are collecting automated evidence for a defensive cyber security audit.

${methodBrief}
${auditDepthGuidance(ctx.input.auditMode)}

Scope policy:
${format(scopePolicy)}

Threat-model scoping:
${format(scoping)}

Commit-history intake:
${commitHistory ? format(commitHistory) : "Commit-history scanning was not requested for this run."}

Workflow input:
${format(ctx.input)}

Audit intake:
${format(intake)}

Asset and architecture map:
${format(assetArchitectureMap)}

Threat model:
${format(threatModel)}

Work to perform:
1. Collect evidence in read-only mode. Do not create files, redirect command output, install tools, update lockfiles, run autofix, or modify the audited repository.
2. Detect which security tools are installed. Check for CodeQL, Semgrep, Gitleaks, TruffleHog, OSV-Scanner, Trivy, Syft, Grype, Checkov, Nuclei, ZAP baseline tooling, and testssl.sh.
3. Run only read-only repo-local evidence commands that fit the detected technology stack, assets, integrations, and dangerous paths. Examples: git status, file inventory, read-only grep/sed inspections, and read-only CI posture checks.
4. If a tool is missing, record it. Do not install new scanners unless the user explicitly provided that as part of the repo setup.
5. Do not run package-manager audit commands when the matching lockfile is missing. Record them as not-applicable instead.
6. Avoid commands known to write logs, caches, or audit artifacts in this environment unless a project lockfile exists and the command is expected to run read-only.
7. Do not run registry/network-dependent package audit commands when the runtime has no network access or the registry is unreachable. Record them as not-applicable or failed without retrying.
8. Keep this phase bounded: run at most 25 evidence commands, prefer combined rg/nl/file-inventory commands, and do not re-read long files already covered by the asset map or threat model unless needed for scanner-lead evidence.
9. If scopePolicy.activeScanningAllowed is false, do not run ZAP, Nuclei against a live target, testssl.sh against a live target, or any other active network scan. Record the skipped commands.
10. If active scanning is authorized, scan only scopePolicy.targetUrl and keep it conservative: baseline/passive checks, safe templates, no brute force, no destructive checks, no exploit chains, no invasive fuzzing.
11. Summarize useful raw outputs in the structured response. Leave artifactPath empty for commands that did not write an artifact.

Important:
- Scanner leads are not proven findings. Capture what needs manual validation.
- Preserve CIA context for scanner leads: identify whether the lead could affect confidentiality, integrity, availability, or multiple axes.
- If a command fails because dependencies are not installed, record the failure and continue.
- Do not modify application source code.
- Set artifactsCreated to an empty array unless you are reporting pre-existing artifacts observed in the repository.
`
};

export const manualReviewPrompt = (state: AuditState): string => {
  const ctx = { input: state.input, runId: state.runId };
  const {
    assetArchitectureMap, assetMapQuality, auditReport, commitHistory, evidence, intake,
    manualReview, qualityGate, scopePolicy, scoping, threatModel, validationSummary,
  } = state;
  const validationJobs = state.validationJobs ?? [];
  void ctx; void assetArchitectureMap; void assetMapQuality; void auditReport; void commitHistory;
  void evidence; void intake; void manualReview; void qualityGate; void scopePolicy; void scoping;
  void threatModel; void validationJobs; void validationSummary;
  return `
You are doing the manual review phase for a defensive cyber security audit.

${methodBrief}
${auditDepthGuidance(ctx.input.auditMode)}

Scope policy:
${format(scopePolicy)}

Threat-model scoping:
${format(scoping)}

Commit-history intake:
${commitHistory ? format(commitHistory) : "Commit-history scanning was not requested for this run."}

Workflow input:
${format(ctx.input)}

Audit intake:
${format(intake)}

Asset and architecture map:
${format(assetArchitectureMap)}

Threat model:
${format(threatModel)}

Automated evidence:
${format(evidence)}

Work to perform:
1. Review the highest-impact code paths from the asset inventory, dangerous paths, threat model, and scanner leads.
2. Prioritize authn, authz, tenant isolation, admin actions, sensitive data flows, input-to-sink paths, file upload/download, webhooks, secrets, crypto, CI/CD, supply chain, and AI-specific surfaces.
3. For AI-generated or likely AI-generated code, independently verify all security-sensitive logic and dependencies.
4. Validate or reject scanner leads. Record false positives and weak leads separately.
5. Produce findings only when you can provide concrete evidence and a realistic cyber impact scenario.
6. Every finding must name affected assets and classify the CIA impact.

Review expectations:
- Cite file paths and function/route names in evidence.
- Cite exact line references in evidence using file:line or file:start-end format whenever the file is local. Do not use approximate references such as "line ~36" or "around line 36"; run nl -ba or equivalent targeted reads to get exact lines.
- Explain exploit preconditions.
- Explain blast radius and affected assets.
- Explain confidentiality, integrity, and/or availability impact.
- Prefer root-cause fixes over one-line patches.
- If evidence is insufficient, put the item in needsHumanConfirmation instead of overstating it.
`
};

export const auditReportPrompt = (state: AuditState): string => {
  const ctx = { input: state.input, runId: state.runId };
  const {
    assetArchitectureMap, assetMapQuality, auditReport, commitHistory, evidence, intake,
    manualReview, qualityGate, scopePolicy, scoping, threatModel, validationSummary,
  } = state;
  const validationJobs = state.validationJobs ?? [];
  void ctx; void assetArchitectureMap; void assetMapQuality; void auditReport; void commitHistory;
  void evidence; void intake; void manualReview; void qualityGate; void scopePolicy; void scoping;
  void threatModel; void validationJobs; void validationSummary;
  return `
You are producing the final cyber security audit report.

${methodBrief}
${auditDepthGuidance(ctx.input.auditMode)}

Scope policy:
${format(scopePolicy)}

Threat-model scoping:
${format(scoping)}

Commit-history intake:
${commitHistory ? format(commitHistory) : "Commit-history scanning was not requested for this run."}

Workflow input:
${format(ctx.input)}

Audit intake:
${format(intake)}

Asset and architecture map:
${format(assetArchitectureMap)}

Threat model:
${format(threatModel)}

Automated evidence:
${format(evidence)}

Manual review:
${format(manualReview)}

Finding validation summary:
${format(validationSummary)}

Work to perform:
1. Produce a concise but complete report object.
2. Include the asset inventory, integration inventory, CIA summary, and most dangerous paths from the asset/architecture map. Condense only when needed; do not drop high-impact assets.
3. The findings array must contain only findings that came from manualReview.validatedFindings and their validation jobs. Do not introduce new primary findings in audit-report.
4. Put unvalidated governance concerns, missing external evidence, scanner leads, and architecture assumptions in externalInspectionPlan, limitations, scannerCoverage, prioritizedBacklog, or reAuditPlan instead of findings.
5. Separate reproduced/partially reproduced findings from likely/possible issues, rejected findings, and scanner leads.
6. Merge duplicate findings and keep severity tied to realistic CIA impact on named assets. Do not promote findings that validation rejected.
7. Include a prioritized remediation backlog that addresses root causes and repeatability.
8. Include limitations, external inspection needs, and a re-audit plan.
9. Preserve exact evidence from Manual review, especially file paths and line numbers. Do not replace line-specific evidence with generic path-only summaries.
10. Do not write files. Populate reportMarkdown with the complete human-readable markdown report.
11. Set reportPath to scopePolicy.reportPath as the intended run-scoped write path. Set artifactDirectory to scopePolicy.outputDir.

The reportMarkdown value should be useful to builders and security reviewers. Include sections for Scope, Architecture Inventory, Asset Inventory, CIA Impact Summary, Most Dangerous Paths, Findings, Prioritized Backlog, External Inspection Plan, Scanner Coverage, Limitations, and Re-audit Plan.
`
};


/**
 * One finding's validation prompt.
 *
 * The legacy `<MergeQueue>` built this inline per job, closing over the render
 * body. It is a function of the carried state and the job now.
 */
export const findingValidationPrompt = (
  state: AuditState,
  job: { readonly id: string; readonly finding: any },
): string => {
  const ctx = { input: state.input, runId: state.runId };
  const { assetArchitectureMap, commitHistory, evidence, intake, scopePolicy, scoping, threatModel } = state;
  return `
You are validating one candidate finding from a defensive cyber security audit.

${methodBrief}
${auditDepthGuidance(ctx.input.auditMode)}

Scope policy:
${format(scopePolicy)}

Threat-model scoping:
${format(scoping)}

Commit-history intake:
${commitHistory ? format(commitHistory) : "Commit-history scanning was not requested for this run."}

Audit intake:
${format(intake)}

Asset and architecture map:
${format(assetArchitectureMap)}

Threat model:
${format(threatModel)}

Automated evidence:
${format(evidence)}

Finding to validate:
${format(job.finding)}

Required output identifiers:
- findingId: ${job.id}
- findingTitle: ${job.finding.title}

Work to perform:
1. Re-check the finding against local repository evidence only. Use targeted rg, sed, nl -ba, git, and package/config reads.
2. Try to falsify the finding before confirming it. Look for upstream authorization, middleware, schema constraints, provider validation, or runtime controls that could invalidate the issue.
3. Confirm or correct the CIA impact and affected assets.
4. Record read-only commands in commandsRun. Do not create files, redirect output to files, install packages, run fixers, run migrations, or edit code.
5. Do not run live target probes, exploit chains, credential attacks, destructive fuzzing, or data exfiltration. If validation would require those, mark validationStatus as not-safe-to-validate or blocked.
6. Preserve exact local line evidence using file:line or file:start-end in exactEvidence whenever repository files are cited.
7. recommendedDisposition must be keep, downgrade, reject, or needs-human-confirmation. Reject only when local evidence clearly disproves the finding.
`;
};
