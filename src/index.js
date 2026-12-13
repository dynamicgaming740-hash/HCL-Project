export { RULES, getRuleById } from './core/ruleRegistry.js';
export { SEVERITY, DOMAIN, DOMAIN_LABELS, computeSummary } from './core/models.js';
export { scanWorkspace, scanSnippet } from './scanners/index.js';
export {
  previewFindingFix,
  applyRemediations,
  listSnapshots,
  rollbackSnapshot,
  fixSnippetContent
} from './remediators/remediationManager.js';
export { computeLineDiff, compactDiff } from './remediators/diffUtil.js';
export { generateVulnerableLab } from './demo/labGenerator.js';
export { exportAsJson, exportAsMarkdown, exportAsHtml } from './reports/exporter.js';
export { startServer } from './server.js';
