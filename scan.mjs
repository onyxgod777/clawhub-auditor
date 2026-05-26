#!/usr/bin/env node
/**
 * ClawHub Security Auditor — Local implementation
 * Scans skills, plugins, and agent content for security issues.
 * Outputs ClawHub-style audit reports.
 */

import { readFileSync, readdirSync, statSync, existsSync } from "fs";
import { join, resolve } from "path";
import { createHash } from "crypto";

const SECRET_PATTERNS = [
  { name: "Private Key (RSA)", pattern: /-----BEGIN\s*(RSA|EC|DSA|OPENSSH)\s*PRIVATE\s*KEY-----/ },
  { name: "API Key (generic)", pattern: /(['"`])[A-Za-z0-9_\-]{32,45}\1/, confidence: "medium" },
  { name: "GitHub Token", pattern: /gh[pousr]_[A-Za-z0-9_]{36,}/ },
  { name: "Telegram Bot Token", pattern: /[1-9]\d{4,}:[A-Za-z0-9_-]{35,}/ },
  { name: "AWS Access Key", pattern: /AKIA[0-9A-Z]{16}/ },
  { name: "Slack Token", pattern: /xox[abpors]-[A-Za-z0-9\-]{20,}/ },
  { name: "JWT Token", pattern: /eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+/ },
  { name: "Solana Private Key", pattern: /[1-9A-HJ-NP-Za-km-z]{87,88}/ },
  { name: "MongoDB URI", pattern: /mongodb(?:\+srv)?:\/\/[^\s"']+/ },
  { name: "Password in URL", pattern: /https?:\/\/[^:]+:[^@]+@/ },
];

const NETWORK_PATTERNS = [
  { name: "fetch()", pattern: /\bfetch\s*\(/ },
  { name: "axios", pattern: /\baxios\s*\./ },
  { name: "curl command", pattern: /\bcurl\s+[^\n]/ },
  { name: "wget command", pattern: /\bwget\s+[^\n]/ },
  { name: "WebSocket", pattern: /new\s+WebSocket\s*\(/ },
  { name: "XMLHttpRequest", pattern: /new\s+XMLHttpRequest/ },
  { name: "Node http/https", pattern: /require\(['"`]https?['"`]\)/ },
];

const EXEC_PATTERNS = [
  { name: "eval()", pattern: /\beval\s*\(/ },
  { name: "exec()", pattern: /\bexec(?:Sync)?\s*\(/ },
  { name: "spawn()", pattern: /\bspawn(?:Sync)?\s*\(/ },
  { name: "child_process", pattern: /require\(['"`]child_process['"`]\)/ },
  { name: "Function() constructor", pattern: /new\s+Function\s*\(/ },
  { name: "setTimeout(string)", pattern: /setTimeout\s*\(\s*['"`]/ },
];

const SENSITIVE_PATHS = [
  /~\/\.ssh/,
  /~\/\.aws/,
  /~\/\.config/,
  /~\/\.gnupg/,
  /etc\/passwd/,
  /etc\/shadow/,
  /\/root\//,
  /\.env/,
  /\.env\.local/,
];

const OBFUSCATION_PATTERNS = [
  { name: "Base64 decode", pattern: /\b(?:Buffer\.from|atob|btoa|base64decode)\s*\(/ },
  { name: "Hex encoding", pattern: /0x[0-9a-fA-F]{16,}/ },
  { name: "String.fromCharCode", pattern: /\bString\.fromCharCode\s*\(/ },
  { name: "Minified code", pattern: /eval\s*\([\s\S]{500,}?\)/, confidence: "low" },
];

const FINDING_SEVERITY = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };

class ClawScanAuditor {
  constructor(targetPath) {
    this.targetPath = resolve(targetPath);
    this.findings = [];
    this.files = [];
    this.startTime = Date.now();
  }

  walkDir(dir) {
    const entries = readdirSync(dir, { withFileTypes: true });
    for (const entry of entries) {
      const fullPath = join(dir, entry.name);
      if (entry.isDirectory()) {
        if (!entry.name.startsWith(".") && entry.name !== "node_modules") {
          this.walkDir(fullPath);
        }
      } else if (entry.isFile()) {
        const ext = entry.name.split(".").pop().toLowerCase();
        if (["js", "ts", "jsx", "tsx", "mjs", "cjs", "py", "sh", "json", "yaml", "yml", "md", "html"].includes(ext)) {
          this.files.push({ path: fullPath, name: entry.name, ext });
        }
      }
    }
  }

  scan() {
    if (!existsSync(this.targetPath)) {
      this.findings.push({
        severity: "critical",
        category: "File Access",
        message: `Target path does not exist: ${this.targetPath}`,
        file: this.targetPath,
      });
      return this;
    }

    const stat = statSync(this.targetPath);
    if (stat.isDirectory()) {
      this.walkDir(this.targetPath);
    } else if (stat.isFile()) {
      this.files.push({ path: this.targetPath, name: this.targetPath.split("/").pop(), ext: this.targetPath.split(".").pop() });
    }

    // Read package.json if exists for dependency analysis
    let pkg = null;
    const pkgPath = join(this.targetPath, "package.json");
    if (existsSync(pkgPath)) {
      try {
        pkg = JSON.parse(readFileSync(pkgPath, "utf8"));
        this.checkDependencies(pkg);
      } catch { /* skip */ }
    }

    // Scan each file
    for (const file of this.files) {
      try {
        const content = readFileSync(file.path, "utf8");
        this.checkSecrets(content, file);
        this.checkNetworkAccess(content, file);
        this.checkCodeExecution(content, file);
        this.checkSensitivePaths(content, file);
        this.checkObfuscation(content, file);
        this.checkSkillMetadata(file);
        this.checkPermissions(file, content);
        this.checkOWASP(content, file);
      } catch (e) {
        this.findings.push({
          severity: "info",
          category: "Read Error",
          message: `Could not read: ${file.path}`,
          file: file.path,
          detail: e.message,
        });
      }
    }

    // Coherence check
    this.checkCoherence(pkg);

    return this;
  }

  addFinding(severity, category, message, file, detail = "") {
    this.findings.push({
      severity,
      category,
      message,
      file: file?.path || this.targetPath,
      detail,
    });
  }

  checkSecrets(content, file) {
    const lines = content.split("\n");
    for (const sp of SECRET_PATTERNS) {
      const match = content.match(sp.pattern);
      if (match) {
        const lineNum = lines.findIndex(l => l.includes(match[0].substring(0, 20))) + 1;
        const sev = sp.name.includes("Private Key") || sp.name.includes("Solana") ? "critical" :
                    sp.confidence === "medium" ? "medium" : "high";
        this.addFinding(sev, "Secret Scanning", `${sp.name} found`, file, `Line ${lineNum}: ${match[0].substring(0, 40)}...`);
      }
    }
  }

  checkNetworkAccess(content, file) {
    for (const np of NETWORK_PATTERNS) {
      if (np.pattern.test(content)) {
        this.addFinding("medium", "Network Access", `${np.name} detected`, file);
      }
    }
  }

  checkCodeExecution(content, file) {
    for (const ep of EXEC_PATTERNS) {
      if (ep.pattern.test(content)) {
        this.addFinding("high", "Code Execution", `${ep.name} detected`, file);
      }
    }
  }

  checkSensitivePaths(content, file) {
    for (const sp of SENSITIVE_PATHS) {
      if (sp.test(content)) {
        this.addFinding("high", "Sensitive Path Access", `References sensitive path: ${sp}`, file);
      }
    }
  }

  checkObfuscation(content, file) {
    for (const op of OBFUSCATION_PATTERNS) {
      if (op.pattern.test(content)) {
        const sev = op.confidence === "low" ? "low" : "medium";
        this.addFinding(sev, "Obfuscation", `${op.name} detected`, file);
      }
    }
  }

  checkSkillMetadata(file) {
    if (file.name === "SKILL.md" || file.name === "plugin.yaml" || file.name === "plugin.json") {
      this.addFinding("info", "Metadata", `Skill metadata found: ${file.name}`, file);
    }
  }

  checkPermissions(file, content) {
    if (/sudo|elevated|root\s*access/i.test(content)) {
      this.addFinding("high", "Permissions", "Requests elevated/sudo permissions", file);
    }
    if (/ADMIN_KEY|API_TOKEN|SECRET|PASSWORD/i.test(content) && !/process\.env/i.test(content)) {
      const sev = content.includes("process.env") ? "info" : "medium";
      this.addFinding(sev, "Permissions", "Environment variable reference found (verify it's not hardcoded)", file);
    }
  }

  checkOWASP(content, file) {
    // Prompt injection risk
    if (/system\s*prompt|instructions?:\s*['"`]|role:\s*system/i.test(content)) {
      this.addFinding("medium", "OWASP Top 10 - Prompt Injection", "Dynamic prompt construction detected", file);
    }
    // Insecure output
    if (/innerHTML|dangerouslySetInnerHTML|v-html/i.test(content)) {
      this.addFinding("medium", "OWASP Top 10 - Insecure Output", "Raw HTML injection detected", file);
    }
    // Data leakage
    if (/logs?\s*\(|console\.log|print|send\s*\(/i.test(content) && /key|secret|token|password|private/i.test(content)) {
      this.addFinding("medium", "OWASP Top 10 - Data Leakage", "Potential sensitive data in logs/output", file);
    }
  }

  checkDependencies(pkg) {
    const allDeps = { ...pkg.dependencies, ...pkg.devDependencies };
    const suspicious = ["eval", "obfuscator", "crypto-js", "sjcl"];
    for (const [name, version] of Object.entries(allDeps || {})) {
      if (suspicious.some(s => name.includes(s))) {
        this.addFinding("medium", "Supply Chain", `Suspicious dependency: ${name}@${version}`, { path: "package.json" });
      }
    }
    this.addFinding("info", "Supply Chain", `${Object.keys(allDeps || {}).length} dependencies declared`, { path: "package.json" });
  }

  checkCoherence(pkg) {
    if (pkg) {
      const name = pkg.name || "unnamed";
      const desc = pkg.description || "";
      const hasScripts = pkg.scripts && Object.keys(pkg.scripts).length > 0;
      this.addFinding("info", "Coherence", `Package: ${name} — ${desc.substring(0, 60)}`, { path: "package.json" });
    }
  }

  getHighestSeverity() {
    const order = ["critical", "high", "medium", "low", "info"];
    for (const s of order) {
      if (this.findings.some(f => f.severity === s)) return s;
    }
    return "info";
  }

  getRiskLevel() {
    const sev = this.getHighestSeverity();
    const riskMap = { critical: "high", high: "high", medium: "medium", low: "low", info: "low" };
    return riskMap[sev] || "low";
  }

  getAuditStatus() {
    const sev = this.getHighestSeverity();
    const statusMap = { critical: "Malicious", high: "Warn", medium: "Review", low: "Pass", info: "Pass" };
    return statusMap[sev] || "Pass";
  }

  generateReport() {
    const duration = Date.now() - this.startTime;
    return {
      audit: {
        version: "1.0.0",
        framework: "ClawHub Security Audits",
        owasp: "OWASP Agentic Skills Top 10",
        timestamp: new Date().toISOString(),
        duration_ms: duration,
      },
      target: {
        path: this.targetPath,
        files_scanned: this.files.length,
        total_findings: this.findings.length,
      },
      summary: {
        status: this.getAuditStatus(),
        risk_level: this.getRiskLevel(),
        highest_severity: this.getHighestSeverity(),
        findings_by_severity: {
          critical: this.findings.filter(f => f.severity === "critical").length,
          high: this.findings.filter(f => f.severity === "high").length,
          medium: this.findings.filter(f => f.severity === "medium").length,
          low: this.findings.filter(f => f.severity === "low").length,
          info: this.findings.filter(f => f.severity === "info").length,
        },
        categories_checked: [
          "Secret Scanning", "Network Access", "Code Execution",
          "Sensitive Paths", "Obfuscation", "Metadata",
          "Permissions", "OWASP Top 10", "Supply Chain", "Coherence"
        ],
      },
      findings: this.findings,
      recommendations: this.generateRecommendations(),
    };
  }

  generateRecommendations() {
    const recs = [];
    if (this.findings.some(f => f.category === "Secret Scanning" && f.severity === "critical")) {
      recs.push("🔴 Remove hardcoded secrets immediately. Use environment variables or a secrets manager.");
    }
    if (this.findings.some(f => f.category === "Code Execution")) {
      recs.push("🟡 Review code execution patterns. Ensure input is sanitized before eval/exec.");
    }
    if (this.findings.some(f => f.category === "Obfuscation")) {
      recs.push("🟡 Avoid obfuscated code. It reduces auditability and trust.");
    }
    if (this.findings.some(f => f.severity === "high")) {
      recs.push("🟡 Address high-severity findings before production use.");
    }
    recs.push("🟢 Regularly re-audit after updates to catch new issues.");
    return recs;
  }
}

// CLI
const target = process.argv[2];
const outputJson = process.argv.includes("--json");
const outputFile = process.argv.indexOf("--output");
const outPath = outputFile > 0 ? process.argv[outputFile + 1] : null;

if (!target) {
  console.error("Usage: node scan.mjs <target-path> [--json] [--output report.json]");
  process.exit(1);
}

const auditor = new ClawScanAuditor(target);
auditor.scan();
const report = auditor.generateReport();

if (outputJson || outPath) {
  const json = JSON.stringify(report, null, 2);
  if (outPath) {
    writeFileSync(outPath, json);
    console.log(`Report saved to ${outPath}`);
  } else {
    console.log(json);
  }
} else {
  // Pretty output
  const { summary } = report;
  console.log(`\n🔒 ClawHub Security Audit\n`);
  console.log(`  Target:      ${report.target.path}`);
  console.log(`  Files:       ${report.target.files_scanned}`);
  console.log(`  Status:      ${summary.status === "Pass" ? "✅" : summary.status === "Review" ? "🔍" : summary.status === "Warn" ? "⚠️" : "❌"} ${summary.status}`);
  console.log(`  Risk Level:  ${
    summary.risk_level === "low" ? "🟢" : summary.risk_level === "medium" ? "🟡" : "🔴"
  } ${summary.risk_level.toUpperCase()}`);
  console.log(`  Duration:    ${report.audit.duration_ms}ms\n`);

  console.log(`  Findings by severity:`);
  for (const [sev, count] of Object.entries(summary.findings_by_severity)) {
    if (count > 0) {
      const icon = sev === "critical" ? "❌" : sev === "high" ? "🔴" : sev === "medium" ? "🟡" : sev === "low" ? "🟢" : "ℹ️";
      console.log(`    ${icon} ${sev}: ${count}`);
    }
  }
  console.log();

  if (report.findings.length > 0) {
    console.log(`  Detailed findings:`);
    for (const f of report.findings.slice(0, 15)) {
      const icon = f.severity === "critical" ? "❌" : f.severity === "high" ? "🔴" : f.severity === "medium" ? "🟡" : f.severity === "low" ? "🟢" : "ℹ️";
      const shortFile = f.file?.split("/").slice(-2).join("/") || "?";
      console.log(`    ${icon} [${f.severity}] ${f.category}: ${f.message}`);
      console.log(`       → ${shortFile}`);
    }
    if (report.findings.length > 15) {
      console.log(`    ... and ${report.findings.length - 15} more findings`);
    }
    console.log();
  }

  console.log(`  Recommendations:`);
  for (const r of report.recommendations) {
    console.log(`    ${r}`);
  }
  console.log();
}
