#!/usr/bin/env node
/**
 * ClawScan Integration — bridges ClawHub Auditor with OpenClaw's `openclaw security` CLI
 * Scans all installed skills and generates a combined audit report.
 */

import { readdirSync, existsSync, writeFileSync } from "fs";
import { join } from "path";
import { execSync } from "child_process";

const SKILLS_DIR = join(import.meta.dirname, "..", "..");
const SCANNER = join(import.meta.dirname, "..", "scan.mjs");
const REPORT_DIR = join(import.meta.dirname, "..", "reports");

async function main() {
  console.log("🔒 ClawScan — Full Security Audit\n");

  // Ensure report dir exists
  if (!existsSync(REPORT_DIR)) {
    execSync("mkdir -p " + REPORT_DIR);
  }

  // Find all skill directories
  const skills = readdirSync(SKILLS_DIR, { withFileTypes: true })
    .filter(d => d.isDirectory() && !d.name.startsWith("."))
    .map(d => d.name);

  console.log(`Found ${skills.length} skill(s) to audit\n`);

  const allReports = [];

  for (const skill of skills) {
    const skillPath = join(SKILLS_DIR, skill);
    const hasMetadata = existsSync(join(skillPath, "SKILL.md"));
    
    if (!hasMetadata) {
      console.log(`  ⏭️  ${skill} — no SKILL.md (skipping)`);
      continue;
    }

    console.log(`  🔍 Auditing ${skill}...`);

    try {
      const output = execSync(`node "${SCANNER}" "${skillPath}" --json`, {
        encoding: "utf8",
        timeout: 15000,
      });
      const report = JSON.parse(output);
      allReports.push(report);
      
      // Save individual report
      writeFileSync(
        join(REPORT_DIR, `${skill}-audit.json`),
        JSON.stringify(report, null, 2)
      );

      const { summary } = report;
      const icon = summary.status === "Pass" ? "✅" : summary.status === "Review" ? "🔍" : "⚠️";
      console.log(`    ${icon} ${summary.status} | Risk: ${summary.risk_level.toUpperCase()} | ${summary.findings_by_severity.critical + summary.findings_by_severity.high} high findings`);
    } catch (e) {
      console.log(`    ❌ Audit failed: ${e.message.substring(0, 100)}`);
    }
  }

  // Combined report
  const combined = {
    audit: {
      version: "1.0.0",
      framework: "ClawHub Security Audits + OpenClaw CLI Security",
      owasp: "OWASP Agentic Skills Top 10",
      timestamp: new Date().toISOString(),
      skills_audited: allReports.length,
    },
    overall: {
      pass: allReports.filter(r => r.summary.status === "Pass").length,
      review: allReports.filter(r => r.summary.status === "Review").length,
      warn: allReports.filter(r => r.summary.status === "Warn").length,
      malicious: allReports.filter(r => r.summary.status === "Malicious").length,
    },
    recommendations: [
      "🔴 Rotate any hardcoded secrets found in skills",
      "🟡 Review medium-severity findings before production",
      "🟢 Run audit regularly after skill updates",
      "✅ Consider the `openclaw security audit --fix` command for gateway-level issues",
    ],
    skills: allReports.map(r => ({
      path: r.target.path,
      status: r.summary.status,
      risk_level: r.summary.risk_level,
      findings: r.summary.total_findings,
    })),
  };

  writeFileSync(join(REPORT_DIR, "combined-audit.json"), JSON.stringify(combined, null, 2));
  console.log(`\n📊 Combined audit saved to reports/combined-audit.json`);
}

main().catch(console.error);
