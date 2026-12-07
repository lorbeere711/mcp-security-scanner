import type { Finding, ScanResult } from "./types.js";

// JsonReport is ScanResult with the schemaVersion field (now part of ScanResult itself).
// Kept as a named type for documentation clarity.
type JsonReport = ScanResult;

const severityWeight: Record<Finding["severity"], number> = {
  low: 1,
  medium: 2,
  high: 3,
  critical: 4
};

const riskPoints: Record<Finding["severity"], number> = {
  low: 5,
  medium: 15,
  high: 30,
  critical: 50
};

export type ReportFormat = "text" | "json" | "sarif" | "markdown";

export function formatReport(result: ScanResult): string {
  const visibleFindings = result.findings.filter((finding) => !finding.suppressed);
  const sorted = visibleFindings.sort(
    (a, b) => severityWeight[b.severity] - severityWeight[a.severity]
  );

  const score = calculateRiskScore(sorted);
  const level = riskBand(score);

  const lines = [
    `MCP Security Scan Report`,
    `Target: ${result.target}`,
    `Scanned At: ${result.scannedAt}`,
    `Findings: ${sorted.length}`,
    `Risk Score: ${score}/100 (${level})`,
    ""
  ];

  if (sorted.length === 0) {
    lines.push("No findings detected.");
    return lines.join("\n");
  }

  sorted.forEach((f, idx) => {
    lines.push(
      `${idx + 1}. [${f.severity.toUpperCase()}] ${f.title}`,
      `   ID: ${f.id}`,
      `   Description: ${f.description}`,
      `   Recommendation: ${f.recommendation}`
    );

    if (f.path) {
      lines.push(`   Path: ${f.path}`);
    }
    if (f.source) {
      lines.push(`   Source: ${f.source}`);
    }
    if (f.confidence) {
      lines.push(`   Confidence: ${f.confidence}`);
    }
    if (f.evidence && f.evidence.length > 0) {
      lines.push(`   Evidence: ${f.evidence.join(" | ")}`);
    }
    lines.push("");
  });

  return lines.join("\n");
}

export function calculateRiskScore(findings: Finding[]): number {
  const points = findings.reduce((total, finding) => total + riskPoints[finding.severity], 0);
  return Math.min(100, points);
}

export function riskBand(score: number): "LOW" | "MED" | "HIGH" {
  if (score >= 70) {
    return "HIGH";
  }

  if (score >= 30) {
    return "MED";
  }

  return "LOW";
}

export function formatJsonReport(result: ScanResult): string {
  const report: JsonReport = {
    ...result
  };

  return JSON.stringify(report, null, 2);
}

export function formatMarkdownReport(result: ScanResult): string {
  const sorted = [...result.findings].sort(
    (a, b) => severityWeight[b.severity] - severityWeight[a.severity]
  );
  const score = calculateRiskScore(sorted);
  const level = riskBand(score);
  const counts = severityCounts(sorted);

  const lines = [
    "# MCP Security Scan Report",
    "",
    `Target: \`${inlineCode(result.target)}\``,
    `Scanned at: ${result.scannedAt}`,
    `Risk score: **${score}/100 (${level})**`,
    "",
    "## Summary",
    "",
    "| Severity | Count |",
    "| --- | ---: |",
    `| critical | ${counts.critical} |`,
    `| high | ${counts.high} |`,
    `| medium | ${counts.medium} |`,
    `| low | ${counts.low} |`,
    ""
  ];

  if (sorted.length === 0) {
    lines.push("No findings detected.");
    return lines.join("\n");
  }

  lines.push(
    "## Findings",
    "",
    "| Severity | ID | Finding | Description | Path | Recommendation | Source | Confidence | Evidence |",
    "| --- | --- | --- | --- | --- | --- | --- | --- | --- |"
  );

  sorted.forEach((finding) => {
    lines.push(
      [
        finding.severity,
        finding.id,
        finding.title,
        finding.description,
        finding.path ?? "-",
        finding.recommendation,
        finding.source ?? "-",
        finding.confidence ?? "-",
        finding.evidence?.length ? finding.evidence.join("; ") : "-"
      ]
        .map(markdownTableCell)
        .join(" | ")
        .replace(/^/, "| ")
        .replace(/$/, " |")
    );
  });

  return lines.join("\n");
}

export function formatSarifReport(result: ScanResult): string {
  const sarif = {
    $schema:
      "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "mcp-security-scanner",
            informationUri: "https://github.com/example/mcp-security-scanner",
            rules: buildRules(result.findings)
          }
        },
        results: result.findings.map((finding) => ({
          ruleId: finding.id,
          level: sarifLevel(finding.severity),
          message: {
            text: `${finding.title}: ${finding.description}`
          },
          ...(finding.uri && finding.line
            ? {
                locations: [
                  {
                    physicalLocation: {
                      artifactLocation: {
                        uri: finding.uri
                      },
                      region: {
                        startLine: finding.line,
                        startColumn: finding.column ?? 1
                      }
                    }
                  }
                ]
              }
            : {})
        }))
      }
    ]
  };

  return JSON.stringify(sarif, null, 2);
}

function sarifLevel(severity: Finding["severity"]): "note" | "warning" | "error" {
  if (severity === "critical" || severity === "high") {
    return "error";
  }

  if (severity === "medium") {
    return "warning";
  }

  return "note";
}

function buildRules(findings: Finding[]) {
  const byId = new Map<string, Finding>();
  findings.forEach((finding) => {
    if (!byId.has(finding.id)) {
      byId.set(finding.id, finding);
    }
  });

  return [...byId.values()].map((finding) => ({
    id: finding.id,
    shortDescription: {
      text: finding.title
    },
    fullDescription: {
      text: finding.description
    },
    help: {
      text: finding.recommendation
    }
  }));
}

function severityCounts(findings: Finding[]): Record<Finding["severity"], number> {
  return findings.reduce(
    (counts, finding) => ({
      ...counts,
      [finding.severity]: counts[finding.severity] + 1
    }),
    { low: 0, medium: 0, high: 0, critical: 0 }
  );
}

function markdownTableCell(value: string): string {
  return value.replace(/\|/g, "\\|").replace(/\r?\n/g, "<br>");
}

function inlineCode(value: string): string {
  return value.replace(/`/g, "\\`");
}
