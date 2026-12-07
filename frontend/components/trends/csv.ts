import type { CveExposureOut } from "@/lib/api/types";

/** CSV builders for the trends CVE cards. Column labels: spaces → underscores. */

function col(label: string): string {
  return label.replace(/\s+/g, "_");
}

/** date + one affected_pct column per line + the total line's denominator. */
export function buildExposureCsv(
  lines: { label: string; exp: CveExposureOut }[],
  dates: string[],
): string {
  const maps = lines.map((l) => new Map(l.exp.points.map((p) => [p.date, p.affected_pct])));
  const denom = new Map((lines[0]?.exp.points ?? []).map((p) => [p.date, p.reachable_core]));
  const header = ["date", ...lines.map((l) => `${col(l.label)}_pct`), "reachable_core"];
  const rows = dates.map((d) => [d, ...maps.map((m) => m.get(d) ?? ""), denom.get(d) ?? ""]);
  return [header, ...rows].map((r) => r.join(",")).join("\n");
}

/** date + one affected_pct column per selected advisory CVE. */
export function buildCompareCsv(
  lines: { cve: string; exp: CveExposureOut }[],
  dates: string[],
): string {
  const maps = lines.map((l) => new Map(l.exp.points.map((p) => [p.date, p.affected_pct])));
  const header = ["date", ...lines.map((l) => l.cve)];
  const rows = dates.map((d) => [d, ...maps.map((m) => m.get(d) ?? "")]);
  return [header, ...rows].map((r) => r.join(",")).join("\n");
}

export function downloadCsv(filename: string, content: string): void {
  const blob = new Blob([content], { type: "text/csv" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}
