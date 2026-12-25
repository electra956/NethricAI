/**
 * Client-side checks for the assessment wizard (Phase 10.6), so mistakes show on the step
 * where they were made instead of only at "Save & Pin". The backend policy service still
 * validates everything; these checks only mirror its documented URL rule
 * (absolute http/https URLs) and the authorization reference length.
 */

/** Lines that are not absolute http(s) URLs with a host. */
export function invalidUrlLines(raw: string): string[] {
  return raw
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter(Boolean)
    .filter((line) => !isHttpUrl(line));
}

export function isHttpUrl(value: string): boolean {
  try {
    const u = new URL(value);
    return (u.protocol === "http:" || u.protocol === "https:") && u.hostname.length > 0;
  } catch {
    return false;
  }
}

/** Suggest a fix for a bare host like "example.com" (adds https://), else null. */
export function suggestUrl(line: string): string | null {
  if (isHttpUrl(line) || /\s/.test(line) || line.includes("://")) return null;
  const candidate = `https://${line}`;
  return isHttpUrl(candidate) ? candidate : null;
}

export interface WizardInput {
  targetUrl: string;
  authRef: string;
  approvedAssets: string;
  exclusions: string;
}

/** Problems per step (1-based). An empty list means the step can be left. */
export function stepProblems(input: WizardInput): Record<1 | 2, string[]> {
  const s1: string[] = [];
  if (!isHttpUrl(input.targetUrl.trim())) s1.push("Target URL must start with http:// or https:// and include a host.");
  const s2: string[] = [];
  const ref = input.authRef.trim();
  if (ref.length < 3 || ref.length > 500) s2.push("Authorization reference must be 3 to 500 characters.");
  for (const [label, raw] of [["Approved asset", input.approvedAssets], ["Exclusion", input.exclusions]] as const) {
    for (const bad of invalidUrlLines(raw)) {
      const fix = suggestUrl(bad);
      s2.push(`${label} '${bad}' is not an http/https URL${fix ? ` (did you mean ${fix}?)` : ""}.`);
    }
  }
  return { 1: s1, 2: s2 };
}
