import type { Fix } from "./types";

export const GITHUB = "https://github.com/sjsreehari/zerra";

const KINDS: Record<string, string> = {
  sast: "Code",
  secret: "Secret",
  sca: "Dependency",
  misconfig: "Configuration",
};

export function kindOf(type: string): string {
  return KINDS[type] ?? type;
}

export function repoName(url: string): string {
  return url.replace(/^https?:\/\/(www\.)?github\.com\//, "").replace(/\.git$/, "");
}

export function plural(count: number, one: string, many = `${one}s`): string {
  return `${count.toLocaleString("en")} ${count === 1 ? one : many}`;
}

export function when(date: string | null | undefined): string {
  if (!date) return "Never";
  return new Date(date).toLocaleString("en", { dateStyle: "medium", timeStyle: "short" });
}

/** Apply a fix the way the agent does: the original must occur exactly once. */
export function applyFix(source: string, fix: Fix): string | null {
  if (!fix.auto_applicable || source.split(fix.original_code).length !== 2) return null;
  const fixed = source.replace(fix.original_code, () => fix.fixed_code);
  const statement = fix.requires_import;
  if (!statement || !fix.file_path.endsWith(".py") || fixed.split("\n").some((line) => line.trim() === statement)) {
    return fixed;
  }
  const lines = fixed.split("\n");
  const firstImport = lines.findIndex((line) => /^(import|from) (?!__future__)/.test(line));
  lines.splice(Math.max(firstImport, 0), 0, statement);
  return lines.join("\n");
}
