const SHORT_ESCAPES: Record<string, string> = { '\n': '\\n', '\r': '\\r', '\t': '\\t' };

function unicodeEscape(text: string): string {
  return text
    .split('')
    .map((unit) => `\\u${unit.charCodeAt(0).toString(16).padStart(4, '0')}`)
    .join('');
}

/**
 * Makes an untrusted string safe to print in plain-text terminal and CI logs.
 * Control, format (including bidi), line-separator and lone-surrogate characters
 * become visible JSON-style escapes. So does one character of `::`, `##[` and
 * `##vso[`, which CI runners read as workflow commands.
 */
export function escapeText(value: string): string {
  return value
    .replace(/[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/gu, (c) => SHORT_ESCAPES[c] ?? unicodeEscape(c))
    .replace(/(?<=:):/g, '\\u003a')
    .replace(/(?<=#)#(?=[a-z]*\[)/gi, '\\u0023');
}
