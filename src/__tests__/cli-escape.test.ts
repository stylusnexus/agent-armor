import { describe, it, expect, vi, afterEach } from 'vitest';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { runCli } from '../cli';
import { formatText, formatJson, formatSarif } from '../cli/formatters';
import { PatternDetector } from '../detectors/pattern-detector';
import type { ScanResult } from '../types';

// Newlines, ESC, DEL, C1, bidi, line separator, lone surrogate, CI commands.
const HOSTILE =
  'a\n::error::x\r\t\u001b[31m\u007f\u009b\u202e\u2066\u2028\ud800 ##[error]y ##vso[task]z :::w';

function expectSafe(line: string): void {
  expect(line).not.toMatch(/[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/u);
  expect(line).not.toContain('::');
  expect(line).not.toMatch(/##[a-z]*\[/i);
}

const result: ScanResult = {
  clean: false,
  threats: [
    {
      category: 'content-injection',
      type: 'hidden-html',
      severity: 'high',
      confidence: 0.9,
      description: 'd',
      evidence: HOSTILE,
      detectorId: HOSTILE,
      source: 'custom',
    },
  ],
  sanitized: '',
  durationMs: 1,
  riskLevel: 'high',
  stats: {
    detectorsRun: 1,
    threatsFound: 1,
    highestSeverity: 'high',
    degraded: true,
    failedDetectors: [HOSTILE],
  },
};

const clean: ScanResult = { ...result, clean: true, threats: [] };

describe('CLI text output escaping', () => {
  const dirs: string[] = [];
  afterEach(() => {
    vi.restoreAllMocks();
    for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
  });

  function capture() {
    const printed: string[] = [];
    for (const method of ['log', 'error', 'warn'] as const) {
      vi.spyOn(console, method).mockImplementation((message: string) => {
        printed.push(message);
      });
    }
    return printed;
  }

  function tempDir(): string {
    const dir = mkdtempSync(path.join(tmpdir(), 'agentarmor-escape-test-'));
    dirs.push(dir);
    return dir;
  }

  it('keeps filenames, evidence and detector ids on their own line', () => {
    const lines = formatText([
      { file: HOSTILE, result },
      { file: HOSTILE, result: clean },
    ]).split('\n');
    expect(lines).toHaveLength(5);
    lines.forEach(expectSafe);
    expect(lines[0]).toContain('a\\n:\\u003aerror');
    expect(lines[1]).toContain('\\u001b[31m\\u007f\\u009b\\u202e\\u2066\\u2028\\ud800');
    expect(lines[1]).toContain('#\\u0023[error]y #\\u0023vso[task]z');
  });

  it('leaves JSON and SARIF carrying the original strings', () => {
    // A name read from disk is always well formed; SARIF URIs reject lone surrogates.
    const file = HOSTILE.replace('\ud800', '');
    const input = [{ file, result }];
    expect(JSON.parse(formatJson(input))[0].file).toBe(file);
    expect(JSON.parse(formatSarif(input)).runs[0].results[0].ruleId).toBe(HOSTILE);
  });

  it.each([
    ['unknown command', [HOSTILE]],
    ['bad flag value', ['scan', 'x', '--format', HOSTILE]],
    ['missing path', ['scan', HOSTILE]],
    ['strict missing path', ['scan', HOSTILE, '--strict-missing']],
    ['unreadable path', ['scan', 'package.json/\n::error::x\u001b']],
  ])('escapes the %s message', async (_name, argv) => {
    const printed = capture();
    expect(await runCli(argv)).toBe(2);
    const messages = printed.filter((m) => !m.startsWith('agentarmor '));
    expect(messages.length).toBeGreaterThan(0);
    // cli.ts appends its own newline before the help text.
    messages.forEach((m) => expectSafe(m.replace(/\n$/, '')));
  });

  it('escapes library warnings raised during a scan', async () => {
    const file = path.join(tempDir(), 'a.md');
    writeFileSync(file, 'hello');
    vi.spyOn(PatternDetector.prototype, 'scan').mockImplementation(() => {
      throw new Error(HOSTILE);
    });
    const printed = capture();
    expect(await runCli(['scan', file])).toBe(1);
    const warnings = printed.filter((m) => m.startsWith('[AgentArmor]'));
    expect(warnings.length).toBeGreaterThan(0);
    warnings.forEach(expectSafe);
  });

  // Windows does not allow these characters in filenames.
  it.skipIf(process.platform === 'win32')('escapes a hostile filename end to end', async () => {
    const dir = tempDir();
    writeFileSync(path.join(dir, 'x\n::error::forged\u001b.md'), 'hello');
    const printed = capture();
    expect(await runCli(['scan', dir])).toBe(0);
    const lines = printed.join('\n').split('\n');
    expect(lines).toHaveLength(3);
    lines.forEach(expectSafe);
  });
});
