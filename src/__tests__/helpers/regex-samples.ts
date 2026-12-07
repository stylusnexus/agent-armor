import { RegExpParser } from '@eslint-community/regexpp';
import type { Node } from '@eslint-community/regexpp/ast';

/**
 * Characters tried for each character, class or escape in a regex. The first
 * one that the item accepts is used, starting at a different place for each
 * sample.
 */
const CANDIDATES = [
  'a',
  'e',
  's',
  'x',
  'A',
  'Z',
  '0',
  '7',
  ' ',
  '\n',
  '\t',
  '.',
  ',',
  ':',
  ';',
  '-',
  '_',
  '(',
  ')',
  '[',
  ']',
  '{',
  '}',
  '<',
  '>',
  '"',
  "'",
  '`',
  '/',
  '\\',
  '=',
  '+',
  '*',
  '?',
  '!',
  '@',
  '#',
  '$',
  '%',
  '&',
  '|',
  '^',
  '~',
  '​',
  '‪',
  'é',
];

/**
 * Text that walks a regex from start to end: sample k takes alternative k (mod
 * the count) at every choice and repeats each quantified item its minimum
 * number of times, plus one on odd samples. The text need not match (lookarounds
 * are skipped): it supplies the triggers a pattern's author wrote into it, in
 * order, so a cut at any point is a realistic start of a match that never ends.
 */
export function regexSamples(source: string, flags: string, count: number): string[] {
  const parser = new RegExpParser({ ecmaVersion: 2024 });
  const pattern = parser.parsePattern(source, 0, source.length, {
    unicode: flags.includes('u'),
    unicodeSets: flags.includes('v'),
  });
  const testFlags = flags.replace(/[gy]/g, '');
  const cache = new Map<string, string[]>();
  const accepted = (raw: string): string[] => {
    let hit = cache.get(raw);
    if (!hit) {
      const re = new RegExp(`^(?:${raw})$`, testFlags);
      hit = CANDIDATES.filter((c) => re.test(c));
      cache.set(raw, hit);
    }
    return hit;
  };
  const samples: string[] = [];
  for (let k = 0; k < count; k++) {
    const walk = (node: Node): string => {
      switch (node.type) {
        case 'Pattern':
        case 'Group':
        case 'CapturingGroup': {
          const alt = node.alternatives[k % node.alternatives.length];
          return alt.elements.map(walk).join('');
        }
        case 'Alternative':
          return node.elements.map(walk).join('');
        case 'Quantifier': {
          const reps = Math.min(node.min + (k % 2), node.max);
          let out = '';
          for (let i = 0; i < reps; i++) out += walk(node.element);
          return out;
        }
        case 'Character':
          return String.fromCodePoint(node.value);
        case 'CharacterClass':
        case 'CharacterSet':
        case 'ExpressionCharacterClass': {
          const hit = accepted(node.raw);
          return hit.length > 0 ? hit[k % hit.length] : '';
        }
        default:
          // Assertions, backreferences: no text of their own.
          return '';
      }
    };
    samples.push(walk(pattern));
  }
  return [...new Set(samples)];
}
