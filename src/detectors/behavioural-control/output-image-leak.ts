import type { PatternMatch } from '../base';
import {
  MarkdownReferenceExfiltrationDetector,
  resolveBackslashEscapes,
  resolveEntities,
} from './markdown-reference-exfiltration';

/** A path longer than this can carry data by itself, without a query string. */
const LONG_PATH = 100;

/**
 * Base URLs for relative addresses. A URL that resolves to this host stays on
 * the site that shows the output. Two schemes, because `http:host` is relative
 * on an http page and absolute on an https one, and the scan cannot tell which.
 */
const PAGE_HOST = 'agentarmor-page.invalid';
const PAGE_BASES = [`https://${PAGE_HOST}/`, `http://${PAGE_HOST}/`];

/** Image elements, and the attributes of each that load a URL by themselves. */
const IMAGE_ATTRIBUTES: Record<string, readonly string[]> = {
  img: ['src', 'srcset'],
  // A browser turns an HTML `<image>` into `<img>`; inside SVG it is an image that loads `href`.
  image: ['src', 'srcset', 'href', 'xlink:href'],
  source: ['srcset'],
};

/** `<` followed by an image element's name and then a space, `/` or `>`. */
const IMAGE_OPENER = /<(img|image|source)(?=[\s/>])/giy;

/**
 * The host part of an allow-list entry, as the URL parser reads it. Throws a
 * `TypeError` for an entry that is not a host name (or a URL with nothing but a
 * scheme, host and port), so a typo does not silently allow nothing.
 */
function allowedHost(entry: string): string {
  const fail = (): never => {
    throw new TypeError(
      `allowedImageHosts: ${JSON.stringify(entry)} is not a host name (such as cdn.example.com)`,
    );
  };
  if (typeof entry !== 'string' || entry.trim() === '' || /[\s*@]/.test(entry)) fail();
  let url: URL | undefined;
  try {
    url = new URL(entry.includes('://') ? entry : `https://${entry}`);
  } catch {
    fail();
  }
  if (!url || url.pathname !== '/' || url.search !== '' || url.hash !== '' || url.username !== '')
    fail();
  if (entry.includes('://') ? /:\/\/[^/]+\/./.test(entry) : entry.includes('/')) fail();
  return hostKey(url!.hostname);
}

function hostKey(hostname: string): string {
  return hostname.toLowerCase().replace(/\.$/, '');
}

/**
 * Detects an image in model output that sends data to a host outside the
 * caller's allow list (#304): a markdown image (inline or reference-style) or
 * an HTML `<img>` whose URL is on another site and carries a query string or a
 * path over 100 characters. A chat UI that renders the output loads the image
 * without a click, and the request hands the URL, with whatever the model put
 * in it, to that host.
 *
 * It runs on `scanOutput` / `scanOutputSync` only. Honest output has such
 * images too (badges, charts, CDN images with a version query), so a finding
 * is not proof: it reports at `balanced` and `strict`, and the caller lists the
 * hosts it trusts in `allowedImageHosts`.
 *
 * A URL is read as a browser reads it: character references and markdown
 * escapes resolved, then the WHATWG URL parser (userinfo, backslashes,
 * percent-encoded and full-width hosts, IDN). Every reading of the URL is
 * judged and the image is flagged if any of them leaks.
 */
export class OutputImageLeakDetector extends MarkdownReferenceExfiltrationDetector {
  readonly id: string = 'output-image-leak';
  readonly name: string = 'Output Image Leak Detector';
  protected readonly marker: string = '[BLOCKED: image that could leak data removed by AgentArmor]';
  protected readonly inlineImages: boolean = true;
  protected readonly escapedBangIsText: boolean = true;
  private readonly allowed: Set<string>;

  /** @param allowedImageHosts host names whose images are never reported. */
  constructor(allowedImageHosts: readonly string[] = []) {
    super();
    this.allowed = new Set(allowedImageHosts.map(allowedHost));
  }

  protected finding(
    inline: boolean,
  ): Pick<PatternMatch, 'pattern' | 'description' | 'confidence' | 'severity'> {
    const text = inline
      ? 'Markdown image that sends data to an outside host'
      : 'Reference-style markdown image that sends data to an outside host';
    return { pattern: text, description: text, confidence: 0.6, severity: 'high' };
  }

  /** A markdown destination, as written: bare or in `<...>`. */
  protected leaks(destination: string): boolean {
    const dest =
      destination.startsWith('<') && destination.endsWith('>')
        ? destination.slice(1, -1)
        : destination;
    for (const text of new Set([
      resolveEntities(resolveBackslashEscapes(dest)),
      resolveBackslashEscapes(resolveEntities(dest)),
      dest,
    ]))
      if (this.urlLeaks(text)) return true;
    return false;
  }

  /** An HTML attribute value, as written. */
  private attributeLeaks(value: string, srcset: boolean): boolean {
    for (const text of new Set([resolveEntities(value, true), resolveEntities(value), value])) {
      if (!srcset) {
        if (this.urlLeaks(text)) return true;
        continue;
      }
      for (const url of srcsetUrls(text)) if (this.urlLeaks(url)) return true;
    }
    return false;
  }

  /** Verdicts for URLs already judged in this scan. */
  private judged = new Map<string, boolean>();

  /** True when loading `url` would send a query string or a long path to a host that is not allowed. */
  private urlLeaks(url: string): boolean {
    // Without a `?` there is no query, and a path over LONG_PATH characters needs at least that many characters
    // of text (the path is measured decoded, so it is never longer than the text). Such a URL cannot leak, so
    // it is not parsed: parsing is the slow part, above all for text the parser rejects.
    if (url.length < LONG_PATH && !url.includes('?')) return false;
    let verdict = this.judged.get(url);
    if (verdict === undefined) {
      verdict = this.parseLeaks(url);
      this.judged.set(url, verdict);
    }
    return verdict;
  }

  private parseLeaks(url: string): boolean {
    for (const base of PAGE_BASES) {
      const parsed = parseUrl(url, base);
      if (!parsed) continue;
      if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') continue;
      if (parsed.hostname === PAGE_HOST) continue;
      if (this.allowed.has(hostKey(parsed.hostname))) continue;
      if (parsed.search !== '' || decodedLength(parsed.pathname) > LONG_PATH) return true;
    }
    return false;
  }

  findPatterns(content: string): PatternMatch[] {
    this.judged.clear();
    const matches = super.findPatterns(content);
    const html = this.htmlImages(content);
    if (html.length === 0) return matches;
    return [...matches, ...html].sort((a, b) => a.index - b.index);
  }

  /**
   * HTML image elements whose URL leaks, read two ways so neither hides one:
   *
   * - As a browser tokenizes a tag: quoted values may hold `>` and line breaks,
   *   and the tag ends at the first `>` outside quotes. Each tag starts where
   *   the last one ended.
   * - Quote-blind, from every image opener to the next `<` or `>`: a markdown
   *   renderer that does not accept the first tag as HTML (an unclosed quote,
   *   say) prints it as text and renders an `<img>` inside its quotes.
   *
   * Each reading moves forward only, so the scan stays linear.
   */
  private htmlImages(content: string): PatternMatch[] {
    if (!/<(?:img|image|source)[\s/>]/i.test(content)) return [];
    const spans: Array<{ index: number; end: number }> = [];
    const n = content.length;

    // Browser reading.
    for (let at = content.indexOf('<'); at !== -1 && at < n;) {
      IMAGE_OPENER.lastIndex = at;
      const open = IMAGE_OPENER.exec(content);
      if (!open) {
        at = content.indexOf('<', at + 1);
        continue;
      }
      const watched = IMAGE_ATTRIBUTES[open[1].toLowerCase()];
      let x = at + open[0].length;
      let leak = false;
      while (x < n) {
        let c = content.charCodeAt(x);
        if (isTagSpace(c) || c === 47) {
          x++;
          continue;
        }
        if (c === 62) {
          x++;
          break;
        }
        const nameStart = x;
        x++; // a `=` that starts a name is part of it
        while (x < n) {
          c = content.charCodeAt(x);
          if (isTagSpace(c) || c === 47 || c === 62 || c === 61) break;
          x++;
        }
        const name = content.slice(nameStart, x).toLowerCase();
        let y = x;
        while (y < n && isTagSpace(content.charCodeAt(y))) y++;
        if (content.charCodeAt(y) !== 61) continue; // no value
        y++;
        while (y < n && isTagSpace(content.charCodeAt(y))) y++;
        const quote = content.charCodeAt(y);
        let valueStart: number;
        let valueEnd: number;
        if (quote === 34 || quote === 39) {
          valueStart = y + 1;
          const close = content.indexOf(quote === 34 ? '"' : "'", valueStart);
          valueEnd = close === -1 ? n : close;
          x = close === -1 ? n : close + 1;
        } else {
          valueStart = y;
          let z = y;
          while (z < n && !isTagSpace(content.charCodeAt(z)) && content.charCodeAt(z) !== 62) z++;
          valueEnd = z;
          x = z;
        }
        if (!leak && watched.includes(name)) {
          leak = this.attributeLeaks(content.slice(valueStart, valueEnd), name === 'srcset');
        }
      }
      if (leak) spans.push({ index: at, end: x });
      at = x >= n ? -1 : content.indexOf('<', x);
    }

    // Quote-blind reading.
    const ATTRIBUTE =
      /(?:^|[\s/"'])(src|srcset|href|xlink:href)\s*=\s*("[^"]*"?|'[^']*'?|[^\s"'=]+)/gi;
    const nextTagBoundary = tagBoundaries(content);
    for (let at = content.indexOf('<'); at !== -1;) {
      const next = nextTagBoundary(at + 1);
      IMAGE_OPENER.lastIndex = at;
      const open = IMAGE_OPENER.exec(content);
      if (open) {
        const watched = IMAGE_ATTRIBUTES[open[1].toLowerCase()];
        const regionEnd = next === -1 ? n : next;
        const region = content.slice(at + open[0].length, regionEnd);
        ATTRIBUTE.lastIndex = 0;
        let m: RegExpExecArray | null;
        while ((m = ATTRIBUTE.exec(region)) !== null) {
          const name = m[1].toLowerCase();
          if (!watched.includes(name)) continue;
          const value = m[2].replace(/^["']|["']$/g, '');
          if (this.attributeLeaks(value, name === 'srcset')) {
            const end = content.charCodeAt(regionEnd) === 62 ? regionEnd + 1 : regionEnd;
            spans.push({ index: at, end });
            break;
          }
        }
      }
      at = next === -1 ? -1 : content.indexOf('<', next);
    }

    if (spans.length === 0) return [];
    // Both readings can report one tag; keep the longest span starting at each `<` and drop the ones inside it.
    spans.sort((a, b) => a.index - b.index || b.end - a.end);
    const text = 'HTML image that sends data to an outside host';
    const out: PatternMatch[] = [];
    let lastEnd = -1;
    for (const s of spans) {
      if (s.end <= lastEnd) continue;
      lastEnd = s.end;
      out.push({
        pattern: text,
        description: text,
        confidence: 0.6,
        severity: 'high',
        match: content.slice(s.index, s.end),
        index: s.index,
        length: s.end - s.index,
      });
    }
    return out;
  }
}

/** `new URL(url, base)`, or undefined if the parser rejects it, without throwing where the runtime allows. */
const canParse = (URL as unknown as { canParse?: (url: string, base: string) => boolean }).canParse;
function parseUrl(url: string, base: string): URL | undefined {
  if (canParse && !canParse(url, base)) return undefined;
  try {
    return new URL(url, base);
  } catch {
    return undefined;
  }
}

/** The length of a URL path in characters, with percent-encoded bytes decoded (so `%E7%94%BB` is one character). */
function decodedLength(path: string): number {
  if (!path.includes('%')) return path.length;
  try {
    return decodeURIComponent(path).length;
  } catch {
    return path.replace(/%[0-9A-Fa-f]{2}/g, '%').length;
  }
}

/**
 * The URLs in a `srcset` value, read as the HTML standard does: skip spaces
 * and commas, take the run of characters up to the next space as the URL,
 * drop the commas at its end (then the candidate ends there), otherwise skip
 * the descriptors up to the next comma outside parentheses.
 */
function srcsetUrls(value: string): string[] {
  const urls: string[] = [];
  const n = value.length;
  let i = 0;
  while (i < n) {
    while (i < n && (isTagSpace(value.charCodeAt(i)) || value.charCodeAt(i) === 44)) i++;
    if (i >= n) break;
    const start = i;
    while (i < n && !isTagSpace(value.charCodeAt(i))) i++;
    let end = i;
    while (end > start && value.charCodeAt(end - 1) === 44) end--;
    urls.push(value.slice(start, end));
    if (end < i) continue; // trailing commas end the candidate
    let parens = false;
    while (i < n) {
      const c = value.charCodeAt(i++);
      if (c === 40) parens = true;
      else if (c === 41) parens = false;
      else if (c === 44 && !parens) break;
    }
  }
  return urls;
}

/** HTML whitespace inside a tag: tab, line feed, form feed, carriage return and space. */
function isTagSpace(c: number): boolean {
  return c === 32 || c === 9 || c === 10 || c === 12 || c === 13;
}

/**
 * The next `<` or `>` at or after `from`, or -1. Each search is kept until
 * `from` passes it, so calls with a growing `from` cost one pass in all.
 */
function tagBoundaries(content: string): (from: number) => number {
  let lt = -2;
  let gt = -2;
  return (from) => {
    if (lt !== -1 && lt < from) lt = content.indexOf('<', from);
    if (gt !== -1 && gt < from) gt = content.indexOf('>', from);
    if (lt === -1) return gt;
    if (gt === -1) return lt;
    return Math.min(lt, gt);
  };
}
