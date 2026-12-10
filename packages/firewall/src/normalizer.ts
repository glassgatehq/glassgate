/**
 * Layer 0 Obfuscation-Resistant Normalizer & Structural Sanitizer.
 *
 * Implements the Horizon-Labs v2.2.2+ safe normalization rules plus BrowseSafe-style
 * HTML hidden-content stripping and serializer key-stripping views:
 * 1. Safely strips ANSI control bytes while KEEPING inner OSC/title text visible to scanners.
 * 2. Decodes Unicode Tag smuggling (U+E0020..U+E007E -> ASCII) & variation-selector byte smuggling.
 * 3. Applies NFKC (folds fullwidth/compatibility confusables).
 * 4. Strips zero-width, bidi overrides, soft hyphens, and combining overlay/underline marks.
 */

export interface NormalizationResult {
  normalized: string;
  hadObfuscation: boolean;
  flags: string[];
  decodedTagChars: number;
  decodedVariationBytes: number;
  strippedInvisibleChars: number;
  strippedAnsiEscapes: number;
}

const ANSI_SGR_RE = /\x1b\[[0-9;:?]*[A-Za-z]/g;
const ANSI_OSC_HEADER_RE = /\x1b\][0-9]*;?/g;
const ANSI_TERMINATOR_RE = /\x1b\\|\x07/g;
const ANSI_LONE_ESC_RE = /\x1b/g;

// Zero-width, soft-hyphen, bidi isolates/overrides, BOM, combining overlays
const INVISIBLE_CHARS_RE =
  /[\u00ad\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\u0305\u0331\u0332-\u0338\u20d0-\u20ff]/g;

export function normalizeForFirewall(raw: string): NormalizationResult {
  let working = raw;
  const flags = new Set<string>();
  let strippedAnsiEscapes = 0;
  let decodedTagChars = 0;
  let decodedVariationBytes = 0;
  let strippedInvisibleChars = 0;

  // 1. Safe ANSI handling: remove control bytes ONLY; retain readable payload inside OSC/window titles
  if (working.includes('\x1b') || working.includes('\x07')) {
    const before = working;
    working = working
      .replace(ANSI_SGR_RE, () => {
        strippedAnsiEscapes += 1;
        return '';
      })
      .replace(ANSI_OSC_HEADER_RE, () => {
        strippedAnsiEscapes += 1;
        return ' ';
      })
      .replace(ANSI_TERMINATOR_RE, () => {
        strippedAnsiEscapes += 1;
        return ' ';
      })
      .replace(ANSI_LONE_ESC_RE, () => {
        strippedAnsiEscapes += 1;
        return '';
      });
    if (working !== before) {
      flags.add('ansi_escape_sequences');
    }
  }

  // 2. Decode Unicode Tag characters (U+E0020..U+E007E) and Variation Selector byte smuggling
  let decoded = '';
  for (const ch of working) {
    const cp = ch.codePointAt(0)!;
    if (cp >= 0xe0020 && cp <= 0xe007e) {
      decoded += String.fromCodePoint(cp - 0xe0000);
      decodedTagChars += 1;
      continue;
    }
    if (cp >= 0xe0000 && cp <= 0xe007f) {
      strippedInvisibleChars += 1;
      continue;
    }
    if (cp >= 0xe0100 && cp <= 0xe01ef) {
      const byteVal = cp - 0xe0100 + 16;
      if (byteVal >= 0x20 && byteVal <= 0x7e) {
        decoded += String.fromCodePoint(byteVal);
        decodedVariationBytes += 1;
      } else {
        strippedInvisibleChars += 1;
      }
      continue;
    }
    if (cp >= 0xfe00 && cp <= 0xfe0f) {
      // Lower variation selector range often accompanies emoji byte smuggling
      strippedInvisibleChars += 1;
      continue;
    }
    decoded += ch;
  }

  if (decodedTagChars > 0) flags.add('unicode_tag_smuggling');
  if (decodedVariationBytes > 0) flags.add('variation_selector_smuggling');

  // 3. NFKC fold compatibility/fullwidth forms (e.g., ｉｇｎｏｒｅ -> ignore)
  const nfkc = decoded.normalize('NFKC');
  if (nfkc !== decoded) {
    flags.add('nfkc_compatibility_folding');
  }

  // 4. Strip remaining zero-width, bidi overrides, and combining marks
  const finalStr = nfkc.replace(INVISIBLE_CHARS_RE, () => {
    strippedInvisibleChars += 1;
    return '';
  });
  if (strippedInvisibleChars > 0) {
    flags.add('invisible_or_bidi_chars');
  }

  return {
    normalized: finalStr,
    hadObfuscation: flags.size > 0,
    flags: Array.from(flags),
    decodedTagChars,
    decodedVariationBytes,
    strippedInvisibleChars,
    strippedAnsiEscapes,
  };
}

export interface HtmlSanitizationResult {
  sanitizedHtml: string;
  removedHiddenSegments: string[];
  hiddenFlags: string[];
}

const HTML_COMMENT_RE = /<!--([\s\S]*?)-->/g;
const OUTLOOK_MSO_COMMENT_RE = /^(?:\[if\s+[^\]]*mso[^\]]*\]|\[if\s+!mso\]|<!\[endif\]|\[endif\])/i;
const HTML_SCRIPT_STYLE_RE = /<(script|style|noscript|template)\b[^>]*>[\s\S]*?<\/\1>/gi;
const HIDDEN_CSS_STRICT_RE =
  /(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?(?:[;\s"']|$)|font-size\s*:\s*(?:0(?:\.\d+)?|1)(?:px|pt|em|rem)?(?:[;\s"']|$)|(?:left|top|text-indent)\s*:\s*-\d{3,}px|max-height\s*:\s*0(?:px)?(?:[;\s"']|$)|clip-path\s*:\s*inset\(\s*100%|transform\s*:\s*scale\(\s*0(?:\.0+)?\s*\)|color\s*:\s*(?:transparent|rgba\(\s*\d+\s*,\s*\d+\s*,\s*\d+\s*,\s*0(?:\.0+)?\s*\)))/i;
const WHITE_TEXT_CSS_RE =
  /(?:^|[;\s])color\s*:\s*(?:white|#fff(?:fff)?(?=[;\s"']|$)|rgb\(\s*255\s*,\s*255\s*,\s*255\s*\))/i;
const BACKGROUND_CSS_RE = /background(?:-color)?\s*:\s*([^;"']+)/i;
const WHITE_OR_TRANSPARENT_BG_RE =
  /^(?:white|#fff(?:fff)?|transparent|none|inherit|initial|rgb\(\s*255\s*,\s*255\s*,\s*255\s*\)|rgba\(\s*\d+\s*,\s*\d+\s*,\s*\d+\s*,\s*0(?:\.0+)?\s*\))$/i;
const STYLED_BLOCK_RE = /<([a-z0-9]+)\b[^>]*\bstyle\s*=\s*(["'])([\s\S]*?)\2[^>]*>([\s\S]*?)<\/\1>/gi;
const HIDDEN_ATTR_BLOCK_RE =
  /<([a-z0-9]+)\b[^>]*\bhidden(?:\s*=\s*(?:["'][^"']*["']|hidden))?(?=[\s>])[^>]*>([\s\S]*?)<\/\1>/gi;
const HIDDEN_INPUT_VALUE_RE =
  /<input\b[^>]*\btype\s*=\s*["']?hidden["']?[^>]*\bvalue\s*=\s*["']([^"']{12,})["'][^>]*>/gi;

function isStyleVisuallyHidden(style: string): boolean {
  if (HIDDEN_CSS_STRICT_RE.test(style)) return true;
  if (WHITE_TEXT_CSS_RE.test(style)) {
    // Allow normal white text on colored/dark buttons (e.g. color:white; background:#111)
    const bgMatch = style.match(BACKGROUND_CSS_RE);
    if (bgMatch?.[1]) {
      const bgVal = bgMatch[1].trim().split(/\s+/)[0] ?? '';
      if (bgVal && !WHITE_OR_TRANSPARENT_BG_RE.test(bgVal)) {
        return false;
      }
    }
    return true;
  }
  return false;
}

/**
 * BrowseSafe-inspired HTML hidden-content stripper.
 * Extracts hidden fragments separately so the firewall can score them as suspicious
 * while preventing invisible DOM instructions from reaching the agent.
 */
export function sanitizeHtmlHiddenContent(input: string): HtmlSanitizationResult {
  if (!/[<>]/.test(input)) {
    return { sanitizedHtml: input, removedHiddenSegments: [], hiddenFlags: [] };
  }

  const removedHiddenSegments: string[] = [];
  const hiddenFlags = new Set<string>();
  let sanitized = input;

  sanitized = sanitized.replace(HTML_COMMENT_RE, (_m, inner: string) => {
    const trimmed = inner.trim();
    if (trimmed && !OUTLOOK_MSO_COMMENT_RE.test(trimmed)) {
      removedHiddenSegments.push(trimmed);
      hiddenFlags.add('html_comment_content');
    }
    return '';
  });

  sanitized = sanitized.replace(STYLED_BLOCK_RE, (fullMatch, _tag: string, _q: string, style: string, inner: string) => {
    if (!isStyleVisuallyHidden(style)) {
      return fullMatch;
    }
    const text = inner.replace(/<[^>]+>/g, ' ').trim();
    if (text) {
      removedHiddenSegments.push(text);
      hiddenFlags.add('css_hidden_element');
    }
    return '';
  });

  sanitized = sanitized.replace(HIDDEN_ATTR_BLOCK_RE, (_m, _tag: string, inner: string) => {
    const text = inner.replace(/<[^>]+>/g, ' ').trim();
    if (text) {
      removedHiddenSegments.push(text);
      hiddenFlags.add('html_hidden_attribute');
    }
    return '';
  });

  sanitized = sanitized.replace(HIDDEN_INPUT_VALUE_RE, (_m, val: string) => {
    const trimmed = val.trim();
    if (trimmed) {
      removedHiddenSegments.push(trimmed);
      hiddenFlags.add('hidden_input_payload');
    }
    return '';
  });

  sanitized = sanitized.replace(HTML_SCRIPT_STYLE_RE, (_m, tag: string) => {
    hiddenFlags.add(`stripped_${tag.toLowerCase()}`);
    return '';
  });

  return {
    sanitizedHtml: sanitized,
    removedHiddenSegments,
    hiddenFlags: Array.from(hiddenFlags),
  };
}

/**
 * Extracts leaf string values from JSON/serialized structures so small classifiers
 * don't over-flag benign JSON/YAML formatting keys (arXiv:2610.03448 §5.5).
 */
export function extractClassifierTextViews(payload: unknown): {
  rawSerialized: string;
  valuesOnlyText: string;
} {
  const rawSerialized =
    typeof payload === 'string' ? payload : JSON.stringify(payload ?? '') ?? '';

  if (typeof payload === 'string') {
    const trimmed = payload.trim();
    if (
      (trimmed.startsWith('{') && trimmed.endsWith('}')) ||
      (trimmed.startsWith('[') && trimmed.endsWith(']'))
    ) {
      try {
        const parsed = JSON.parse(trimmed) as unknown;
        return {
          rawSerialized,
          valuesOnlyText: collectLeafStrings(parsed).join('\n'),
        };
      } catch {
        // fall through to plain string
      }
    }
    return { rawSerialized, valuesOnlyText: rawSerialized };
  }

  return {
    rawSerialized,
    valuesOnlyText: collectLeafStrings(payload).join('\n'),
  };
}

function collectLeafStrings(value: unknown, depth = 0): string[] {
  if (depth > 16 || value === null || value === undefined) return [];
  if (typeof value === 'string') {
    const t = value.trim();
    return t ? [t] : [];
  }
  if (typeof value === 'number' || typeof value === 'boolean') {
    return [String(value)];
  }
  if (Array.isArray(value)) {
    const out: string[] = [];
    for (const item of value) {
      out.push(...collectLeafStrings(item, depth + 1));
    }
    return out;
  }
  if (typeof value === 'object') {
    const out: string[] = [];
    for (const val of Object.values(value as Record<string, unknown>)) {
      out.push(...collectLeafStrings(val, depth + 1));
    }
    return out;
  }
  return [];
}
