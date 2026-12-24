// JSON of sealed batches, on the runtime's own parser. JSON.parse decides what
// is JSON and gives every value. scanJson only looks at a text that JSON.parse
// has accepted, for what the parser does not report: a member given twice, a
// number that is not spelled as an integer, and where a member's value lies.

// Every whole number that these formats use is at most this one.
const maxInteger = 2n ** 53n;

/** Parsed JSON, or undefined (which no JSON text gives) when it is not JSON. */
export function parseJson(text: string): unknown {
  try {
    const value: unknown = JSON.parse(text);
    return value;
  } catch {
    // A syntax error can quote the text, which may be an opened answer or a
    // job file. Nothing of it goes on.
    return undefined;
  }
}

export interface JsonFacts {
  /** An object, at any depth, gives a member twice (names after escapes). */
  duplicate: boolean;
  /** A number has a fraction or an exponent in its spelling. */
  fraction: boolean;
  /** Each member of the outermost object with the exact text of its value. */
  members: Map<string, string>;
  /** The text with 0.5 in place of every number that is not spelled as an integer of at most 2^53. */
  integers: string;
}

// The closing quotation mark of the string that opens at `start`.
function stringEnd(text: string, start: number): number {
  let end = text.indexOf('"', start + 1);
  while (end >= 0) {
    let slashes = 0;
    while (text[end - 1 - slashes] === "\\") slashes++;
    if (slashes % 2 === 0) return end;
    end = text.indexOf('"', end + 1);
  }
  return text.length;
}

/** Facts about a text that parseJson has accepted. */
export function scanJson(text: string): JsonFacts {
  const facts: JsonFacts = { duplicate: false, fraction: false, members: new Map(), integers: "" };
  let copied = 0;
  // One entry for each open container: an object's names so far, or null for an array.
  const open: (Set<string> | null)[] = [];
  let member: { name: string; start: number } | null = null;
  const number = /-?[0-9]+([.eE][-+.0-9eE]*)?/y;
  for (let at = 0; at < text.length; at++) {
    const ch = text.charAt(at);
    if (ch === '"') {
      const start = at;
      at = stringEnd(text, at);
      const names = open.at(-1);
      if (!names) continue;
      let next = at + 1;
      while (" \t\n\r".includes(text.charAt(next)) && next < text.length) next++;
      if (text[next] !== ":") continue;
      const name = String(parseJson(text.slice(start, at + 1)));
      if (names.has(name)) facts.duplicate = true;
      names.add(name);
      at = next;
      if (open.length === 1) member = { name, start: next + 1 };
    } else if (ch === "{" || ch === "[") {
      open.push(ch === "{" ? new Set() : null);
    } else if (ch === "}" || ch === "]" || ch === ",") {
      if (open.length === 1 && member !== null) {
        facts.members.set(member.name, text.slice(member.start, at).trim());
        member = null;
      }
      if (ch !== ",") open.pop();
    } else if (ch === "-" || (ch >= "0" && ch <= "9")) {
      number.lastIndex = at;
      const found = number.exec(text);
      const spelled = found?.[0] ?? ch;
      const fraction = found?.[1] !== undefined;
      if (fraction) facts.fraction = true;
      if (fraction || (spelled.length > 15 && BigInt(spelled) > maxInteger)) {
        facts.integers += text.slice(copied, at) + "0.5";
        copied = at + spelled.length;
      }
      at += spelled.length - 1;
    }
  }
  facts.integers += text.slice(copied);
  return facts;
}

/**
 * JSON in which a number counts as an integer only when it is spelled as one
 * and is at most 2^53: any other number is given as 0.5. Undefined when the
 * text is not JSON, or when `once` is set and an object, at any depth, gives a
 * member twice. Otherwise the last one counts.
 */
export function integerJson(text: string, once: boolean): unknown {
  if (parseJson(text) === undefined) return undefined;
  const { duplicate, integers } = scanJson(text);
  return once && duplicate ? undefined : parseJson(integers);
}
