// JSON of sealed batches, on the runtime's own parser. JSON.parse decides what
// is JSON and gives every value. scanJson only looks at a text that JSON.parse
// has accepted, for what the parser does not report: a member given twice, a
// number that is not spelled as an integer, and where a member's value lies.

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
  const facts: JsonFacts = { duplicate: false, fraction: false, members: new Map() };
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
      if (found?.[1] !== undefined) facts.fraction = true;
      at += (found?.[0].length ?? 1) - 1;
    }
  }
  return facts;
}
