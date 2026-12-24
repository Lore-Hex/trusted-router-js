import assert from "node:assert/strict";
import test from "node:test";
import { integerJson, parseJson, scanJson } from "../dist/internal/sealed-json.js";

const facts = (text) => {
  assert.notEqual(parseJson(text), undefined, text);
  const { duplicate, fraction, members } = scanJson(text);
  return { duplicate, fraction, members: Object.fromEntries(members) };
};

test("what is not JSON gives undefined and no error that quotes it", () => {
  for (const text of ["", "{", '{"a":1}x', "NaN", '{"a":Infinity}', "\ufeff{}", '"a\nb"', "01", "[1,]"]) {
    assert.equal(parseJson(text), undefined);
  }
  assert.equal(parseJson("null"), null);
});

test("members, duplicates at any depth and spelled fractions", () => {
  assert.deepEqual(facts('{"a": {"b":[1, 2]} , "c":"}\\"," , "d":-0,"e":true}'), {
    duplicate: false, fraction: false,
    members: { a: '{"b":[1, 2]}', c: '"}\\","', d: "-0", e: "true" },
  });
  assert.equal(facts('{"a":1,"b":{"a":1}}').duplicate, false);
  assert.equal(facts('[{"a":1},{"a":1}]').duplicate, false);
  for (const text of ['{"a":1,"a":1}', '{"a":1,"\\u0061":2}', '[0,{"x":[{"k":1 , "k" : 2}]}]', '{"\\\\":1,"\\\\":2}']) {
    assert.equal(facts(text).duplicate, true, text);
  }
  for (const text of ["1.0", "[1e0]", '{"a":-2E+3}', '{"a":[0,1.5]}']) assert.equal(facts(text).fraction, true, text);
  for (const text of ["10", "[0,-1]", '{"1.5":"1e5"}', "[true,false,null]"]) assert.equal(facts(text).fraction, false, text);
  assert.deepEqual(facts("{}").members, {});
  assert.deepEqual(facts(' {"a" :[ ] } ').members, { a: "[ ]" });
  assert.deepEqual(facts('[{"a":1}]').members, {});
});

test("a number is an integer only when it is spelled as one, and is at most 2^53", () => {
  for (const [text, value] of [["1", 1], ["-0", -0], ["-7", -7], ["9007199254740992", 2 ** 53], ["0", 0],
    ["1.0", 0.5], ["1e0", 0.5], ["10E-1", 0.5], ["9007199254740993", 0.5], ["-9007199254740993", -9007199254740992],
    ["123456789012345678901234567890", 0.5]]) {
    assert.deepEqual(integerJson(`{"a": ${text} ,"b":[${text}],"c":"${text}"}`, true), { a: value, b: [value], c: text }, text);
  }
  assert.equal(integerJson('{"a":1,"a":2}', true), undefined);
  assert.deepEqual(integerJson('{"a":1,"a":2}', false), { a: 2 });
  assert.equal(integerJson('{"a":1', false), undefined);
});

// Texts made at random, each with its facts known from how it was made.
test("the scan agrees with 3,000 generated texts", () => {
  let state = 20_261_224;
  const next = (bound) => {
    state = (Math.imul(state, 1_103_515_245) + 12_345) >>> 0;
    return (state >>> 8) % bound;
  };
  // Around every number that is not spelled as an integer, until the text is made.
  const mark = "\u0001";
  const plain = (text) => text.replaceAll(mark, "");
  const pick = (values) => values[next(values.length)];
  const space = () => pick(["", "", "", " ", "\n", "\t \r\n"]);
  const names = ["a", "b", "status", "", "\\", '"', "\u00e9", "{", "}:,[", "__proto__", "1"];
  const spell = (text) => next(3) === 0
    ? '"' + [...text].map((ch) => "\\u" + ch.charCodeAt(0).toString(16).padStart(4, "0")).join("") + '"'
    : JSON.stringify(text);
  function value(depth, made) {
    const kind = next(depth > 3 ? 5 : 8);
    if (kind === 0) return pick(["true", "false", "null"]);
    if (kind === 1) return spell(pick(names));
    if (kind === 2) return pick(["0", "-0", "17", "-9007199254740993"]);
    if (kind === 3) { made.fraction = true; return mark + pick(["1.0", "-0.5", "1e3", "2E-7", "0.10e+2"]) + mark; }
    if (kind === 4) return pick(["[]", "{}", "[ ]", "{ }"]);
    if (kind === 5) return "[" + Array.from({ length: 1 + next(3) }, () => space() + value(depth + 1, made) + space()).join(",") + "]";
    const seen = new Set();
    const parts = Array.from({ length: 1 + next(4) }, () => {
      const name = pick(names);
      if (seen.has(name)) made.duplicate = true;
      seen.add(name);
      const text = value(depth + 1, made);
      if (depth === 0) made.members[name] = text;
      return space() + spell(name) + space() + ":" + space() + text + space();
    });
    return "{" + parts.join(",") + "}";
  }
  const seen = { duplicate: 0, fraction: 0, members: 0 };
  for (let i = 0; i < 3000; i++) {
    const made = { duplicate: false, fraction: false, members: Object.create(null) };
    const marked = space() + value(0, made) + space();
    const text = plain(marked);
    const scanned = scanJson(text);
    assert.notEqual(parseJson(text), undefined, text);
    assert.deepEqual([scanned.duplicate, scanned.fraction], [made.duplicate, made.fraction], text);
    assert.deepEqual([...scanned.members].sort(),
      Object.entries(made.members).map(([name, member]) => [name, plain(member)]).sort(), text);
    assert.equal(scanned.integers, marked.replace(/\u0001[^\u0001]*\u0001/g, "0.5"));
    for (const [name, member] of scanned.members) {
      // The text of a member is the value that the parser gives.
      assert.deepEqual(parseJson(member), Object.getOwnPropertyDescriptor(parseJson(text), name).value, text);
    }
    for (const key of ["duplicate", "fraction"]) seen[key] += Number(made[key]);
    seen.members += scanned.members.size;
  }
  assert.ok(seen.duplicate > 100 && seen.fraction > 100 && seen.members > 1000, JSON.stringify(seen));
});
