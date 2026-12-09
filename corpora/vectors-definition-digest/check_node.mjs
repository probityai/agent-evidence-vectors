// A path to the digests that shares no code with the Python reader: plain Node, no packages.
// ECMAScript number form and JSON string escaping come from V8 itself, and member names sort by
// UTF-16 code units, which is the default order of a JavaScript string sort.
//
//   node corpora/vectors-definition-digest/check_node.mjs
//
// It recomputes, for every digest, pair and contested case and under the three RFC 8785 rules,
// the digest or verdict the manifest holds under `profiles`, and for every listing the decision
// of the recommended rule. Exit 0 when every one agrees.
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

const here = new URL("./", import.meta.url);
const manifest = JSON.parse(readFileSync(new URL("MANIFEST.json", here), "utf8"));
const SIX = ["name", "title", "description", "inputSchema", "outputSchema", "annotations"];
const RULES = ["whole", "whole-minus-top-meta", "six-field-list"];

const jcs = (v) =>
  v === null || typeof v !== "object" ? JSON.stringify(v)
  : Array.isArray(v) ? "[" + v.map(jcs).join(",") + "]"
  : "{" + Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + jcs(v[k])).join(",") + "}";

const inDomain = (v) =>
  typeof v === "number" ? Number.isFinite(v) && Math.abs(v) < 2 ** 53
  : Array.isArray(v) ? v.every(inDomain)
  : v !== null && typeof v === "object" ? Object.values(v).every(inDomain)
  : true;

const preimage = (obj, rule) => {
  if (rule === "whole") return obj;
  if (rule === "whole-minus-top-meta") {
    const { _meta, ...rest } = obj;
    return rest;
  }
  if (!("inputSchema" in obj)) return undefined;
  const tool = {};
  for (const k of SIX) if (obj[k] !== undefined && obj[k] !== null) tool[k] = obj[k];
  return { profile: "agentavow.mcp-tool-definition.v1", tool };
};

const digest = (obj, rule) => {
  const body = preimage(obj, rule);
  if (body === undefined) return "n/a";
  if (!inDomain(body)) return "no_digest";
  return "sha256:" + createHash("sha256").update(jcs(body), "utf8").digest("hex");
};

const verdict = (a, b) =>
  a === "n/a" || b === "n/a" ? "n/a"
  : a === "no_digest" || b === "no_digest" ? "not_established"
  : a === b ? "match" : "changed";

const listing = (c) => {
  if (c.pages.length === 0 || c.pages[c.pages.length - 1].nextCursor) return "not_established";
  const named = c.pages.flatMap((p) => p.tools).filter((t) => t.name === c.pin.name);
  if (named.length === 0) return "absent";
  if (named.length > 1) return "not_established";
  return verdict(c.pin.digest, digest(named[0], "whole"));
};

let compared = 0;
let disagreed = 0;
for (const row of manifest.vectors) {
  const c = JSON.parse(readFileSync(new URL(row.path + "/case.json", here), "utf8"));
  const answers = [];
  if (row.kind === "listing") {
    answers.push(["listing", listing(c), row.expected.decision]);
  } else {
    for (const rule of RULES) {
      const got = row.kind === "digest" ? digest(c.object, rule) : verdict(digest(c.approved, rule), digest(c.served, rule));
      answers.push([rule, got, row.profiles[rule]]);
    }
  }
  for (const [rule, got, want] of answers) {
    compared++;
    if (got !== want) {
      disagreed++;
      console.log(`DIFF ${row.id} ${rule}: node ${got}, manifest ${want}`);
    }
  }
}
console.log(`node path: ${compared - disagreed} of ${compared} answers agree`);
process.exit(disagreed ? 1 : 0);
