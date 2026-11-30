// Extract one version's section from CHANGELOG.md, for use as GitHub release
// notes (#385). The publish workflow pipes this into `gh release create`, so a
// release always carries the real changelog rather than the bare tag message.
//
// Usage: node scripts/changelog-section.mjs 5.10.0 [path/to/CHANGELOG.md]
//
// Exits non-zero when the version has no section — a release with empty notes is
// a silent documentation hole, so the workflow should fail loudly instead.
import { readFileSync } from "node:fs";

const HEADING = /^## \[?(\d+\.\d+\.\d+[^\]\s]*)\]?/;

/**
 * Return the body of `version`'s section: everything after its heading, up to
 * (not including) the next version heading. Trailing blank lines are trimmed.
 */
export function extractSection(changelog, version) {
  const lines = changelog.split("\n");
  let start = -1;
  for (let i = 0; i < lines.length; i++) {
    const m = HEADING.exec(lines[i]);
    if (!m) continue;
    if (start === -1) {
      if (m[1] === version) start = i + 1;
      continue;
    }
    // First heading after ours closes the section.
    return lines.slice(start, i).join("\n").trim();
  }
  if (start === -1) return null;
  return lines.slice(start).join("\n").trim();
}

/**
 * GitHub refuses a release body over 125 000 characters (HTTP 422), and the release step
 * runs after `npm publish`, so an oversized section left v7.7.0 published with no release.
 * The margin below the limit covers GitHub counting characters differently from
 * JavaScript's UTF-16 length.
 */
const MAX_NOTES = 120_000;

const NOTICE = (tag) =>
  `\n\n_The notes are shortened: GitHub limits a release to 125 000 characters. ` +
  `The full list for ${tag} is in the changelog linked below._`;

/** `### Security` is never shortened while another section still has an entry to give. */
const isSecurity = (part) => /^### Security\b/.test(part.head);

/**
 * Splits a section into its `### ` subsections, and each one into its heading text and
 * its entries. An entry starts at `- ` in column 0 and runs over every line up to the
 * next one, so a cut between entries never splits a multi-line bullet.
 */
function parseParts(section) {
  return section.split(/\n(?=### )/).map((text) => {
    const chunks = text.split(/\n(?=- )/);
    const head = chunks[0].startsWith("- ") ? "" : chunks.shift();
    return { text, head, bullets: chunks, kept: chunks.length };
  });
}

function renderPart(part) {
  const omitted = part.bullets.length - part.kept;
  if (omitted === 0) return part.text;
  const kept = [part.head, ...part.bullets.slice(0, part.kept)].filter((c) => c !== "");
  const noun = omitted === 1 ? "entry" : "entries";
  return `${kept.join("\n").trimEnd()}\n\n_… and ${omitted} more ${noun} in the changelog._\n`;
}

const renderParts = (parts) => parts.map(renderPart).join("\n").trimEnd();

/** The largest subsection that still has an entry to drop, Security only when none other has. */
function largestShrinkable(parts) {
  const open = parts.filter((p) => p.kept > 0);
  const pool = open.some((p) => !isSecurity(p)) ? open.filter((p) => !isSecurity(p)) : open;
  let best = null;
  for (const p of pool) if (!best || renderPart(p).length > renderPart(best).length) best = p;
  return best;
}

/**
 * Fits `section` into `budget` by dropping whole trailing entries from the largest
 * subsection first, saying in each one how many it left out. The changelog puts
 * `### Security` last, so cutting from the end dropped 19 of v7.7.0's 20 Security
 * entries and stopped mid-sentence; Security is now kept whole.
 */
function fitSection(section, budget, tag) {
  if (section.length <= budget) return section;
  const notice = NOTICE(tag);
  const parts = parseParts(section);
  let body = renderParts(parts);
  while (body.length + notice.length > budget) {
    const part = largestShrinkable(parts);
    if (!part) break;
    part.kept -= 1;
    body = renderParts(parts);
  }
  // Headings and omission lines alone exceed the budget only for a section made of
  // thousands of headings; the old line cut still bounds the size.
  if (body.length + notice.length > budget) {
    body = body.slice(0, Math.max(0, body.lastIndexOf("\n", budget - notice.length))).trimEnd();
  }
  return body + notice;
}

/** Release notes = the section plus verification pointers, within GitHub's size limit. */
export function renderNotes(section, tag) {
  const tail = renderTail(tag);
  return `${fitSection(section, MAX_NOTES - tail.length - 1, tag)}\n${tail}`;
}

function renderTail(tag) {
  return [
    "",
    "---",
    "",
    `Full changelog: https://github.com/sandstream/kit/blob/${tag}/CHANGELOG.md`,
    "",
    "Verify this release:",
    "```",
    `git tag -v ${tag}`,
    "npm audit signatures",
    "```",
    "",
  ].join("\n");
}

// Only run as a CLI when invoked directly, so the test can import the helpers.
if (process.argv[1] && process.argv[1].endsWith("changelog-section.mjs")) {
  const version = process.argv[2];
  const path = process.argv[3] ?? "CHANGELOG.md";
  if (!version) {
    console.error("usage: node scripts/changelog-section.mjs <version> [changelog]");
    process.exit(2);
  }
  const section = extractSection(readFileSync(path, "utf8"), version);
  if (!section) {
    console.error(`no CHANGELOG section found for ${version} in ${path}`);
    process.exit(1);
  }
  process.stdout.write(renderNotes(section, `v${version}`));
}
