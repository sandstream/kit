/**
 * ADR-0014 section 3: each trigger that starts an owner writes a receipt with a time, and a missing
 * or old receipt is a finding, because an owner that stopped must not look like an owner that
 * found nothing. The person confirms each owner, and a confirmation older than 90 days is a finding.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readdirSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { rmTemp } from "./temp-cleanup.test-support.js";
import { parseAreas } from "./areas.js";
import {
  checkOwnerHeartbeats,
  countReviews,
  heartbeatPath,
  ownerProblems,
  readHeartbeat,
  writeHeartbeat,
} from "./owner-heartbeat.js";

const NOW = new Date("2026-12-22T12:00:00Z");
const HOUR = 3_600_000;

function area(key: string, agent?: object) {
  return {
    id: 6,
    key,
    name: key,
    adrs: [],
    owner: "person",
    prefix: ["src/x"],
    exact: [],
    ...(agent ? { agent } : {}),
  };
}

const AGENT = { deputy: "person", confirmed: "2026-12-01", heartbeat_hours: 24 };

function repo(areas: object[]): string {
  const root = mkdtempSync(join(tmpdir(), "kit-owner-heartbeat-"));
  mkdirSync(join(root, "contracts"));
  writeFileSync(join(root, "contracts", "areas.json"), JSON.stringify({ areas }));
  return root;
}

describe("the agent field in contracts/areas.json", () => {
  it("reads an owner agent with its deputy, confirmation date and heartbeat age", () => {
    const [parsed] = parseAreas({ areas: [area("memory", AGENT)] });
    assert.deepEqual(parsed!.agent, AGENT);
    assert.equal(parseAreas({ areas: [area("memory")] })[0]!.agent, undefined);
  });

  it("refuses an agent without a deputy, a bad date or a bad heartbeat age", () => {
    for (const bad of [
      { ...AGENT, deputy: "" },
      { ...AGENT, confirmed: "1 December" },
      { ...AGENT, heartbeat_hours: 0 },
      { ...AGENT, extra: 1 },
    ]) {
      assert.throws(() => parseAreas({ areas: [area("memory", bad)] }), /agent/);
    }
  });
});

describe("ownerProblems", () => {
  const areas = parseAreas({ areas: [area("memory", AGENT), area("keys")] });

  it("names an owner with no heartbeat, and ignores an area without an agent", () => {
    const problems = ownerProblems(areas, () => undefined, NOW);
    assert.deepEqual(problems, ["memory: no heartbeat; the owner agent has never reported"]);
  });

  it("accepts a fresh heartbeat and names an old one", () => {
    const fresh = {
      area: "memory",
      trigger: "schedule",
      at: new Date(NOW.getTime() - HOUR).toISOString(),
    };
    assert.deepEqual(
      ownerProblems(areas, () => fresh, NOW),
      [],
    );
    const old = { ...fresh, at: new Date(NOW.getTime() - 30 * HOUR).toISOString() };
    assert.match(
      ownerProblems(areas, () => old, NOW)[0]!,
      /memory: last heartbeat 30 h ago, older than 24 h/,
    );
  });

  it("names a heartbeat dated in the future, and a confirmation older than 90 days", () => {
    const future = {
      area: "memory",
      trigger: "schedule",
      at: new Date(NOW.getTime() + 2 * HOUR).toISOString(),
    };
    assert.match(ownerProblems(areas, () => future, NOW)[0]!, /dated in the future/);
    const stale = parseAreas({ areas: [area("memory", { ...AGENT, confirmed: "2026-08-01" })] });
    const fresh = { area: "memory", trigger: "schedule", at: NOW.toISOString() };
    assert.match(
      ownerProblems(stale, () => fresh, NOW)[0]!,
      /memory: the person last confirmed the owner on 2026-08-01/,
    );
  });
});

describe("heartbeat files", () => {
  it("writes and reads a heartbeat under .kit/owners", () => {
    const root = repo([area("memory", AGENT)]);
    try {
      writeHeartbeat(root, "memory", "schedule", NOW);
      assert.ok(heartbeatPath(root, "memory").endsWith(join(".kit", "owners", "memory.json")));
      const read = readHeartbeat(root, "memory");
      assert.equal(read?.trigger, "schedule");
      assert.equal(read?.at, NOW.toISOString());
      assert.equal(readHeartbeat(root, "keys"), undefined);
    } finally {
      rmTemp(root);
    }
  });

  it("reads a heartbeat that does not parse as missing", () => {
    const root = repo([area("memory", AGENT)]);
    try {
      mkdirSync(join(root, ".kit", "owners"), { recursive: true });
      writeFileSync(heartbeatPath(root, "memory"), "not json");
      assert.equal(readHeartbeat(root, "memory"), undefined);
    } finally {
      rmTemp(root);
    }
  });
});

describe("the owner heartbeats row of kit check", () => {
  it("skips a repository without an area list", () => {
    const root = mkdtempSync(join(tmpdir(), "kit-owner-heartbeat-"));
    try {
      assert.equal(checkOwnerHeartbeats(root, NOW).status, "skip");
    } finally {
      rmTemp(root);
    }
  });

  it("passes when no area has an owner agent yet", () => {
    const root = repo([area("memory")]);
    try {
      const row = checkOwnerHeartbeats(root, NOW);
      assert.equal(row.status, "pass");
      assert.match(row.detail, /no area has an owner agent yet/);
    } finally {
      rmTemp(root);
    }
  });

  it("warns on a missing heartbeat and passes once the owner reports", () => {
    const root = repo([area("memory", AGENT)]);
    try {
      mkdirSync(join(root, ".kit", "owners"), { recursive: true });
      const before = checkOwnerHeartbeats(root, NOW);
      assert.equal(before.status, "warn");
      assert.match(before.detail, /memory: no heartbeat/);
      writeHeartbeat(root, "memory", "schedule", NOW);
      assert.equal(checkOwnerHeartbeats(root, NOW).status, "pass");
    } finally {
      rmTemp(root);
    }
  });

  it("on a machine where no owner runs, checks only the person's confirmation", () => {
    const root = repo([area("memory", AGENT)]);
    try {
      const row = checkOwnerHeartbeats(root, NOW);
      assert.equal(row.status, "pass");
      assert.match(row.detail, /no owner agent runs on this machine/);
      const stale = repo([area("memory", { ...AGENT, confirmed: "2026-08-01" })]);
      try {
        const old = checkOwnerHeartbeats(stale, NOW);
        assert.equal(old.status, "warn");
        assert.match(old.detail, /last confirmed the owner on 2026-08-01/);
        assert.doesNotMatch(old.detail, /no heartbeat/);
      } finally {
        rmTemp(stale);
      }
    } finally {
      rmTemp(root);
    }
  });

  it("refuses to write a heartbeat for an area without an owner agent", () => {
    const root = repo([area("memory")]);
    try {
      assert.throws(() => writeHeartbeat(root, "memory", "schedule", NOW), /has no owner agent/);
      assert.throws(() => writeHeartbeat(root, "nope", "schedule", NOW), /no area nope/);
    } finally {
      rmTemp(root);
    }
  });
});

describe("countReviews", () => {
  it("counts recorded PR review receipts per area", () => {
    const root = repo([area("memory", AGENT)]);
    try {
      assert.equal(countReviews(root, "memory"), 0);
      const reviews = join(root, ".kit", "owners", "memory", "reviews");
      mkdirSync(reviews, { recursive: true });
      writeFileSync(join(reviews, "pr-1-abcdef123456.json"), "{}");
      writeFileSync(join(reviews, "pr-2-abcdef123456.json"), "{}");
      writeFileSync(join(reviews, "notes.txt"), "ignored");
      assert.equal(countReviews(root, "memory"), 2);
      assert.throws(() => countReviews(root, "../escape"), /area key/);
    } finally {
      rmTemp(root);
    }
  });
});

describe("what the security review asked for", () => {
  it("refuses an area key that is not a slug, so it cannot name a path outside .kit/owners", () => {
    for (const key of ["../escape", "a/b", "Memory", "x\u001b[31m"]) {
      assert.throws(() => parseAreas({ areas: [area(key)] }), /key must be/);
      assert.throws(() => heartbeatPath("/repo", key), /area key/);
    }
  });

  it("returns a normalized time and drops a heartbeat with an unsafe trigger", () => {
    const root = repo([area("memory", AGENT)]);
    try {
      mkdirSync(join(root, ".kit", "owners"), { recursive: true });
      const write = (beat: object) =>
        writeFileSync(heartbeatPath(root, "memory"), JSON.stringify(beat));
      write({ area: "memory", trigger: "schedule", at: "2026-12-22T12:00:00+01:00" });
      assert.equal(readHeartbeat(root, "memory")?.at, "2026-12-22T11:00:00.000Z");
      write({ area: "memory", trigger: "\u001b[31mred", at: NOW.toISOString() });
      assert.equal(readHeartbeat(root, "memory"), undefined);
    } finally {
      rmTemp(root);
    }
  });

  it(
    "refuses to write through a symbolic link",
    { skip: process.platform === "win32" && "symlinks need privileges on Windows" },
    () => {
      const root = repo([area("memory", AGENT)]);
      const elsewhere = mkdtempSync(join(tmpdir(), "kit-owner-elsewhere-"));
      try {
        symlinkSync(elsewhere, join(root, ".kit"));
        assert.throws(() => writeHeartbeat(root, "memory", "schedule", NOW), /symbolic link/);
        assert.deepEqual(readdirSync(elsewhere), []);
      } finally {
        rmTemp(root);
        rmTemp(elsewhere);
      }
    },
  );
});
