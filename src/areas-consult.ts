/**
 * What an owner of an area needs to know (ADR-0014 step 3): the area, its owner, its source files,
 * the ADRs that bind it and the open items that name one of its files. Pure: the caller reads the
 * repository and the ledger, so this module never writes and never calls a model (ADR-0001).
 *
 * An ADR binds an area when its `owner:` names the area, when the area list names the ADR, or when
 * the person owns it (a decision that crosses all of kit, such as ADR-0001).
 */
import { areaOf, type Area } from "./areas.js";
import type { Adr } from "./adr.js";
import { sanitizeForPrompt } from "./memory/injection.js";
import { STORED_DATA_NOTICE } from "./memory/hook-recall.js";

export interface ConsultQuery {
  /** A repository path, `/`-separated. Its area is the answer. */
  path?: string;
  /** An area key from `contracts/areas.json`. */
  area?: string;
}

export interface ConsultItem {
  id: string;
  title: string;
  detail: string | null;
}

export interface ConsultInput {
  areas: Area[];
  adrs: { adr: Adr; file: string }[];
  /** Every source file the area list places, `/`-separated. */
  files: string[];
  /** Open ledger items, or `undefined` when the ledger could not be read. */
  items: ConsultItem[] | undefined;
}

export interface ConsultAdr {
  id: string;
  title: string;
  status: string;
  owner: string[];
  file: string;
  /** `owner`: its owner names the area. `listed`: the area list names it. `person`: it crosses all of kit. */
  via: "owner" | "listed" | "person";
}

export interface Consultation {
  area: { id: number; key: string; name: string; owner: string };
  path?: string;
  adrs: ConsultAdr[];
  files: string[];
  /** Open items whose title or detail names a file of the area. `null` when the ledger was not read. */
  openItems: ConsultItem[] | null;
}

function adrVia(adr: Adr, area: Area): ConsultAdr["via"] | undefined {
  if (adr.owner.includes(area.key)) return "owner";
  if (area.adrs.includes(adr.id)) return "listed";
  if (adr.owner.includes("person")) return "person";
  return undefined;
}

/** The consultation for one path or one area, or an error that says what was not found. */
export function consult(
  input: ConsultInput,
  query: ConsultQuery,
): Consultation | { error: string } {
  let area: Area | undefined;
  if (query.path !== undefined) {
    area = areaOf(input.areas, query.path);
    if (!area) return { error: `${query.path} is in no area of contracts/areas.json` };
  } else if (query.area !== undefined) {
    area = input.areas.find((candidate) => candidate.key === query.area);
    if (!area) {
      const keys = input.areas.map((candidate) => candidate.key).join(", ");
      return { error: `no area ${query.area}; the areas are ${keys}` };
    }
  } else {
    return { error: "name a path or an area" };
  }
  const owned = area;
  const files = input.files.filter((file) => areaOf(input.areas, file) === owned);
  const adrs = input.adrs.flatMap(({ adr, file }) => {
    const via = adrVia(adr, owned);
    return via
      ? [{ id: adr.id, title: adr.title, status: adr.status, owner: adr.owner, file, via }]
      : [];
  });
  const openItems =
    input.items === undefined
      ? null
      : input.items.filter((item) =>
          files.some((file) => item.title.includes(file) || (item.detail ?? "").includes(file)),
        );
  return {
    area: { id: owned.id, key: owned.key, name: owned.name, owner: owned.owner },
    ...(query.path !== undefined ? { path: query.path } : {}),
    adrs,
    files,
    openItems,
  };
}

type Flagged<T> = T & { injection_flagged?: true };

/** A sanitized string, and whether it held a high-confidence injection. */
function cleanText(text: string, flag: { hit: boolean }): string {
  const sanitized = sanitizeForPrompt(text);
  flag.hit ||= sanitized.flagged;
  return sanitized.text;
}

function cleanRow<T extends object>(row: T): Flagged<T> {
  const flag = { hit: false };
  const out = Object.fromEntries(
    Object.entries(row).map(([key, value]) => [
      key,
      typeof value === "string"
        ? cleanText(value, flag)
        : Array.isArray(value)
          ? value.map((item) => (typeof item === "string" ? cleanText(item, flag) : item))
          : value,
    ]),
  ) as T;
  return flag.hit ? { ...out, injection_flagged: true } : out;
}

/**
 * The answer for a machine reader (`kit_consult`, `kit consult --json`). ADR titles, ledger items
 * and file names come from the repository and the ledger, so they are STORED DATA: the notice comes
 * first, every string is sanitized as `kit_memory` does, and a row with an injection is flagged.
 * A path or file name with one sets `files_injection_flagged`.
 */
export function framedConsultation(answer: Consultation) {
  const named = { hit: false };
  const path = answer.path === undefined ? undefined : cleanText(answer.path, named);
  const files = answer.files.map((file) => cleanText(file, named));
  return {
    notice: STORED_DATA_NOTICE,
    area: cleanRow(answer.area),
    ...(path === undefined ? {} : { path }),
    adrs: answer.adrs.map(cleanRow),
    files,
    ...(named.hit ? { files_injection_flagged: true as const } : {}),
    openItems: answer.openItems === null ? null : answer.openItems.map(cleanRow),
  };
}

/** An error for a reader. It can repeat a path or an area key from the request, so it is framed too. */
export function framedError(error: string) {
  const flag = { hit: false };
  const text = cleanText(error, flag);
  return {
    notice: STORED_DATA_NOTICE,
    error: text,
    ...(flag.hit ? { injection_flagged: true as const } : {}),
  };
}
