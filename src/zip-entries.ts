/**
 * Read the files of a small zip that is already in memory, such as an OSV data file.
 *
 * `release-archive-zip.ts` lists the members of an archive on disk and extracts nothing; this reads
 * contents and writes nothing. Every size is capped before anything is inflated. Zip64 and
 * encrypted archives are refused, not guessed at.
 */
import { inflateRawSync } from "node:zlib";

const EOCD = 0x06054b50;
const CENTRAL = 0x02014b50;
const LOCAL = 0x04034b50;
const MAX_COMMENT = 0xffff;

interface ZipLimits {
  maxEntries: number;
  /** The most one file may unpack to, in bytes. */
  maxEntryBytes: number;
}

export interface ZipEntry {
  name: string;
  text: string;
}

function endRecord(zip: Buffer): { count: number; offset: number } {
  const lowest = Math.max(0, zip.length - 22 - MAX_COMMENT);
  for (let i = zip.length - 22; i >= lowest; i--) {
    if (zip.readUInt32LE(i) !== EOCD) continue;
    const count = zip.readUInt16LE(i + 10);
    const offset = zip.readUInt32LE(i + 16);
    if (count === 0xffff || offset === 0xffffffff) throw new Error("zip64 is not read");
    return { count, offset };
  }
  throw new Error("not a zip file");
}

/** The unpacked bytes of the entry whose central directory record starts at `at`. */
function contents(zip: Buffer, at: number, maxBytes: number): Buffer {
  if (zip.readUInt16LE(at + 8) & 1) throw new Error("an encrypted zip is not read");
  const method = zip.readUInt16LE(at + 10);
  const packed = zip.readUInt32LE(at + 20);
  const local = zip.readUInt32LE(at + 42);
  if (zip.readUInt32LE(local) !== LOCAL) throw new Error("a zip entry has no local header");
  const start = local + 30 + zip.readUInt16LE(local + 26) + zip.readUInt16LE(local + 28);
  if (start + packed > zip.length) throw new Error("a zip entry ends early");
  const data = zip.subarray(start, start + packed);
  if (method === 8) return inflateRawSync(data, { maxOutputLength: maxBytes });
  if (method !== 0) throw new Error("a zip entry uses an unknown compression method");
  if (packed > maxBytes) throw new Error("a zip entry is too large");
  return data;
}

/** Every file in `zip` as text. Throws on anything it cannot read whole: part of a list is not it. */
export function readZipEntries(zip: Buffer, limits: ZipLimits): ZipEntry[] {
  const { count, offset } = endRecord(zip);
  if (count > limits.maxEntries) throw new Error(`a zip with more than ${limits.maxEntries} files`);
  const out: ZipEntry[] = [];
  let at = offset;
  for (let i = 0; i < count; i++) {
    if (at + 46 > zip.length || zip.readUInt32LE(at) !== CENTRAL)
      throw new Error("the zip's list of files is malformed");
    const nameEnd = at + 46 + zip.readUInt16LE(at + 28);
    const name = zip.toString("utf8", at + 46, nameEnd);
    if (!name.endsWith("/"))
      out.push({ name, text: contents(zip, at, limits.maxEntryBytes).toString("utf8") });
    at = nameEnd + zip.readUInt16LE(at + 30) + zip.readUInt16LE(at + 32);
  }
  return out;
}
