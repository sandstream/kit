/**
 * Harmless stand-ins for native executable headers (kit-research
 * `trojanpony-fake-improved-skills-vs-kit`). Each holds only a format's first bytes followed by
 * ASCII text: no code, nothing any OS can run.
 */

const FILLER = Buffer.from("stand-in for a test, not a program\n");

/** `MZ`, e_lfanew = 0x40, `PE\0\0` and a COFF header whose Characteristics mark an EXE or a DLL. */
export function peStub(dll = false): Buffer {
  const head = Buffer.alloc(0x40 + 24);
  head.write("MZ", 0, "latin1");
  head.writeUInt32LE(0x40, 0x3c);
  head.write("PE\0\0", 0x40, "latin1");
  head.writeUInt16LE(dll ? 0x2102 : 0x0102, 0x40 + 22);
  return Buffer.concat([head, FILLER]);
}

const withMagic = (hex: string, tail: Buffer = Buffer.alloc(0)) =>
  Buffer.concat([Buffer.from(hex, "hex"), tail, FILLER]);

/** One header per case, with the format each scanner must name (null: not an executable). */
export const HEADER_CASES: [name: string, bytes: Buffer, format: string | null][] = [
  ["pe-exe", peStub(), "PE, Windows executable"],
  ["pe-dll", peStub(true), "PE, Windows DLL"],
  [
    "mz-stub",
    withMagic("4d5a90000300000004000000ffff0000"),
    "MZ, DOS or Windows executable header",
  ],
  ["mz-text", Buffer.from("MZ is how this note starts, and it is only text\n"), null],
  ["elf", withMagic("7f454c46020101"), "ELF, Linux or Unix executable"],
  ["macho64", withMagic("cffaedfe07000001"), "Mach-O, macOS executable"],
  ["macho-be", withMagic("feedface00000012"), "Mach-O, macOS executable"],
  ["macho-fat", withMagic("cafebabe00000002"), "Mach-O universal, macOS executable"],
  ["java-class", withMagic("cafebabe00000034"), null],
  ["font-ttf", withMagic("0001000000100080"), null],
  ["png", withMagic("89504e470d0a1a0a"), null],
];
