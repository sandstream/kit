/**
 * Commands that overwrite a whole disk or partition.
 *
 * `gate-bash` refused `rm -rf /` but passed `dd of=/dev/sdb`, `mkfs.ext4 /dev/sdb1` and
 * `cat x.iso > /dev/sdb` (kit-research `repos-created-2026-infographic-vs-kit`, D5, and
 * `t3os-vs-kit`). There is no undo, and an agent that names the wrong device erases the machine it
 * runs on. The owner chose on 2026-12-25 to refuse them.
 *
 * Refused, on a disk device (`/dev/sda`, `/dev/nvme0n1p2`, `/dev/disk4`, `/dev/mapper/x`,
 * `\\.\PhysicalDrive1`):
 *   - `dd of=`, and `cp`, `mv`, `tee`, `shred`, `truncate` and output redirection onto it;
 *   - `mkfs*`, `mke2fs`, `mkswap`, `wipefs`, `blkdiscard`, also when the target is a variable;
 *   - `diskutil erase…|partitionDisk|zeroDisk|randomDisk|secureErase|reformat`;
 *   - `Format-Volume`, `Clear-Disk`, `Initialize-Disk`, and `format X:`.
 *
 * Not refused: an image file (`mkfs.ext4 disk.img`, `dd of=disk.img`), `/dev/null` and the other
 * character devices, a loop device (a file behind it), and reading a disk (`dd if=/dev/sda`).
 *
 * Read without execution, through the carriers in `gate-bash-carriers`. Pure.
 */
import { type CommandReader, readThroughCarriers } from "./gate-bash-carriers.js";
import { bin } from "./install-gate-hooks.js";
import type { Refusal } from "./install-gate-next-step.js";
import { shellSegments, shellWords, shellWordValue } from "./install-gate-words.js";

const DEVICE =
  /^(?:\/dev\/(?:(?:[shv]|xv)d[a-z]|nvme\d|mmcblk\d|r?disk\d|disk\/|mapper\/|dm-\d|md\d)|\\\\[.?]\\PhysicalDrive\d)/i;
const MAKERS = /^(?:mkfs(?:\.[a-z0-9]+)?|mke2fs|mkswap|wipefs|blkdiscard)$/;
const DISKUTIL = /^(?:erase|partitiondisk|zerodisk|randomdisk|secureerase|reformat)/i;

const isDevice = (word: string): boolean => DEVICE.test(word);
const operands = (args: string[]): string[] => args.filter((a) => !a.startsWith("-"));

type Check = (args: string[]) => boolean;
const toDevice: Check = (args) => operands(args).some(isDevice);
const lastIsDevice: Check = (args) => isDevice(operands(args).at(-1) ?? "");
const always: Check = () => true;

/** Per command, whether its arguments overwrite a disk. */
const CHECKS = new Map<string, Check>([
  ["dd", (args) => args.some((a) => a.startsWith("of=") && isDevice(a.slice(3)))],
  ["cp", lastIsDevice],
  ["mv", lastIsDevice],
  ["tee", toDevice],
  ["shred", toDevice],
  ["truncate", toDevice],
  ["diskutil", (args) => operands(args).some((a) => DISKUTIL.test(a))],
  ["format", (args) => args.some((a) => /^[a-z]:$/i.test(a))],
  ["format-volume", always],
  ["clear-disk", always],
  ["initialize-disk", always],
]);
const makes: Check = (args) => operands(args).some((a) => isDevice(a) || a.startsWith("$"));

const checkOf = (word: string): Check | undefined =>
  MAKERS.test(bin(word)) ? makes : CHECKS.get(bin(word));

const READER: CommandReader<string> = {
  isTarget: (word) => checkOf(word) !== undefined,
  read: (head, args) => (checkOf(head)?.(args) ? `${bin(head)} ${args.join(" ")}` : null),
};

/** `> /dev/sdb`, `>>/dev/sdb`: an unquoted redirection onto a disk. */
function redirected(command: string): string | null {
  for (const segment of shellSegments(command)) {
    const words = shellWords(segment);
    for (const [i, word] of words.entries()) {
      const into = /^\d*>{1,2}\|?(.*)$/s.exec(word);
      const target = into && shellWordValue(into[1] || (words[i + 1] ?? ""));
      if (target && isDevice(target)) return `> ${target}`;
    }
  }
  return null;
}

/** The refusal for a command that overwrites a disk, in any of `texts`, or null. */
export function diskRefusal(texts: readonly string[]): Refusal | null {
  const found = texts.map((t) => readThroughCarriers(t, READER) ?? redirected(t)).find(Boolean);
  if (!found) return null;
  return {
    reason:
      `overwrites a disk (${found}): everything on it is gone, and a wrong device name erases this ` +
      "machine. Ask the person to run it themselves (fail-closed)",
    refusal: "overwrites a disk",
  };
}
