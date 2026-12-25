import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { diskRefusal } from "./install-gate-disk.js";

// The commands an agent types are in contracts/gate-bypass-ledger.tsv (disk-*); these are the rest.
describe("commands that overwrite a disk", () => {
  for (const command of [
    "wipefs -a /dev/vda",
    "cp x.iso /dev/mmcblk0",
    "xz -dc x.xz | sudo tee /dev/sdc",
    "diskutil partitionDisk disk4 GPT JHFS+ New 0b",
    "Clear-Disk -Number 1 -RemoveData",
    "format D: /q",
    "echo x >>/dev/disk4",
  ])
    it(`refuses ${command}`, () =>
      assert.equal(diskRefusal([command])?.refusal, "overwrites a disk"));

  for (const command of [
    "dd if=/dev/sda of=backup.img",
    "mkfs.ext4 /dev/loop0",
    "cp /dev/sda backup.img",
    "diskutil list external physical",
    "echo done > /dev/stderr",
    "shred -u notes.txt",
    "mkfs --help",
  ])
    it(`passes ${command}`, () => assert.equal(diskRefusal([command]), null));
});
