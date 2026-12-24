// What other programs, and other systems, do with the files of a sealed batch.
import fs from "node:fs";

/** While this process writes a file, `save` runs, as another program's would: the next time, or so many times. */
export function meanwhile(t, save, times = 1) {
  const { fsyncSync } = fs;
  t.mock.method(fs, "fsyncSync", (descriptor) => { save(); fsyncSync(descriptor); }, { times });
}

/** Syncing a folder fails with `code`, whenever `when` says so. */
export function folderFails(t, code, when = () => true) {
  const { fsyncSync } = fs;
  return t.mock.method(fs, "fsyncSync", (descriptor) => {
    if (fs.fstatSync(descriptor).isDirectory() && when()) throw Object.assign(new Error("unit words"), { code });
    fsyncSync(descriptor);
  });
}
