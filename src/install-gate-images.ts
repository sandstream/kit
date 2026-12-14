/**
 * `docker run|create|pull` and `podman run|create|pull` of an image that is not pinned by digest
 * get a note (kit-research `magpie-vs-kit`, Plan 5). A tag (`:latest`, `:1.2`) can be moved to
 * other content by whoever controls the repository; `<image>@sha256:<digest>` cannot. The owner
 * chose a warning, never a refusal: pulling an image by tag is too common in development to block.
 * An image with a digest gets no note. Pure: the command words are read, nothing is pulled.
 */

/** Options of `run` / `create` / `pull` whose next word is their value (`--opt=value` is one word). */
const VALUE_FLAGS = new Set([
  "-a",
  "--attach",
  "-c",
  "--cpu-shares",
  "-e",
  "--env",
  "-h",
  "--hostname",
  "-l",
  "--label",
  "-m",
  "--memory",
  "-p",
  "--publish",
  "-u",
  "--user",
  "-v",
  "--volume",
  "-w",
  "--workdir",
  "--add-host",
  "--annotation",
  "--blkio-weight",
  "--cap-add",
  "--cap-drop",
  "--cgroup-parent",
  "--cgroupns",
  "--cidfile",
  "--cpu-period",
  "--cpu-quota",
  "--cpus",
  "--cpuset-cpus",
  "--cpuset-mems",
  "--detach-keys",
  "--device",
  "--dns",
  "--dns-option",
  "--dns-search",
  "--domainname",
  "--entrypoint",
  "--env-file",
  "--expose",
  "--gpus",
  "--group-add",
  "--health-cmd",
  "--health-interval",
  "--health-retries",
  "--health-start-period",
  "--health-timeout",
  "--ip",
  "--ip6",
  "--ipc",
  "--isolation",
  "--label-file",
  "--link",
  "--log-driver",
  "--log-opt",
  "--mac-address",
  "--memory-reservation",
  "--memory-swap",
  "--mount",
  "--name",
  "--network",
  "--net",
  "--network-alias",
  "--pid",
  "--platform",
  "--pull",
  "--restart",
  "--runtime",
  "--security-opt",
  "--shm-size",
  "--stop-signal",
  "--stop-timeout",
  "--storage-opt",
  "--sysctl",
  "--tmpfs",
  "--ulimit",
  "--userns",
  "--uts",
  "--volumes-from",
  "--arch",
  "--os",
  "--variant",
  "--creds",
  "--authfile",
  "--cert-dir",
  "--pod",
]);
/** Short options that take a value, for the last letter of a cluster (`-dp 8080:80`). */
const SHORT_VALUE = new Set("acehlmpuvw".split(""));

const ENGINES = new Set(["docker", "podman"]);
const VERBS = new Set(["run", "create", "pull"]);
const DIGEST = /@sha256:[0-9a-f]{64}$/i;

/** The verb and its words: `docker run`, `docker container run`, `podman image pull`. */
function verbArgs(tokens: readonly string[]): { verb: string; args: readonly string[] } | null {
  if (!ENGINES.has(tokens[0] ?? "")) return null;
  let i = 1;
  if (tokens[i] === "container" || tokens[i] === "image") i++;
  return VERBS.has(tokens[i] ?? "") ? { verb: tokens[i], args: tokens.slice(i + 1) } : null;
}

/** `pull` takes no short option with a value (`-a` is `--all-tags` there). */
function takesValue(tok: string, verb: string): boolean {
  if (tok.includes("=")) return false;
  if (tok.startsWith("--")) return VALUE_FLAGS.has(tok);
  return verb !== "pull" && SHORT_VALUE.has(tok.slice(-1));
}

/** The image: the first word that is not an option or an option's value. */
function imageOf(args: readonly string[], verb: string): string | undefined {
  for (let i = 0; i < args.length; i++) {
    const tok = args[i];
    if (tok === "--") return args[i + 1];
    if (!tok.startsWith("-")) return tok;
    if (takesValue(tok, verb)) i++;
  }
  return undefined;
}

function display(image: string): string {
  return image.length > 120 ? `${image.slice(0, 117)}...` : image;
}

/** The notes for a segment: one for an image without a digest, none otherwise. */
export function unpinnedImageNotes(tokens: readonly string[]): string[] {
  const note = unpinnedImageNote(tokens);
  return note ? [note] : [];
}

/**
 * The note for a `docker|podman run|create|pull` segment whose image has no digest, or null.
 * `tokens` are the segment's words, de-quoted, with the binary's base name first.
 */
export function unpinnedImageNote(tokens: readonly string[]): string | null {
  const command = verbArgs(tokens);
  const image = command ? imageOf(command.args, command.verb) : undefined;
  if (!command || !image || DIGEST.test(image)) return null;
  const shown = display(image);
  return (
    `container image not pinned by digest: ${shown} (via ${tokens[0]} ${command.verb}); a tag can ` +
    `be moved to other content. Pin it as ${shown.replace(/:[\w.-]+$/, "")}@sha256:<digest>, or read ` +
    `it first with \`kit triage docker ${shown}\``
  );
}
