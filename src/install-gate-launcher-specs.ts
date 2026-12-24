/**
 * How each known launcher reads its own words, up to the command it runs.
 *
 * Lists are space-separated option names without their dashes. An option that is in no list is not
 * guessed: `install-gate-launchers` reads the command both as if the option had a value and as if it
 * had none, so a missing name costs an extra reading and hides nothing. Data only.
 */
export interface Launcher {
  /** Subcommands, one of which must stand before the command (`mise exec`). */
  verbs?: string;
  /** A subcommand that may stand there (`dotenv run -- cmd`). */
  maybe?: string;
  /** Options that take no value, and options whose next word is their value. */
  flags?: string;
  values?: string;
  /** Options that take two values (`bwrap --bind SRC DST`). */
  pairs?: string;
  /** Options whose value is shell text (`nix-shell --run '…'`). */
  text?: string;
  /** Options after which every word is the command (`gdb --args …`). */
  rest?: string;
  /** Words of its own before the command (`chroot DIR cmd`). */
  operands?: number;
  /** The command stands only after `--`, or in a `text` or `rest` option. */
  marked?: true;
  /** Options may also follow a word that is not one (`su user -c '…'`). */
  onward?: true;
  /** Every word is a command of its own (`concurrently 'a' 'b'`). */
  each?: true;
}

const PLAIN: Launcher = {};
const ONE: Launcher = { operands: 1 };
const RUN: Launcher = { verbs: "run" };
const EXEC: Launcher = { verbs: "exec" };
const PACKAGE = {
  flags: "y yes no q quiet s silent",
  values: "p package w workspace C prefix filter",
  text: "c call",
};

const LAUNCHERS: Record<string, Launcher | Launcher[]> = {
  // Environments and secrets.
  kit: { verbs: "run", flags: "inject", values: "env", marked: true },
  "sandstream-kit": { verbs: "run", flags: "inject", values: "env", marked: true },
  mise: { verbs: "exec x", values: "C cd E env j jobs", text: "c command", marked: true },
  doppler: {
    verbs: "run",
    flags: "preserve-env no-fallback only-secrets forward-signals no-check-version silent debug",
    values: "p project c config t token scope name-transformer fallback mount",
    text: "command",
  },
  op: { verbs: "run", flags: "no-masking", values: "env-file account session" },
  infisical: { verbs: "run", values: "env path tags projectId token", text: "command" },
  dotenv: {
    maybe: "run",
    flags: "o override v debug quiet expand no-expand",
    values: "e f file c cascade p",
  },
  "dotenv-cli": { flags: "o override", values: "e c p v" },
  dotenvx: { verbs: "run", flags: "overload quiet strict", values: "f env-file fk env e" },
  direnv: { verbs: "exec", operands: 1 },
  "aws-vault": {
    verbs: "exec",
    operands: 1,
    flags: "n no-session s server lazy stdout debug j json ecs-server ec2-server",
    values: "d duration region mfa-token t backend prompt",
  },
  chamber: { verbs: "exec", marked: true },
  teller: { ...RUN, marked: true },
  varlock: RUN,
  secretspec: RUN,
  fnox: { verbs: "exec run" },
  envchain: ONE,
  sops: { verbs: "exec-env exec-file", operands: 1 },
  "cross-env": PLAIN,
  "cross-env-shell": PLAIN,
  "with-contenv": PLAIN,
  // Language and package environments.
  asdf: EXEC,
  rbenv: EXEC,
  pyenv: EXEC,
  nodenv: EXEC,
  volta: { verbs: "run", values: "node npm yarn" },
  nvm: { verbs: "exec", operands: 1 },
  rustup: { verbs: "run", operands: 1, flags: "install" },
  uv: {
    verbs: "run",
    flags: "no-sync locked frozen isolated no-project all-extras no-cache n q quiet v verbose",
    values:
      "with with-editable with-requirements p python env-file directory project extra group m module " +
      "package cache-dir config-file index default-index index-url extra-index-url",
  },
  poetry: { verbs: "run", values: "C directory P project" },
  pipenv: RUN,
  pdm: RUN,
  hatch: { verbs: "run", values: "e env" },
  rye: RUN,
  pixi: { verbs: "run", values: "e environment manifest-path" },
  conda: {
    verbs: "run",
    values: "n name p prefix cwd",
    flags: "no-capture-output live-stream v s",
  },
  mamba: { verbs: "run", values: "n name p prefix cwd" },
  micromamba: { verbs: "run", values: "n name p prefix cwd e env a attach" },
  bundle: { verbs: "exec", flags: "keep-file-descriptors", values: "gemfile" },
  nix: { verbs: "develop shell", rest: "c command", marked: true },
  "nix-shell": { text: "run command", marked: true },
  devbox: { verbs: "run", values: "c config e env env-file", flags: "pure q quiet" },
  npx: PACKAGE,
  bunx: PACKAGE,
  pnpx: PACKAGE,
  npm: { ...PACKAGE, verbs: "exec x" },
  pnpm: { ...PACKAGE, verbs: "exec dlx x" },
  yarn: { ...PACKAGE, verbs: "exec dlx" },
  bun: { ...PACKAGE, verbs: "x" },
  // Processes, namespaces and users.
  unshare: {
    flags: "m u i n p U C T f r c mount uts ipc net pid user cgroup time fork map-root-user",
    values: "map-user map-group map-users map-groups R root w wd S setuid G setgid propagation",
  },
  nsenter: { flags: "a m u i n p C U T r w e F Z all", values: "t target W S G" },
  firejail: PLAIN,
  xargs: { flags: "0 r t p x o null", values: "a d E I L n P s max-args max-procs replace" },
  bwrap: {
    pairs: "bind ro-bind dev-bind bind-try ro-bind-try dev-bind-try symlink setenv chmod",
    values: "proc dev tmpfs dir chdir unsetenv uid gid hostname args",
  },
  proot: { values: "r b w R S rootfs bind cwd q" },
  "sandbox-exec": { values: "f n p D" },
  "systemd-run": {
    flags: "user scope no-block r wait d t P q G S same-dir pty pipe quiet collect shell",
    values: "H M u unit p property description slice uid gid nice working-directory E setenv",
  },
  "systemd-inhibit": { values: "what who why mode" },
  "dbus-run-session": { values: "config-file dbus-daemon" },
  "dbus-launch": PLAIN,
  runuser: {
    flags: "m p f P l pty preserve-environment",
    values: "u user g group G s shell w",
    text: "c command session-command",
    onward: true,
  },
  su: {
    flags: "m p f P l pty login",
    values: "g group G s shell w",
    text: "c command session-command",
    onward: true,
    marked: true,
  },
  sg: { operands: 1, text: "c", onward: true },
  gosu: ONE,
  "su-exec": ONE,
  chroot: { operands: 1, values: "userspec groups", flags: "skip-chdir" },
  fakeroot: { values: "l lib faked s i b", flags: "u" },
  setpriv: PLAIN,
  prlimit: PLAIN,
  numactl: PLAIN,
  setarch: { operands: 1 },
  arch: { values: "arch e d", flags: "arm64 arm64e x86_64 i386 32 64 c h" },
  caffeinate: { flags: "d i m s u", values: "t w" },
  faketime: ONE,
  torsocks: PLAIN,
  torify: PLAIN,
  proxychains: { flags: "q", values: "f" },
  proxychains4: { flags: "q", values: "f" },
  tini: { flags: "s v w g", values: "p e" },
  "dumb-init": { flags: "c v", values: "r" },
  "xvfb-run": { flags: "a l", values: "e f n p s w" },
  busybox: PLAIN,
  "ssh-agent": { flags: "c D d k s", values: "a E O P t" },
  // Terminals, watchers and repeats.
  script: {
    flags: "a e f q d p r k force append return flush quiet",
    values: "I O B T m t E o F",
    text: "c command",
    operands: 1,
    onward: true,
  },
  tmux: [
    {
      verbs:
        "new new-session neww new-window splitw split-window respawn-pane respawn-window run run-shell",
      flags: "d A D E P X b h v k a f Z I",
      values: "s t n c F x y e l L S",
    },
    { verbs: "send send-keys", flags: "l R M X H", values: "t N L S", each: true },
  ],
  screen: { flags: "d m D L q a A U x r R", values: "S c e h p s t T" },
  spawn: { flags: "noecho console", values: "ignore" }, // inside `expect -c '…'`
  expect: { text: "c", values: "f d", marked: true },
  watch: { flags: "b c C d e g p r t w x", values: "n interval q equexit" },
  watchexec: { flags: "r c n q v", values: "w e i f d s o watch exts ignore filter shell signal" },
  entr: { flags: "a c d n p r s z x" },
  nodemon: { text: "x exec", values: "e ext w watch i ignore d delay", marked: true },
  concurrently: { each: true, flags: "k r g", values: "n names c prefix-colors p prefix m l s" },
  hyperfine: {
    each: true,
    flags: "i N show-output",
    values: "w m M r warmup min-runs max-runs runs P L S shell style export-json export-markdown",
    text: "s p c setup prepare cleanup conclude",
  },
  retry: { values: "t times d delay m max-time u until n" },
  ts: { flags: "i s m r n f d g B", values: "S L G N D W O" },
  // Tracers.
  strace: {
    flags: "D f F i k n A q r t T v x y c C w d z Z h V",
    values: "e E p u b I P a o s X O S U",
  },
  ltrace: { flags: "b c C f i L r S t T V", values: "a A D e F l n o p s u w x" },
  gdb: { rest: "args", values: "x ex iex ix b l p", marked: true },
  lldb: { marked: true, values: "o s f n p" },
  perf: { verbs: "stat record trace", flags: "a g v d q", values: "e o p t F c C G r x" },
  valgrind: PLAIN,
};

const TABLE = new Map(Object.entries(LAUNCHERS).map(([name, spec]) => [name, [spec].flat()]));

/** The ways `head` reads its words, or none when it is not a known launcher. */
export const launcherSpecs = (head: string): readonly Launcher[] => TABLE.get(head) ?? [];

/** Wrappers whose options `install-gate-wrappers` places, and which only package installs read. */
const UNREAD_WRAPPERS = [
  ...["ionice", "chrt", "taskset", "flock", "stdbuf", "setsid", "builtin", "corepack"],
];

/** Every program whose command is read, and `cli.js`, kit's own entry file. */
export const LAUNCHER_NAMES = [...TABLE.keys(), ...UNREAD_WRAPPERS, "parallel", "cli\\.[cm]?js"];
