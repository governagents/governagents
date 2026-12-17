/**
 * The per-program flag table.
 *
 * `rm -rf` and `rm -fr` are the same command; `tar -xzf file` is not
 * `tar -x -z -f -i -l -e`. The normaliser splits a cluster of short flags
 * only for a program listed here, using the program's flag arity: a short
 * flag that takes a value ends the cluster, and the rest of the cluster (or
 * the next word) is its value. A program that is not listed is never split,
 * because single-dash long options (`terraform destroy -auto-approve`,
 * `find -delete`, `wget -nv`) would turn into nonsense.
 *
 * Each program also has canonical spellings, so `-R`, `-r` and `--recursive`
 * all read as `--recursive` in `flags`. The canonical spelling is the long
 * option where the program has one, otherwise the short one.
 *
 * When a flag's arity differs between implementations (GNU and BSD), the
 * table treats it as taking no value: the next word then counts as an
 * operand, which over-reports targets rather than hiding one.
 *
 * GNU `getopt_long` and git's parse-options accept any unambiguous prefix of
 * a long option, so `rm --rec` is `rm --recursive`. The normaliser reads a
 * long option the table does not name exactly as the known long option it
 * is a prefix of, and an ambiguous prefix as every option it could be
 * (`git push --forc`: `--force`, `--force-if-includes`, `--force-with-lease`),
 * which over-reports. Programs that reject prefixes say `abbrev: false`.
 *
 * Pure data: this module imports nothing.
 */

export interface FlagSpec {
  /** Short flags that take a value, attached (`-ofile`) or as the next word. */
  value?: string;
  /** Short flags whose value is optional and only ever attached; they take the rest of the cluster (`sed -i.bak`). */
  optional?: string;
  /** Long options (or single-dash long options, under `noSplit`) that take the next word as their value unless written `--name=value`. */
  longValue?: readonly string[];
  /** Spelling to canonical spelling, or to several (`git branch -D` is `--delete --force`). */
  canonical?: Readonly<Record<string, string | readonly string[]>>;
  /** Never split a cluster: the program's options are single-dash long options. */
  noSplit?: boolean;
  /** `-<digits>` is one option (`head -20`, `kill -9`). */
  numeric?: boolean;
  /** A dash word made only of these characters is a cluster of flags; any other dash word is an operand (`chmod -w file`: a mode). */
  clusterChars?: string;
  /** Options stop at the first operand (POSIX); otherwise they may appear anywhere before `--` (GNU permutation). */
  posix?: boolean;
  /** The first operand is a subcommand, which selects one of these tables (unknown ones: not split). */
  subcommands?: Readonly<Record<string, FlagSpec>>;
  /** Alternative spellings of subcommands (`npm i` is `npm install`). */
  subcommandAliases?: Readonly<Record<string, string>>;
  /** The subcommand's tables also know this table's options, which may appear after the subcommand (`kubectl delete pod x -n prod`). */
  inherit?: boolean;
  /** The first word may be a dash-less cluster (`tar xzf file`). */
  bundledFirst?: boolean;
  /**
   * Long options the program has that no other field names (no short form,
   * no value), so an abbreviation of one is still recognised: `git push
   * --mir` is `--mirror`.
   */
  long?: readonly string[];
  /**
   * `false`: the program rejects abbreviated long options (Go's `flag` and
   * `pflag`: docker, kubectl, terraform). Otherwise an unambiguous prefix of
   * a known long option is that option, as GNU `getopt_long` and git's
   * parse-options accept (`rm --rec` is `rm --recursive`), and an ambiguous
   * one is every option it could be.
   */
  abbrev?: false;
}

const RM: FlagSpec = {
  canonical: { '-r': '--recursive', '-R': '--recursive', '-f': '--force', '-i': '--interactive', '-d': '--dir', '-v': '--verbose' },
  long: ['--one-file-system', '--no-preserve-root', '--preserve-root'],
};

const CP_MV_LN_COMMON = { '-f': '--force', '-i': '--interactive', '-v': '--verbose', '-b': '--backup', '-t': '--target-directory', '-T': '--no-target-directory', '-S': '--suffix' };
const CHOWN: FlagSpec = {
  canonical: { '-R': '--recursive', '-c': '--changes', '-f': '--silent', '-v': '--verbose', '-h': '--no-dereference' },
  longValue: ['--reference', '--from'],
};

const GIT_SUBCOMMANDS: Record<string, FlagSpec> = {
  push: {
    value: 'o',
    longValue: ['--push-option', '--repo', '--receive-pack', '--exec'],
    canonical: { '-f': '--force', '-u': '--set-upstream', '-n': '--dry-run', '-d': '--delete', '-q': '--quiet', '-v': '--verbose', '-o': '--push-option', '-4': '--ipv4', '-6': '--ipv6' },
    long: ['--force-with-lease', '--force-if-includes', '--mirror', '--all', '--branches', '--tags', '--follow-tags', '--no-verify', '--atomic', '--prune', '--signed', '--porcelain', '--thin', '--no-thin', '--recurse-submodules'],
  },
  clean: {
    value: 'e',
    longValue: ['--exclude'],
    canonical: { '-f': '--force', '-n': '--dry-run', '-q': '--quiet', '-i': '--interactive', '-e': '--exclude' },
  },
  reset: { longValue: ['--pathspec-from-file'], canonical: { '-q': '--quiet', '-p': '--patch', '-N': '--intent-to-add' }, long: ['--hard', '--soft', '--mixed', '--merge', '--keep', '--recurse-submodules'] },
  checkout: {
    value: 'bB',
    longValue: ['--orphan', '--conflict', '--pathspec-from-file'],
    canonical: { '-f': '--force', '-q': '--quiet', '-m': '--merge', '-p': '--patch', '-t': '--track' },
  },
  switch: {
    value: 'cC',
    longValue: ['--orphan', '--conflict', '--create', '--force-create'],
    canonical: { '-f': '--force', '-c': '--create', '-C': '--force-create', '-d': '--detach', '-m': '--merge', '-t': '--track', '-q': '--quiet' },
    long: ['--discard-changes'],
  },
  branch: {
    value: 'u',
    longValue: ['--set-upstream-to', '--merged', '--no-merged', '--points-at', '--sort', '--format'],
    canonical: {
      '-d': '--delete',
      '-D': ['--delete', '--force'],
      '-f': '--force',
      '-m': '--move',
      '-M': ['--move', '--force'],
      '-c': '--copy',
      '-C': ['--copy', '--force'],
      '-r': '--remotes',
      '-a': '--all',
      '-v': '--verbose',
      '-q': '--quiet',
      '-t': '--track',
      '-u': '--set-upstream-to',
      '-l': '--list',
    },
  },
  rebase: {
    value: 'xsX',
    optional: 'SC',
    longValue: ['--onto', '--exec', '--strategy', '--strategy-option', '--empty'],
    canonical: { '-i': '--interactive', '-f': '--force-rebase', '-x': '--exec', '-s': '--strategy', '-X': '--strategy-option', '-r': '--rebase-merges', '-q': '--quiet', '-v': '--verbose', '-n': '--no-stat' },
  },
  commit: {
    value: 'mFCct',
    optional: 'uS',
    longValue: ['--message', '--file', '--reuse-message', '--reedit-message', '--fixup', '--squash', '--author', '--date', '--template', '--trailer', '--pathspec-from-file', '--cleanup'],
    canonical: {
      '-a': '--all',
      '-m': '--message',
      '-F': '--file',
      '-n': '--no-verify',
      '-q': '--quiet',
      '-v': '--verbose',
      '-s': '--signoff',
      '-e': '--edit',
      '-p': '--patch',
      '-o': '--only',
      '-i': '--include',
      '-z': '--null',
      '-C': '--reuse-message',
      '-c': '--reedit-message',
      '-t': '--template',
    },
  },
  add: {
    longValue: ['--chmod', '--pathspec-from-file'],
    canonical: { '-f': '--force', '-A': '--all', '-u': '--update', '-n': '--dry-run', '-v': '--verbose', '-p': '--patch', '-i': '--interactive', '-N': '--intent-to-add', '-e': '--edit' },
  },
  rm: { longValue: ['--pathspec-from-file'], canonical: { '-f': '--force', '-n': '--dry-run', '-q': '--quiet' } },
  tag: {
    value: 'mFu',
    canonical: { '-d': '--delete', '-f': '--force', '-a': '--annotate', '-s': '--sign', '-m': '--message', '-F': '--file', '-u': '--local-user', '-l': '--list', '-v': '--verify' },
  },
  fetch: {
    value: 'jo',
    longValue: ['--depth', '--deepen', '--shallow-since', '--shallow-exclude', '--upload-pack', '--refmap', '--jobs', '--server-option', '--negotiation-tip', '--recurse-submodules-default', '--submodule-prefix'],
    canonical: { '-f': '--force', '-p': '--prune', '-P': '--prune-tags', '-q': '--quiet', '-v': '--verbose', '-a': '--append', '-t': '--tags', '-j': '--jobs', '-o': '--server-option' },
  },
  pull: {
    value: 'jsXo',
    longValue: ['--depth', '--deepen', '--shallow-since', '--shallow-exclude', '--upload-pack', '--jobs', '--strategy', '--strategy-option', '--server-option'],
    canonical: { '-f': '--force', '-p': '--prune', '-q': '--quiet', '-v': '--verbose', '-r': '--rebase', '-t': '--tags', '-j': '--jobs', '-s': '--strategy', '-X': '--strategy-option', '-n': '--no-stat' },
  },
  restore: {
    value: 's',
    longValue: ['--source', '--pathspec-from-file', '--conflict'],
    canonical: { '-s': '--source', '-S': '--staged', '-W': '--worktree', '-p': '--patch', '-q': '--quiet' },
  },
  clone: {
    value: 'obucj',
    longValue: ['--origin', '--branch', '--upload-pack', '--config', '--depth', '--reference', '--reference-if-able', '--separate-git-dir', '--template', '--jobs', '--shallow-since', '--shallow-exclude', '--filter', '--server-option', '--bundle-uri'],
    canonical: { '-o': '--origin', '-b': '--branch', '-u': '--upload-pack', '-c': '--config', '-n': '--no-checkout', '-q': '--quiet', '-v': '--verbose', '-l': '--local', '-s': '--shared', '-j': '--jobs' },
  },
  config: {
    value: 'f',
    longValue: ['--file', '--blob', '--type', '--default', '--comment', '--value'],
    canonical: { '-f': '--file', '-l': '--list', '-e': '--edit', '-z': '--null' },
  },
  stash: {
    subcommands: {
      push: { value: 'm', longValue: ['--message', '--pathspec-from-file'], canonical: { '-m': '--message', '-u': '--include-untracked', '-a': '--all', '-k': '--keep-index', '-p': '--patch', '-q': '--quiet', '-S': '--staged' } },
      drop: { canonical: { '-q': '--quiet' } },
      pop: { canonical: { '-q': '--quiet' } },
      clear: {},
    },
  },
  worktree: {
    subcommands: {
      remove: { canonical: { '-f': '--force' } },
      add: { value: 'bB', longValue: ['--reason'], canonical: { '-f': '--force', '-b': '-b', '-B': '-B', '-d': '--detach' } },
      prune: { longValue: ['--expire'], canonical: { '-n': '--dry-run', '-v': '--verbose' } },
    },
  },
};

const DOCKER_SUBCOMMANDS: Record<string, FlagSpec> = {
  rm: { canonical: { '-f': '--force', '-v': '--volumes', '-l': '--link' } },
  rmi: { canonical: { '-f': '--force' } },
  system: { subcommands: { prune: { longValue: ['--filter'], canonical: { '-a': '--all', '-f': '--force' } } } },
  volume: { subcommands: { rm: { canonical: { '-f': '--force' } }, prune: { longValue: ['--filter'], canonical: { '-a': '--all', '-f': '--force' } } } },
  image: { subcommands: { rm: { canonical: { '-f': '--force' } }, prune: { longValue: ['--filter'], canonical: { '-a': '--all', '-f': '--force' } } } },
  container: { subcommands: { rm: { canonical: { '-f': '--force', '-v': '--volumes', '-l': '--link' } }, prune: { longValue: ['--filter'], canonical: { '-f': '--force' } } } },
  compose: { value: 'fp', longValue: ['--file', '--project-name', '--profile', '--env-file', '--project-directory'], subcommands: { down: { value: 't', longValue: ['--timeout', '--rmi'], canonical: { '-v': '--volumes', '-t': '--timeout' } } } },
};

const KUBECTL_GLOBAL: FlagSpec = {
  value: 'nsv',
  longValue: ['--namespace', '--context', '--cluster', '--user', '--kubeconfig', '--server', '--token', '--as', '--as-group', '--as-uid', '--certificate-authority', '--client-certificate', '--client-key', '--request-timeout', '--cache-dir', '--tls-server-name', '--log-file', '--password', '--username', '--profile', '--profile-output'],
  canonical: { '-n': '--namespace', '-s': '--server' },
};

const PSQL: FlagSpec = {
  value: 'cdfhpUvoLTFRP',
  longValue: ['--command', '--dbname', '--file', '--host', '--port', '--username', '--set', '--variable', '--output', '--log-file', '--table-attr', '--field-separator', '--record-separator', '--pset'],
  canonical: { '-c': '--command', '-d': '--dbname', '-f': '--file', '-h': '--host', '-p': '--port', '-U': '--username', '-1': '--single-transaction', '-v': '--set' },
};

const NPM_ALIASES = {
  i: 'install',
  in: 'install',
  ins: 'install',
  inst: 'install',
  insta: 'install',
  instal: 'install',
  isnt: 'install',
  isnta: 'install',
  isntal: 'install',
  isntall: 'install',
  add: 'install',
  rm: 'uninstall',
  r: 'uninstall',
  un: 'uninstall',
  unlink: 'uninstall',
  remove: 'uninstall',
  x: 'exec',
  'run-script': 'run',
  rum: 'run',
  urn: 'run',
  t: 'test',
  tst: 'test',
  c: 'config',
  'clean-install': 'ci',
  'install-clean': 'ci',
  ic: 'ci',
  it: 'install-test',
  cit: 'install-ci-test',
};
const NPM: FlagSpec = {
  noSplit: true,
  canonical: { '-f': '--force', '-g': '--global', '-D': '--save-dev', '-S': '--save', '-E': '--save-exact', '-y': '--yes', '-w': '--workspace', '-C': '--prefix' },
  longValue: ['--workspace', '-w', '--prefix', '-C', '--registry'],
  subcommands: {},
  subcommandAliases: NPM_ALIASES,
  inherit: true,
};

/** Programs whose flags the normaliser splits and canonicalises. Keys are program names after path stripping, lower-cased. */
export const FLAG_TABLE: Readonly<Record<string, FlagSpec>> = {
  rm: RM,
  grm: RM,
  rmdir: { canonical: { '-p': '--parents', '-v': '--verbose' } },
  unlink: {},
  mv: { value: 'tS', longValue: ['--target-directory', '--suffix'], canonical: { ...CP_MV_LN_COMMON, '-n': '--no-clobber', '-u': '--update' } },
  cp: {
    value: 'tS',
    longValue: ['--target-directory', '--suffix'],
    canonical: { ...CP_MV_LN_COMMON, '-r': '--recursive', '-R': '--recursive', '-a': '--archive', '-n': '--no-clobber', '-u': '--update', '-l': '--link', '-s': '--symbolic-link', '-x': '--one-file-system' },
  },
  ln: { value: 'tS', longValue: ['--target-directory', '--suffix'], canonical: { ...CP_MV_LN_COMMON, '-s': '--symbolic', '-n': '--no-dereference', '-r': '--relative', '-L': '--logical', '-P': '--physical', '-d': '--directory', '-F': '--directory' } },
  chmod: { clusterChars: 'RcfvHLPh', longValue: ['--reference'], canonical: { '-R': '--recursive', '-c': '--changes', '-f': '--silent', '-v': '--verbose' } },
  chown: CHOWN,
  chgrp: CHOWN,
  mkdir: { value: 'm', longValue: ['--mode', '--context'], canonical: { '-p': '--parents', '-m': '--mode', '-v': '--verbose' } },
  tar: {
    value: 'fCbTXKNVLgFI',
    bundledFirst: true,
    longValue: ['--file', '--directory', '--files-from', '--exclude-from', '--exclude', '--to-command', '--use-compress-program', '--rsh-command', '--checkpoint-action', '--transform', '--strip-components', '--owner', '--group', '--mode', '--format', '--newer', '--label', '--suffix', '--listed-incremental'],
    canonical: { '-f': '--file', '-C': '--directory', '-x': '--extract', '-c': '--create', '-t': '--list', '-z': '--gzip', '-j': '--bzip2', '-J': '--xz', '-v': '--verbose', '-r': '--append', '-u': '--update', '-T': '--files-from', '-X': '--exclude-from', '-I': '--use-compress-program', '-P': '--absolute-names', '-F': '--info-script' },
  },
  scp: { value: 'cFiJloPSXD', canonical: { '-r': '--recursive' } },
  sftp: { value: 'BbcDFiJloPRSsX' },
  shred: { value: 'ns', longValue: ['--iterations', '--size', '--random-source', '--remove'], canonical: { '-u': '--remove', '-z': '--zero', '-f': '--force', '-v': '--verbose', '-n': '--iterations', '-s': '--size', '-x': '--exact' } },
  truncate: { value: 'sr', longValue: ['--size', '--reference'], canonical: { '-s': '--size', '-r': '--reference', '-c': '--no-create', '-o': '--io-blocks' } },
  sed: {
    value: 'efl',
    optional: 'i',
    longValue: ['--expression', '--file', '--line-length'],
    canonical: { '-i': '--in-place', '-e': '--expression', '-f': '--file', '-n': '--quiet', '-E': '--regexp-extended', '-r': '--regexp-extended', '-s': '--separate', '-z': '--null-data', '-u': '--unbuffered' },
  },
  grep: {
    value: 'efmABCdD',
    numeric: true,
    longValue: ['--regexp', '--file', '--max-count', '--after-context', '--before-context', '--context', '--directories', '--devices', '--include', '--exclude', '--exclude-dir', '--exclude-from', '--label', '--color', '--colour'],
    canonical: { '-r': '--recursive', '-R': '--dereference-recursive', '-i': '--ignore-case', '-l': '--files-with-matches', '-e': '--regexp', '-f': '--file', '-E': '--extended-regexp', '-F': '--fixed-strings', '-v': '--invert-match', '-n': '--line-number', '-c': '--count', '-o': '--only-matching', '-q': '--quiet', '-s': '--no-messages', '-w': '--word-regexp', '-x': '--line-regexp', '-h': '--no-filename', '-H': '--with-filename' },
  },
  head: { value: 'nc', numeric: true, longValue: ['--lines', '--bytes'], canonical: { '-n': '--lines', '-c': '--bytes', '-q': '--quiet', '-v': '--verbose' } },
  tail: { value: 'ncs', numeric: true, longValue: ['--lines', '--bytes', '--pid', '--sleep-interval', '--max-unchanged-stats'], canonical: { '-n': '--lines', '-c': '--bytes', '-f': '--follow', '-F': ['--follow', '--retry'], '-q': '--quiet', '-v': '--verbose' } },
  kill: { noSplit: true, numeric: true, longValue: ['-s', '-n', '--signal'] },
  crontab: { value: 'u', canonical: {} },
  rsync: {
    value: 'efTBM@',
    longValue: ['--rsh', '--filter', '--exclude', '--include', '--exclude-from', '--include-from', '--files-from', '--temp-dir', '--block-size', '--remote-option', '--rsync-path', '--partial-dir', '--backup-dir', '--suffix', '--compare-dest', '--copy-dest', '--link-dest', '--log-file', '--password-file', '--chmod', '--chown', '--bwlimit', '--timeout', '--port', '--max-size', '--min-size', '--max-delete', '--modify-window', '--out-format', '--log-file-format', '--usermap', '--groupmap', '--iconv', '--compress-choice', '--checksum-choice', '--sockopts', '--contimeout', '--outbuf', '--write-batch', '--read-batch', '--only-write-batch'],
    canonical: { '-r': '--recursive', '-a': '--archive', '-v': '--verbose', '-z': '--compress', '-n': '--dry-run', '-e': '--rsh', '-u': '--update', '-c': '--checksum', '-q': '--quiet', '-h': '--human-readable', '-P': ['--partial', '--progress'], '-l': '--links', '-L': '--copy-links', '-p': '--perms', '-t': '--times', '-g': '--group', '-o': '--owner', '-D': ['--devices', '--specials'], '-H': '--hard-links', '-x': '--one-file-system', '-f': '--filter' },
  },
  curl: {
    value: 'AbcCdDeEFHKmoPQrTtuUwxXyYz',
    longValue: [
      '--data', '--data-raw', '--data-binary', '--data-urlencode', '--data-ascii', '--json', '--header', '--request', '--output', '--user', '--user-agent',
      '--cookie', '--cookie-jar', '--referer', '--form', '--form-string', '--config', '--upload-file', '--write-out', '--proxy', '--proxy-user', '--cert',
      '--key', '--cacert', '--range', '--max-time', '--connect-timeout', '--continue-at', '--dump-header', '--url', '--retry', '--resolve', '--connect-to',
      '--oauth2-bearer', '--quote', '--interface', '--limit-rate', '--max-filesize', '--output-dir', '--unix-socket', '--variable', '--expand-data',
      '--expand-header', '--expand-url', '--aws-sigv4', '--time-cond', '--speed-time', '--speed-limit', '--telnet-option', '--ftp-port', '--url-query',
    ],
    canonical: {
      '-X': '--request', '-d': '--data', '-H': '--header', '-o': '--output', '-O': '--remote-name', '-u': '--user', '-s': '--silent', '-S': '--show-error',
      '-L': '--location', '-k': '--insecure', '-F': '--form', '-T': '--upload-file', '-x': '--proxy', '-I': '--head', '-i': '--include', '-v': '--verbose',
      '-f': '--fail', '-G': '--get', '-A': '--user-agent', '-b': '--cookie', '-c': '--cookie-jar', '-e': '--referer', '-K': '--config', '-m': '--max-time',
      '-w': '--write-out', '-r': '--range', '-C': '--continue-at', '-D': '--dump-header', '-E': '--cert', '-U': '--proxy-user', '-z': '--time-cond',
    },
  },
  psql: PSQL,
  mysql: {
    value: 'eDhPuS',
    optional: 'p',
    longValue: ['--execute', '--database', '--host', '--port', '--user', '--socket', '--defaults-file', '--defaults-extra-file', '--login-path'],
    canonical: { '-e': '--execute', '-D': '--database', '-h': '--host', '-P': '--port', '-u': '--user', '-S': '--socket', '-p': '--password', '-B': '--batch', '-N': '--skip-column-names', '-s': '--silent', '-v': '--verbose', '-f': '--force' },
  },
  mariadb: {
    value: 'eDhPuS',
    optional: 'p',
    longValue: ['--execute', '--database', '--host', '--port', '--user', '--socket'],
    canonical: { '-e': '--execute', '-D': '--database', '-h': '--host', '-P': '--port', '-u': '--user', '-S': '--socket', '-p': '--password' },
  },
  sqlite3: { noSplit: true, longValue: ['-cmd', '-separator', '-newline', '-nullvalue', '-init', '-vfs', '-maxsize', '-mmap', '-pagecache', '-lookaside'] },
  'redis-cli': { noSplit: true, longValue: ['-h', '-p', '-a', '-u', '-n', '-s', '-r', '-i', '-d', '-D', '--user', '--pass', '--pattern', '--eval', '--count', '--cacert', '--cacertdir', '--cert', '--key', '--sni', '--rdb', '--functions-rdb', '--memkeys-samples', '--quoted-pattern', '--replica'] },
  mongosh: { noSplit: true, longValue: ['--eval', '--host', '--port', '-u', '--username', '-p', '--password', '-f', '--file', '--authenticationDatabase', '--authenticationMechanism', '--tlsCAFile', '--tlsCertificateKeyFile', '--apiVersion'] },
  terraform: {
    abbrev: false,
    noSplit: true,
    longValue: ['-var', '-var-file', '-target', '-state', '-state-out', '-backup', '-out', '-replace', '-lock-timeout', '-parallelism', '-generate-config-out'],
    canonical: { '--auto-approve': '-auto-approve', '--destroy': '-destroy' },
    subcommands: {},
    inherit: true,
  },
  tofu: {
    abbrev: false,
    noSplit: true,
    longValue: ['-var', '-var-file', '-target', '-state', '-state-out', '-backup', '-out', '-replace', '-lock-timeout', '-parallelism', '-generate-config-out'],
    canonical: { '--auto-approve': '-auto-approve', '--destroy': '-destroy' },
    subcommands: {},
    inherit: true,
  },
  git: {
    value: 'Cc',
    longValue: ['--git-dir', '--work-tree', '--namespace', '--super-prefix', '--config-env', '--attr-source'],
    canonical: { '-p': '--paginate', '-P': '--no-pager' },
    posix: false,
    subcommands: GIT_SUBCOMMANDS,
  },
  docker: { abbrev: false, value: 'Hcl', longValue: ['--host', '--context', '--config', '--log-level', '--tlscacert', '--tlscert', '--tlskey'], canonical: { '-H': '--host', '-c': '--context', '-l': '--log-level', '-D': '--debug' }, subcommands: DOCKER_SUBCOMMANDS },
  podman: { abbrev: false, value: 'c', longValue: ['--connection', '--url', '--root', '--runroot', '--storage-driver'], canonical: { '-c': '--connection' }, subcommands: DOCKER_SUBCOMMANDS },
  kubectl: {
    ...KUBECTL_GLOBAL,
    abbrev: false,
    inherit: true,
    subcommands: {
      delete: {
        value: 'flok',
        longValue: ['--filename', '--selector', '--grace-period', '--output', '--field-selector', '--timeout', '--cascade', '--kustomize', '--wait', '--raw'],
        canonical: { '-A': '--all-namespaces', '-R': '--recursive', '-f': '--filename', '-l': '--selector', '-o': '--output', '-k': '--kustomize' },
      },
      apply: {
        value: 'flok',
        longValue: ['--filename', '--selector', '--output', '--kustomize', '--field-manager', '--timeout', '--prune-allowlist'],
        canonical: { '-f': '--filename', '-l': '--selector', '-o': '--output', '-k': '--kustomize', '-R': '--recursive', '-A': '--all-namespaces' },
      },
    },
  },
  npm: NPM,
  pnpm: { ...NPM, subcommandAliases: { i: 'install', add: 'add', rm: 'remove', uninstall: 'remove', un: 'remove', up: 'update', upgrade: 'update', x: 'exec', t: 'test', 'run-script': 'run' } },
  yarn: { ...NPM, subcommandAliases: { rm: 'remove' } },
};

/** The table entry for a program, or `undefined`. */
export function flagSpecFor(program: string): FlagSpec | undefined {
  return Object.prototype.hasOwnProperty.call(FLAG_TABLE, program) ? FLAG_TABLE[program] : undefined;
}
