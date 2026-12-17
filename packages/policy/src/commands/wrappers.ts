/**
 * The wrapper table.
 *
 * A wrapper is a program whose job is to run another command: `sudo rm -rf ~`
 * runs `rm`, `ssh host 'rm -rf ~'` runs `rm` on the host, `npx rimraf ~` runs
 * the `rimraf` package's bin. The normaliser (`normalise.ts`) reads this table
 * to find the inner argv, so a wrapper never hides what runs. There is one
 * entry per wrapper, with its options and how the inner command is given.
 *
 * Options are written compactly, one token each, separated by spaces:
 *   - `-u` / `--login`: an option with no value;
 *   - `-u=` / `--user=`: an option that takes a value (attached, `-uroot` or
 *     `--user=root`, or as the next word);
 *   - `-h?` / `--preserve-env?`: an optional value, only ever attached
 *     (`-hhost`, `--preserve-env=PATH`);
 *   - `--bind=2`: an option that takes that many values, the first attached
 *     or each as the next word (`bwrap --bind SRC DEST`, `hyperfine -L VAR LIST`);
 *   - a trailing `!` (`-l!`, `-O=!`): with this option the wrapper runs no
 *     command (`sudo -l` lists, `command -v` prints a path).
 *
 * An option that is not in the table fails closed: the normaliser still finds
 * the most likely inner command, and also records an opaque reason
 * (`wrapper-option`), because an unknown option may take a value and move
 * where the command starts.
 *
 * Shells (`bash -c`) and interpreters (`python -c`, `node -e`, `ruby -e`,
 * `perl -e`) are at the end: the normaliser recurses into their command
 * strings and inline code, up to `MAX_NORMALISE_DEPTH` levels.
 *
 * Pure data: this module imports nothing, so `@swayantra/policy/commands`
 * stays free of Cedar.
 */

/** How a wrapper gives the command it runs. */
export type WrapperInner =
  /** The words after the wrapper's options (and its leading operands) are the command's argv. */
  | 'argv'
  /** Only the words after `--` are the command (`mise exec node@20 -- node app.js`); without `--`, none. */
  | 'after-dashdash'
  /** The words are joined with spaces and run by a shell (`ssh host 'cmd'`, `watch cmd`). */
  | 'joined-shell'
  /** Each word is a command string a shell runs on its own (`hyperfine 'cmd a' 'cmd b'`); the shell options run too. */
  | 'each-shell'
  /**
   * Only a shell-string option gives a command (`su -c 'cmd'`); without it, none. With one of
   * `argvOptions` the words after the options are the command's argv instead (`runuser -u me -- cmd`).
   */
  | 'shell-option';

export interface WrapperSpec {
  /** The name `wrappers` reports (`sudo`, `pnpm dlx`, `docker exec`). */
  name: string;
  /** Program names (after path stripping and lower-casing) that select this entry. */
  programs: readonly string[];
  /** Words after the program that select it (`dlx` for `pnpm dlx`; `container exec` is two words). */
  subcommand?: readonly string[];
  /** The program's own options before the subcommand (`docker --context prod exec …`). */
  globalOptions?: string;
  /** The wrapper's options, in the notation above. */
  options: string;
  /** Operands the wrapper takes before the command: `timeout DURATION`, `direnv exec DIR`, `docker exec CONTAINER`. */
  operands?: number;
  /** `NAME=value` operands before the command set its environment (`env`, `sudo`). */
  env?: boolean;
  inner: WrapperInner;
  /** Options whose value is a shell command string (`flock -c`, `npx -c`, `doppler run --command`). */
  shellOptions?: readonly string[];
  /** Options that make `joined-shell` (`watch -x`) or `shell-option` (`runuser -u`) run the words as argv instead. */
  argvOptions?: readonly string[];
  /**
   * Every option value is attached (`valgrind --tool=memcheck`, `firejail --profile=x`): the
   * program never reads an option's value from the next word, so an option the table does not
   * list cannot move where the command starts and is not a reason for `wrapper-option`.
   */
  attachedValues?: boolean;
  /** Options that turn the words into one shell string (`pnpm dlx -c`, its shell mode). */
  shellModeOptions?: readonly string[];
  /** Options may follow the leading operands (`ssh host -l user cmd`, `flock file -c cmd`, `kubectl exec pod -c box -- cmd`). */
  optionsAfterOperands?: boolean;
  /** `-<digits>` is an option (`nice -10 cmd`). */
  numericOption?: boolean;
  /** Where the command runs instead of locally. */
  remote?: 'ssh' | 'docker' | 'kubectl';
  /** More arguments arrive at run time (`xargs` reads them from its input). */
  runtimeArgs?: boolean;
  /** What runs when no command is given (`xargs` runs `echo`). */
  defaultCommand?: readonly string[];
  /** The first word of the command is a package spec (`npx prisma@5 …`), whose bin is the program. */
  packageCommand?: boolean;
  /**
   * The leading operand is a container image. Its `--entrypoint`, or a known image entrypoint
   * (`CONTAINER_ENTRYPOINTS`: `curlimages/curl` runs curl), goes in front of the words that follow, so
   * `docker run curlimages/curl -X POST …` is read as `curl -X POST …`.
   */
  containerImage?: boolean;
  /** Words after the subcommand that mean no command runs (`doppler run clean`). */
  noCommandOperands?: readonly string[];
  /**
   * The command is a program named by an option (or the default), then fixed arguments, then the words after `--`:
   * `swayantra copy terraform --terraform tofu -- -target=x` runs `tofu plan … -target=x`. The option's word keeps its
   * expansions, so a computed program stays unresolved.
   */
  programOption?: { option: string; default: string; args: readonly string[] };
  /** The command may be given as one `-S` string that is split into words (`env -S 'cmd args'`). */
  splitStringOptions?: readonly string[];
  /**
   * `joined-shell` gets a Windows command line: each word is quoted the way the
   * C runtime quotes an argument (only one with a blank or `"` is quoted), and
   * the wrapper hands the line on as is (`wsl bash -c "rm -rf x"`). The words
   * joined unquoted are read as well, which over-reports.
   */
  windowsCommandLine?: boolean;
}

const SUDO =
  '-A -B -b -C= -D= -E -e! -g= -H -h? -i -K! -k -l! -N -n -P -p= -R= -r= -S -s -T= -t= -U= -u= -V! -v! -a= -c= ' +
  '--askpass --bell --background --close-from= --chdir= --preserve-env? --edit! --group= --set-home --help! --host= --login ' +
  '--remove-timestamp! --reset-timestamp --list! --no-update --non-interactive --preserve-groups --prompt= --chroot= --role= ' +
  '--stdin --shell --type= --command-timeout= --other-user= --user= --version! --validate! --auth-type= --login-class=';

const NPM_EXEC =
  '-p= --package= -c= --call= -y --yes --no --no-install --ignore-existing -q --quiet -s --silent -d --verbose -w= --workspace= ' +
  '--workspaces --include-workspace-root --prefix= --registry= --cache= --userconfig= --loglevel= --legacy-peer-deps --prefer-offline ' +
  '--prefer-online --offline --foreground-scripts --no-audit --no-fund --no-update-notifier --help!';

const DOCKER_GLOBAL =
  '-H= --host= -c= --context= --config= -l= --log-level= -D --debug --tls --tlscacert= --tlscert= --tlskey= --tlsverify';
const DOCKER_EXEC =
  '-d --detach --detach-keys= -e= --env= --env-file= -i --interactive --privileged -t --tty -u= --user= -w= --workdir=';
/**
 * `docker|podman|nerdctl run|create … IMAGE [CMD…]` runs CMD in a container that shares the host's
 * network (the metadata endpoint, internal services) and mounts, so it is unwrapped like `docker exec`. Every option of
 * `docker run --help` (Docker 27) with its value; an unlisted one makes the call `wrapper-option` (opaque, held).
 */
const DOCKER_RUN =
  '--add-host= -a= --attach= --blkio-weight= --blkio-weight-device= --cap-add= --cap-drop= --cgroup-parent= --cgroupns= ' +
  '--cidfile= --cpu-count= --cpu-percent= --cpu-period= --cpu-quota= --cpu-rt-period= --cpu-rt-runtime= -c= --cpu-shares= --cpus= ' +
  '--cpuset-cpus= --cpuset-mems= -d --detach --detach-keys= --device= --device-cgroup-rule= --device-read-bps= --device-read-iops= ' +
  '--device-write-bps= --device-write-iops= --disable-content-trust --dns= --dns-option= --dns-search= --domainname= --entrypoint= ' +
  '-e= --env= --env-file= --expose= --gpus= --group-add= --health-cmd= --health-interval= --health-retries= --health-start-interval= ' +
  '--health-start-period= --health-timeout= -h= --hostname= --init -i --interactive --io-maxbandwidth= --io-maxiops= --ip= --ip6= ' +
  '--ipc= --isolation= --kernel-memory= -l= --label= --label-file= --link= --link-local-ip= --log-driver= --log-opt= --mac-address= ' +
  '-m= --memory= --memory-reservation= --memory-swap= --memory-swappiness= --mount= --name= --network= --net= --network-alias= ' +
  '--net-alias= --no-healthcheck --oom-kill-disable --oom-score-adj= --pid= --pids-limit= --platform= --privileged -p= --publish= ' +
  '-P --publish-all --pull= -q --quiet --read-only --restart= --rm --runtime= --security-opt= --shm-size= --sig-proxy= --stop-signal= ' +
  '--stop-timeout= --storage-opt= --sysctl= -t --tty --tmpfs= --ulimit= --use-api-socket -u= --user= --userns= --uts= -v= --volume= ' +
  '--volume-driver= --volumes-from= -w= --workdir= --annotation=';
const COMPOSE_RUN =
  '--build --cap-add= --cap-drop= -d --detach --entrypoint= -e= --env= --env-from-file= -i --interactive -l= --label= --name= ' +
  '-T --no-TTY --no-tty --no-deps -p= --publish= --pull= -q --quiet --quiet-build --quiet-pull --remove-orphans --rm -P ' +
  '--service-ports --use-aliases -u= --user= -v= --volume= -w= --workdir=';
/** Images whose entrypoint is a program the rules read (Docker Hub's documented entrypoints). */
export const CONTAINER_ENTRYPOINTS: Readonly<Record<string, string>> = Object.freeze({
  'curlimages/curl': 'curl',
  'hashicorp/terraform': 'terraform',
  'bitnami/kubectl': 'kubectl',
  'alpine/helm': 'helm',
  'amazon/aws-cli': 'aws',
  'alpine/git': 'git',
  'minio/mc': 'mc',
  'rclone/rclone': 'rclone',
});

/** The program an image's entrypoint runs, from the image name without registry, tag or digest; null when unknown. */
export function imageEntrypoint(image: string): string | null {
  let name = image.toLowerCase().replace(/@sha256:[0-9a-f]+$/, '');
  const parts = name.split('/');
  if (parts.length > 1 && /[.:]|^localhost$/.test(parts[0]!)) parts.shift();
  name = parts.join('/').replace(/:[^/]+$/, '');
  if (name.startsWith('library/')) name = name.slice('library/'.length);
  return CONTAINER_ENTRYPOINTS[name] ?? null;
}

const COMPOSE_GLOBAL =
  '-f= --file= -p= --project-name= --profile= --env-file= --project-directory= --ansi= --progress= --parallel= --compatibility ' +
  '--dry-run --all-resources';
const COMPOSE_EXEC =
  '-d --detach --dry-run -e= --env= --index= -T --no-TTY --no-tty --privileged -u= --user= -w= --workdir=';
const KUBECTL_GLOBAL =
  '-n= --namespace= --context= --cluster= --user= --kubeconfig= -s= --server= --token= --as= --as-group= --as-uid= ' +
  '--certificate-authority= --client-certificate= --client-key= --request-timeout= --cache-dir= --insecure-skip-tls-verify? ' +
  '--tls-server-name= -v= --v= --log-file= --match-server-version --password= --username= --profile= --profile-output= ' +
  '--warnings-as-errors --disable-compression';
const KUBECTL_EXEC = '-c= --container= -i --stdin -t --tty -q --quiet -f= --filename= --pod-running-timeout=';
const SSH =
  '-4 -6 -A -a -C -f -G! -g -K -k -M -N! -n -q -s! -T -t -V! -v -X -x -Y -y ' +
  '-B= -b= -c= -D= -E= -e= -F= -I= -i= -J= -L= -l= -m= -O=! -o= -P= -p= -Q=! -R= -S= -W= -w=';
const WSL =
  '-d= --distribution= --distribution-id= -u= --user= --cd= --shell-type= --system -e --exec ' +
  '--help! --debug-shell! --install! --manage! --mount! --unmount! --set-default-version! --shutdown! --status! --update! ' +
  '--uninstall! --version! -v! --export! --import! --import-in-place! --list! -l! --set-default=! -s=! --set-version! ' +
  '--terminate=! -t=! --unregister=! --online -o --all --running --quiet -q --verbose';
const PNPM_GLOBAL =
  '-C= --dir= -w --workspace-root --filter= -F= -r --recursive -s --silent --reporter= --loglevel= --color --no-color ' +
  '--aggregate-output --stream --use-stderr --parallel --resume-from= --workspace-concurrency=';
/**
 * `perf stat`, `perf record` (also behind `sched`, `mem`, `lock`, `c2c` and `kmem record`) and
 * `perf trace`, one table each because the same letter takes a value in one and not in another
 * (`stat -I 100`, `record -I`). `perf stat --pre`/`--post` run a command of their own and are
 * left out on purpose: an unknown option fails closed.
 */
const PERF_STAT =
  '-e= --event= --filter= -i --no-inherit -p= --pid= -t= --tid= -b= --bpf-prog= --bpf-counters --bpf-attr-map= -a ' +
  '--all-cpus --no-scale -c --scale -d --detailed -r= --repeat= -B --big-num --no-big-num -C= --cpu= -A --no-aggr -n --null ' +
  '-v --verbose -x= --field-separator= --table -G= --cgroup= --for-each-cgroup= -o= --output= --append --log-fd= -I= ' +
  '--interval-print= --interval-count= --interval-clear --timeout= --metric-only --per-socket --per-die --per-cluster ' +
  '--per-cache? --per-core --per-thread --per-node --no-merge -M= --metrics= --metric-no-group --metric-no-merge ' +
  '--metric-no-threshold --topdown --td-level= --smi-cost -D= --delay= -T --transaction --all-kernel --all-user ' +
  '--percore-show-thread --summary --no-csv-summary --cputype= --json -q --quiet --iostat? --control= --no-affinity -S --sync ' +
  '-h! --help!';
const PERF_RECORD =
  '-e= --event= --filter= --exclude-perf -a --all-cpus -p= --pid= -t= --tid= -u= --uid= -r= --realtime= --no-buffering -c= ' +
  '--count= -o= --output= -i --no-inherit -F= --freq= --strict-freq -m= --mmap-pages= -g --call-graph= -q --quiet -v ' +
  '--verbose -s --stat -d --data --phys-data --data-page-size --code-page-size -T --timestamp -P --period --sample-cpu ' +
  '--sample-identifier -n --no-samples -R --raw-samples -C= --cpu= -B --no-buildid -N --no-buildid-cache -G= --cgroup= -b ' +
  '--branch-any -j= --branch-filter= --weight -W --namespaces --all-cgroups --transaction --per-thread -D= --delay= -I? ' +
  '--intr-regs? --user-regs? --running-time -k= --clockid= -S? --snapshot? --aux-sample? --proc-map-timeout= ' +
  '--switch-events --vmlinux= --buildid-all --buildid-mmap --aio? --affinity= --mmap-flush= -z? --compression-level? ' +
  '--all-kernel --all-user --kernel-callchains --user-callchains --timestamp-filename --timestamp-boundary ' +
  '--switch-output? --switch-output-event= --switch-max-files= --dry-run --synth= --tail-synthesize --overwrite ' +
  '--max-size= --num-thread-synthesize= --control= --threads? --debuginfod? --off-cpu --setup-filter= --kcore -h! --help!';
const PERF_TRACE =
  '-e= --event= --expr= -D= --delay= -o= --output= -p= --pid= -t= --tid= -u= --uid= -G= --cgroup= --filter-pids= -v ' +
  '--verbose --no-inherit -m= --mmap-pages= -C= --cpu= --duration= --sched --failure -i= --input= -T --time -s --summary ' +
  '-S --with-summary --summary-mode= --errno-summary --tool_stats -f --force -F= --pf= --call-graph= ' +
  '--kernel-syscall-graph --max-events= --switch-on= --switch-off= --show-on-off-events --max-stack= --min-stack= ' +
  '--print-sample --proc-map-timeout= --sort-events --map-dump= --bpf-summary --comm --no-comm -a --all-cpus --syscalls ' +
  '-h! --help!';
const PERF_GLOBAL = '--no-pager -P --paginate --buildid-dir= --debug= -v --version! -h! --help!';

/** Every wrapper the normaliser unwraps (the three lists, then a few more of the same kind). */
export const WRAPPERS: readonly WrapperSpec[] = [
  // Privilege, environment and process wrappers.
  { name: 'sudo', programs: ['sudo'], options: SUDO, env: true, inner: 'argv' },
  { name: 'doas', programs: ['doas'], options: '-C=! -L! -n -s -u=', inner: 'argv' },
  {
    name: 'env',
    programs: ['env'],
    options:
      '-i --ignore-environment -0 --null -u= --unset= -C= --chdir= -S= --split-string= -v --debug -P= -a= --argv0= ' +
      '--block-signal? --default-signal? --ignore-signal? --list-signal-handling -L= -U= --help! --version!',
    env: true,
    inner: 'argv',
    splitStringOptions: ['-S', '--split-string'],
  },
  { name: 'nohup', programs: ['nohup'], options: '--help! --version!', inner: 'argv' },
  {
    name: 'time',
    programs: ['time'],
    options: '-o= -f= -a -p -v -q -l -h --output= --format= --append --portability --verbose --quiet --help! --version!',
    inner: 'argv',
  },
  {
    name: 'timeout',
    programs: ['timeout', 'gtimeout'],
    options: '-s= -k= -v -f --signal= --kill-after= --preserve-status --foreground --verbose --help! --version!',
    operands: 1,
    inner: 'argv',
  },
  { name: 'nice', programs: ['nice'], options: '-n= --adjustment= --help! --version!', numericOption: true, inner: 'argv' },
  { name: 'stdbuf', programs: ['stdbuf', 'gstdbuf'], options: '-i= -o= -e= --input= --output= --error= --help! --version!', inner: 'argv' },
  { name: 'command', programs: ['command'], options: '-p -v! -V!', inner: 'argv' },
  { name: 'builtin', programs: ['builtin'], options: '', inner: 'argv' },
  { name: 'exec', programs: ['exec'], options: '-c -l -a=', inner: 'argv' },
  {
    name: 'xargs',
    programs: ['xargs', 'gxargs'],
    options:
      '-0 --null -a= --arg-file= -d= --delimiter= -E= -e? --eof? -I= -i? --replace? -L= -l? --max-lines? -n= --max-args= ' +
      '-P= --max-procs= -p --interactive --process-slot-var= -r --no-run-if-empty -s= --max-chars= --show-limits -t --verbose ' +
      '-x --exit -o --open-tty -J= -R= -S= --help! --version!',
    inner: 'argv',
    runtimeArgs: true,
    defaultCommand: ['echo'],
  },
  {
    name: 'watch',
    programs: ['watch'],
    options:
      '-n= --interval= -d? --differences? -t --no-title -b --beep -e --errexit -g --chgexit -c --color -C --no-color -x --exec ' +
      '-p --precise -q= --equexit= -r --no-rerun -w --no-wrap -h! --help! -v! --version!',
    inner: 'joined-shell',
    argvOptions: ['-x', '--exec'],
  },
  { name: 'setsid', programs: ['setsid'], options: '-c --ctty -f --fork -w --wait -h! --help! -V! --version!', inner: 'argv' },
  {
    name: 'flock',
    programs: ['flock'],
    options:
      '-s --shared -x -e --exclusive -u! --unlock! -n --nb --nonblock -w= --timeout= -E= --conflict-exit-code= -o --close ' +
      '-c= --command= -F --no-fork --verbose -h! --help! -V! --version!',
    operands: 1,
    optionsAfterOperands: true,
    shellOptions: ['-c', '--command'],
    inner: 'argv',
  },
  { name: 'su', programs: ['su'], options: '-c= --command= -l --login -s= --shell= -m -p --preserve-environment -g= --group= -G= --supp-group= -P --pty -w= --whitelist-environment= -f --fast --session-command=', shellOptions: ['-c', '--command', '--session-command'], inner: 'shell-option' },
  { name: 'pkexec', programs: ['pkexec'], options: '--user= --disable-internal-agent --keep-cwd --help! --version!', inner: 'argv' },
  { name: 'busybox', programs: ['busybox'], options: '--list! --list-full! --install!', inner: 'argv' },
  { name: 'caffeinate', programs: ['caffeinate'], options: '-d -i -m -s -u -t= -w=', inner: 'argv' },
  { name: 'ionice', programs: ['ionice'], options: '-c= --class= -n= --classdata= -p=! --pid=! -P=! --pgid=! -t --ignore -u=! --uid=!', inner: 'argv' },
  { name: 'taskset', programs: ['taskset'], options: '-a --all-tasks -p! --pid! -c --cpu-list', operands: 1, inner: 'argv' },
  { name: 'chrt', programs: ['chrt'], options: '-b --batch -d --deadline -f --fifo -i --idle -o --other -r --rr -a --all-tasks -m! --max! -p! --pid! -R --reset-on-fork -v --verbose -T= --sched-runtime= -P= --sched-period= -D= --sched-deadline=', operands: 1, inner: 'argv' },
  { name: 'unbuffer', programs: ['unbuffer'], options: '-p', inner: 'argv' },
  { name: 'noglob', programs: ['noglob'], options: '', inner: 'argv' },
  { name: 'nocorrect', programs: ['nocorrect'], options: '', inner: 'argv' },
  { name: 'cross-env', programs: ['cross-env', 'cross-env-shell'], options: '', env: true, inner: 'argv' },
  {
    // util-linux `script -c 'cmd' [file]`, and BSD `script [file [command …]]`.
    name: 'script',
    programs: ['script'],
    options: '-a --append -c= --command= -E= --echo= -e --return -f --flush -I= --log-in= -O= --log-out= -B= --log-io= -T= --log-timing= -m= --logging-format= -o= --output-limit= -q --quiet -t? --timing? -k -F= -r -p -d -h! --help! -V! --version!',
    operands: 1,
    optionsAfterOperands: true,
    shellOptions: ['-c', '--command'],
    inner: 'argv',
  },
  { name: 'chroot', programs: ['chroot'], options: '--userspec= --groups= --skip-chdir --help! --version!', operands: 1, inner: 'argv' },
  {
    // util-linux `runuser -u user [--] cmd` runs argv; `runuser [-] user -c 'cmd'` runs a shell string, as `su`.
    name: 'runuser',
    programs: ['runuser'],
    options:
      '-u= --user= -g= --group= -G= --supp-group= -l --login -m -p --preserve-environment -P --pty -s= --shell= -f --fast ' +
      '-w= --whitelist-environment= -c= --command= --session-command= -h! --help! -V! --version!',
    shellOptions: ['-c', '--command', '--session-command'],
    argvOptions: ['-u', '--user'],
    inner: 'shell-option',
  },
  {
    name: 'systemd-run',
    programs: ['systemd-run'],
    options:
      '--no-ask-password -u= --unit= -p= --property= --description= --slice= --slice-inherit --expand-environment= -r ' +
      '--remain-after-exit --send-sighup --service-type= --uid= --gid= --nice= --working-directory= -d --same-dir -E= --setenv= ' +
      '-t --pty -T --pty-late -P --pipe -q --quiet -v --verbose --json= --on-active= --on-boot= --on-startup= --on-unit-active= ' +
      '--on-unit-inactive= --on-calendar= --on-timezone-change --on-clock-change --timer-property= --path-property= ' +
      '--socket-property= --no-block --wait -G --collect --ignore-failure --background= --user --system --scope -H= --host= ' +
      '-M= --machine= -C= --capsule= --job-mode= -S! --shell! -h! --help! --version!',
    inner: 'argv',
  },
  {
    name: 'run0',
    programs: ['run0'],
    options:
      '--no-ask-password --machine= --unit= --property= --description= --slice= --slice-inherit -u= --user= -g= --group= ' +
      '--nice= -D= --chdir= --setenv= --background= --pty --pipe --shell-prompt-prefix= --area= --via-shell -i --empty ' +
      '--lightweight= -h! --help! -V! --version!',
    inner: 'argv',
  },

  // Tracers, sandboxes, proxies and other program prefixes: each runs its argument as a program.
  {
    name: 'strace',
    programs: ['strace'],
    options:
      '-A -C -c -D -d -F -f -i -k -n -q -r -T -t -v -w -x -Y -y -Z -z -h! -V! -a= -b= -e= -E= -I= -o= -O= -p= -P= -s= -S= -u= ' +
      '-U= -X= --output= --output-append-mode --output-separately --follow-forks --trace= --trace-fds= --signal= --status= ' +
      '--quiet? --silent? --summary-only --summary --summary-wall-clock --summary-columns= --summary-sort-by= --string-limit= ' +
      '--absolute-timestamps? --timestamps? --relative-timestamps? --syscall-times? --instruction-pointer --stack-trace ' +
      '--stack-traces --decode-fds? --decode-pids? --attach= --user= --env= --seccomp-bpf --secontext? --kill-on-exit ' +
      '--daemonize? --trace-path= --raw= --abbrev= --verbose= --read= --write= --fault= --inject= --no-abbrev ' +
      '--const-print-style= --columns= --argv0= --interruptible= --namespace= --tips? --debug --help! --version!',
    inner: 'argv',
  },
  {
    name: 'ltrace',
    programs: ['ltrace'],
    options:
      '-b -C -c -f -i -L -r -S -t -T -h! -V! -a= -A= -D= -e= -F= -l= -n= -o= -p= -s= -u= -w= -x= --align= --demangle ' +
      '--library= --indent= --output= --config= --where= --debug= --help! --version!',
    inner: 'argv',
  },
  {
    name: 'valgrind',
    programs: ['valgrind'],
    options:
      '-q -v -s -h! --help! --help-debug! --version! --quiet --verbose --tool? --trace-children? --trace-children-skip? ' +
      '--child-silent-after-fork? --vgdb? --vgdb-error? --track-fds? --time-stamp? --log-fd? --log-file? --log-socket? --xml? ' +
      '--xml-fd? --xml-file? --demangle? --num-callers? --error-limit? --error-exitcode? --exit-on-first-error? ' +
      '--show-error-list? --suppressions? --gen-suppressions? --leak-check? --leak-resolution? --show-leak-kinds? ' +
      '--errors-for-leak-kinds? --track-origins? --undef-value-errors? --keep-debuginfo? --max-stackframe? --main-stacksize? ' +
      '--smc-check? --read-var-info? --fair-sched?',
    attachedValues: true,
    inner: 'argv',
  },
  {
    name: 'firejail',
    programs: ['firejail'],
    options:
      '-c --noprofile --profile? --private? --private-tmp --private-dev --private-cache --private-home? --private-etc? ' +
      '--private-bin? --net? --noroot --nonewprivs --nogroups --nosound --novideo --no3d --nodbus --quiet --seccomp? ' +
      '--caps.drop? --caps.keep? --whitelist? --blacklist? --read-only? --read-write? --tmpfs? --bind? --x11? --dns? --ip? ' +
      '--hostname? --name? --env? --rmenv? --rlimit-as? --timeout? --shell? --appimage --debug --join? --join-network? ' +
      '--join-filesystem? --list! --tree! --top! --shutdown?! --help! --version!',
    attachedValues: true,
    inner: 'argv',
  },
  {
    name: 'bwrap',
    programs: ['bwrap', 'bubblewrap'],
    options:
      '--bind=2 --bind-try=2 --ro-bind=2 --ro-bind-try=2 --dev-bind=2 --dev-bind-try=2 --symlink=2 --setenv=2 --file=2 ' +
      '--bind-data=2 --ro-bind-data=2 --chmod=2 --overlay=3 --tmp-overlay= --ro-overlay= --overlay-src= --remount-ro= --tmpfs= ' +
      '--dev= --proc= --mqueue= --dir= --unsetenv= --chdir= --hostname= --uid= --gid= --cap-add= --cap-drop= --seccomp= ' +
      '--add-seccomp-fd= --info-fd= --json-status-fd= --userns-block-fd= --block-fd= --sync-fd= --exec-label= --file-label= ' +
      '--lock-file= --perms= --size= --userns= --userns2= --pidns= --argv0= --unshare-all --share-net --unshare-user ' +
      '--unshare-user-try --unshare-ipc --unshare-pid --unshare-net --unshare-uts --unshare-cgroup --unshare-cgroup-try ' +
      '--die-with-parent --as-pid-1 --new-session --clearenv --disable-userns --assert-userns-disabled --level-prefix ' +
      '--help! --version!',
    inner: 'argv',
  },
  {
    name: 'unshare',
    programs: ['unshare'],
    options:
      '-m? -u? -i? -n? -p? -U? -C? -T? -f -r -c -R= -w= -S= -G= -l= --mount? --uts? --ipc? --net? --pid? --user? --cgroup? ' +
      '--time? --fork --kill-child? --mount-proc? --map-user= --map-group= --map-users= --map-groups= --map-auto ' +
      '--map-root-user --map-current-user --propagation= --setgroups= --keep-caps --root= --wd= --setuid= --setgid= ' +
      '--monotonic= --boottime= --load-interp= -h! --help! -V! --version!',
    inner: 'argv',
  },
  {
    name: 'fakeroot',
    programs: ['fakeroot', 'fakeroot-ng'],
    options: '-l= --lib= --faked= -i= -s= -u --unknown-is-real -b= --fd-base= -h! --help! -v! --version!',
    inner: 'argv',
  },
  {
    // GNU parallel runs the command through a shell, with each argument after `:::` (or line of input). With no
    // command the arguments are the commands, which the classifier rules read as opaque.
    name: 'parallel',
    programs: ['parallel', 'sem'],
    options:
      '-0 --null -a= --arg-file= -d= --delimiter= -E= --eof? -I= --replace? -i? -L= --max-lines= -l? -n= --max-args= ' +
      '-N= --max-replace-args= -P= -j= --jobs= -r --no-run-if-empty -s= --max-chars= -t --verbose -u --ungroup --group ' +
      '--line-buffer --lb -k --keep-order -X -m -q --quote --tag --tagstring= --dry-run --dryrun --joblog= --results= --res= ' +
      '--eta --progress --bar --halt= --timeout= --retries= --delay= --colsep= -C= --header= --pipe --pipepart --block= ' +
      '--block-size= --round-robin --recstart= --recend= --regexp --files --tmpdir= --workdir= --wd= -S= --sshlogin= ' +
      '--slf= --sshloginfile= --env= --nice= --load= --memfree= --shuf --will-cite --plain --shellquote --onall --nonall ' +
      '--transfer --return= --cleanup --trc= --basefile= --bf= --sshdelay= --ssh= --semaphore --id= --fg --bg --xapply ' +
      '--link --plus --fifo --cat --compress -v -V! --version! -h! --help! --citation! --number-of-cpus! ' +
      '--number-of-cores! --number-of-threads! --number-of-sockets! --minversion=!',
    noCommandOperands: [':::', '::::', ':::+', '::::+'],
    runtimeArgs: true,
    inner: 'joined-shell',
  },
  { name: 'proxychains', programs: ['proxychains', 'proxychains4'], options: '-q -f= -h!', inner: 'argv' },
  {
    name: 'torsocks',
    programs: ['torsocks'],
    options: '-u= --user= -p= --pass= -a= --address= -P= --port= -i --isolate -d --debug -q --quiet --shell -h! --help! --version!',
    noCommandOperands: ['on', 'off', 'show'],
    inner: 'argv',
  },
  {
    name: 'xvfb-run',
    programs: ['xvfb-run'],
    options: '-a --auto-servernum -d --auto-display -e= --error-file= -f= --auth-file= -n= --server-num= -l --listen-tcp -p= --xauth-protocol= -s= --server-args= -w= --wait= -h! --help!',
    inner: 'argv',
  },
  { name: 'dbus-run-session', programs: ['dbus-run-session'], options: '--config-file= --dbus-daemon= --help! --version!', inner: 'argv' },
  {
    name: 'entr',
    programs: ['entr'],
    options: '-a -c -d -n -p -r -s -x -z',
    // `-s` runs the first argument with `$SHELL -c`; `/_` is replaced with the file that changed.
    shellModeOptions: ['-s'],
    runtimeArgs: true,
    inner: 'argv',
  },
  {
    // Each argument is a command string `hyperfine` runs through a shell, as are `--prepare`, `--setup`, `--cleanup`, `--conclude` and `--reference`.
    name: 'hyperfine',
    programs: ['hyperfine'],
    options:
      '-w= --warmup= -m= --min-runs= -M= --max-runs= -r= --runs= -s= --setup= -p= --prepare= -c= --cleanup= --conclude= ' +
      '--reference= --reference-name= -P=3 --parameter-scan=3 -D= --parameter-step-size= -L=2 --parameter-list=2 -S= --shell= ' +
      '-N -i --ignore-failure --style= --sort= -u= --time-unit= --export-asciidoc= --export-csv= --export-json= ' +
      '--export-markdown= --export-orgmode= --show-output --output= --input= -n= --command-name= --min-benchmarking-time= ' +
      '--debug-mode -h! --help! -V! --version!',
    shellOptions: ['-s', '--setup', '-p', '--prepare', '-c', '--cleanup', '--conclude', '--reference'],
    inner: 'each-shell',
  },
  ...(
    [
      ['stat', PERF_STAT],
      ['record', PERF_RECORD],
      ['trace', PERF_TRACE],
      ['sched record', PERF_RECORD],
      ['mem record', PERF_RECORD],
      ['lock record', PERF_RECORD],
      ['c2c record', PERF_RECORD],
      ['kmem record', PERF_RECORD],
    ] as const
  ).map(([sub, options]): WrapperSpec => ({ name: `perf ${sub}`, programs: ['perf'], subcommand: sub.split(' '), globalOptions: PERF_GLOBAL, options, inner: 'argv' })),

  // Package runners and environment managers.
  { name: 'npx', programs: ['npx'], options: NPM_EXEC, shellOptions: ['-c', '--call'], packageCommand: true, inner: 'argv' },
  { name: 'npm exec', programs: ['npm'], subcommand: ['exec'], options: NPM_EXEC, shellOptions: ['-c', '--call'], packageCommand: true, inner: 'argv' },
  { name: 'npm exec', programs: ['npm'], subcommand: ['x'], options: NPM_EXEC, shellOptions: ['-c', '--call'], packageCommand: true, inner: 'argv' },
  { name: 'bunx', programs: ['bunx'], options: '--bun -p= --package= --silent --verbose --no-install -h! --help!', packageCommand: true, inner: 'argv' },
  { name: 'bunx', programs: ['bun'], subcommand: ['x'], options: '--bun -p= --package= --silent --verbose --no-install -h! --help!', packageCommand: true, inner: 'argv' },
  { name: 'pnpm dlx', programs: ['pnpm'], subcommand: ['dlx'], globalOptions: PNPM_GLOBAL, options: '--package= -c --shell-mode -s --silent --allow-build=', shellModeOptions: ['-c', '--shell-mode'], packageCommand: true, inner: 'argv' },
  { name: 'pnpm exec', programs: ['pnpm'], subcommand: ['exec'], globalOptions: PNPM_GLOBAL, options: '-c --shell-mode -r --recursive --parallel --filter= -F= --no-reporter-hide-prefix --resume-from= --report-summary -w --workspace-root', shellModeOptions: ['-c', '--shell-mode'], inner: 'argv' },
  { name: 'yarn dlx', programs: ['yarn'], subcommand: ['dlx'], options: '-p= --package= -q --quiet', packageCommand: true, inner: 'argv' },
  { name: 'yarn exec', programs: ['yarn'], subcommand: ['exec'], options: '', inner: 'joined-shell' },
  { name: 'direnv exec', programs: ['direnv'], subcommand: ['exec'], options: '', operands: 1, inner: 'argv' },
  {
    name: 'mise exec',
    programs: ['mise', 'rtx'],
    subcommand: ['exec'],
    globalOptions: '-C= --cd= -E= --env= -q --quiet -v --verbose -y --yes -j= --jobs=',
    options: '-c= --command= -j= --jobs= --raw -C= --cd= --no-prepare -q --quiet -v --verbose -y --yes -E= --env= --fuzzy',
    shellOptions: ['-c', '--command'],
    inner: 'after-dashdash',
  },
  {
    name: 'mise exec',
    programs: ['mise', 'rtx'],
    subcommand: ['x'],
    globalOptions: '-C= --cd= -E= --env= -q --quiet -v --verbose -y --yes -j= --jobs=',
    options: '-c= --command= -j= --jobs= --raw -C= --cd= --no-prepare -q --quiet -v --verbose -y --yes -E= --env= --fuzzy',
    shellOptions: ['-c', '--command'],
    inner: 'after-dashdash',
  },
  {
    name: 'devbox run',
    programs: ['devbox'],
    subcommand: ['run'],
    options: '-c= --config= -e= --env= --env-file= -q --quiet --pure -l! --list! --omit-nix-env? --recompute --environment= -h! --help!',
    inner: 'argv',
  },
  { name: 'bundle exec', programs: ['bundle', 'bundler'], subcommand: ['exec'], options: '--keep-file-descriptors --gemfile=', inner: 'argv' },
  { name: 'poetry run', programs: ['poetry'], subcommand: ['run'], globalOptions: '-C= --directory= -P= --project= -q --quiet -v --verbose -n --no-interaction --no-plugins --no-cache --ansi --no-ansi', options: '', inner: 'argv' },
  { name: 'pipenv run', programs: ['pipenv'], subcommand: ['run'], options: '', inner: 'argv' },

  // Containers and remote hosts.
  { name: 'docker exec', programs: ['docker', 'podman', 'nerdctl'], subcommand: ['exec'], globalOptions: DOCKER_GLOBAL, options: DOCKER_EXEC, operands: 1, remote: 'docker', inner: 'argv' },
  { name: 'docker exec', programs: ['docker', 'podman', 'nerdctl'], subcommand: ['container', 'exec'], globalOptions: DOCKER_GLOBAL, options: DOCKER_EXEC, operands: 1, remote: 'docker', inner: 'argv' },
  // G-3: the command a new container runs.
  { name: 'docker run', programs: ['docker', 'podman', 'nerdctl'], subcommand: ['run'], globalOptions: DOCKER_GLOBAL, options: DOCKER_RUN, operands: 1, remote: 'docker', containerImage: true, inner: 'argv' },
  { name: 'docker run', programs: ['docker', 'podman', 'nerdctl'], subcommand: ['container', 'run'], globalOptions: DOCKER_GLOBAL, options: DOCKER_RUN, operands: 1, remote: 'docker', containerImage: true, inner: 'argv' },
  { name: 'docker create', programs: ['docker', 'podman', 'nerdctl'], subcommand: ['create'], globalOptions: DOCKER_GLOBAL, options: DOCKER_RUN, operands: 1, remote: 'docker', containerImage: true, inner: 'argv' },
  { name: 'docker create', programs: ['docker', 'podman', 'nerdctl'], subcommand: ['container', 'create'], globalOptions: DOCKER_GLOBAL, options: DOCKER_RUN, operands: 1, remote: 'docker', containerImage: true, inner: 'argv' },
  { name: 'docker compose run', programs: ['docker', 'podman'], subcommand: ['compose', 'run'], globalOptions: `${DOCKER_GLOBAL} ${COMPOSE_GLOBAL}`, options: COMPOSE_RUN, operands: 1, remote: 'docker', inner: 'argv' },
  { name: 'docker compose run', programs: ['docker-compose', 'podman-compose'], subcommand: ['run'], globalOptions: COMPOSE_GLOBAL, options: COMPOSE_RUN, operands: 1, remote: 'docker', inner: 'argv' },
  { name: 'docker compose exec', programs: ['docker', 'podman'], subcommand: ['compose', 'exec'], globalOptions: `${DOCKER_GLOBAL} ${COMPOSE_GLOBAL}`, options: COMPOSE_EXEC, operands: 1, remote: 'docker', inner: 'argv' },
  { name: 'docker compose exec', programs: ['docker-compose', 'podman-compose'], subcommand: ['exec'], globalOptions: COMPOSE_GLOBAL, options: COMPOSE_EXEC, operands: 1, remote: 'docker', inner: 'argv' },
  { name: 'kubectl exec', programs: ['kubectl', 'oc'], subcommand: ['exec'], globalOptions: KUBECTL_GLOBAL, options: `${KUBECTL_GLOBAL} ${KUBECTL_EXEC}`, operands: 1, optionsAfterOperands: true, remote: 'kubectl', inner: 'argv' },
  { name: 'ssh', programs: ['ssh'], options: SSH, operands: 1, optionsAfterOperands: true, remote: 'ssh', inner: 'joined-shell' },
  {
    // `wsl [options] <command line>` runs the command line with the distribution's default shell, `--` passes the rest
    // as is (to that shell), `-e`/`--exec` runs it without a shell (Microsoft's `wsl --help`). The management options
    // run no Linux command; with none and no command, `wsl` (and `wsl ~`) opens the default shell.
    name: 'wsl',
    programs: ['wsl'],
    options: WSL,
    argvOptions: ['-e', '--exec'],
    noCommandOperands: ['~'],
    windowsCommandLine: true,
    inner: 'joined-shell',
  },

  // Secret injectors and Govern Agents' own exec wrapper.
  // Stage B part 2 of the rename: the same wrappers under the new names (`governagents`, `governagents-hook`); the name stays.
  { name: 'swayantra exec', programs: ['swayantra', 'swayantra-hook', 'governagents', 'governagents-hook'], subcommand: ['exec'], options: '--lease= --source=', inner: 'argv' },
  // `swayantra copy` runs a command of the caller's choosing (packages/cli/src/commands/copy.ts).
  // `copy postgres … -- <argv>` runs `<argv>` against the copy; `copy terraform` runs `<--terraform or terraform> plan …`
  // with the words after `--`. `copy kubernetes` runs nothing here (the manifests go to the control plane).
  { name: 'swayantra copy postgres', programs: ['swayantra', 'swayantra-hook', 'governagents', 'governagents-hook'], subcommand: ['copy', 'postgres'], options: '--approval= --target= --host= --runtime= -h! --help!', inner: 'after-dashdash' },
  {
    name: 'swayantra copy terraform',
    programs: ['swayantra', 'swayantra-hook', 'governagents', 'governagents-hook'],
    subcommand: ['copy', 'terraform'],
    options: '--approval= --dir= --var-file= --terraform= --runtime= -h! --help!',
    inner: 'after-dashdash',
    programOption: { option: '--terraform', default: 'terraform', args: ['plan'] },
  },
  { name: 'railway run', programs: ['railway'], subcommand: ['run'], options: '-s= --service= -e= --environment= -p= --project= --no-local -h! --help!', inner: 'argv' },
  {
    name: 'doppler run',
    programs: ['doppler'],
    subcommand: ['run'],
    options:
      '-p= --project= -c= --config= --command= --token= --mount= --mount-format= --mount-template= --mount-max-reads= --fallback= ' +
      '--fallback-only --fallback-readonly --no-fallback --preserve-env? --name-transformer= --forward-signals? --only-secrets= --watch ' +
      '--no-cache --no-exit-on-write-failure --no-check-version --no-verify-tls --no-timeout --timeout= --configuration= --debug --json ' +
      '--print-config --scope= --api-host= --dashboard-host= --silent --no-read-env -h! --help!',
    shellOptions: ['--command'],
    noCommandOperands: ['clean'],
    inner: 'argv',
  },
  { name: 'op run', programs: ['op'], subcommand: ['run'], options: '--env-file= --no-masking --account= --cache --config= --debug --encoding= --format= --iso-timestamps --session= -h! --help!', inner: 'argv' },
  {
    name: 'aws-vault exec',
    programs: ['aws-vault'],
    subcommand: ['exec'],
    options:
      '-d= --duration= -n --no-session -t= --mfa-token= --region= -s --server --ec2-server --ecs-server --lazy --stdout -j --json ' +
      '--prompt= --debug --backend= --keychain= --pass-dir= --pass-cmd= --pass-prefix= --file-dir= --secret-service-collection=',
    operands: 1,
    inner: 'argv',
  },
];

/**
 * Options whose value is a command the program runs (GTFOBins-style escapes):
 * `rsync -e 'sh -c …'`, `tar --to-command=…`, `tar --checkpoint-action=exec=…`,
 * `scp -o ProxyCommand=…`. Keys are canonical flags (`flags.ts`). `shell`: the
 * value is a shell string; `exec=`: the value after `exec=`; `ssh-option`: an
 * ssh `-o Key=value` whose key runs a local command; `program`: the value is
 * a program run with no arguments of ours.
 */
export const COMMAND_OPTIONS: Readonly<Record<string, Readonly<Record<string, 'shell' | 'exec=' | 'ssh-option' | 'program'>>>> = {
  rsync: { '--rsh': 'shell' },
  tar: {
    '--to-command': 'shell',
    '--use-compress-program': 'shell',
    '--rsh-command': 'shell',
    '--info-script': 'shell',
    '--new-volume-script': 'shell',
    '--checkpoint-action': 'exec=',
  },
  scp: { '-o': 'ssh-option', '-S': 'program' },
  sftp: { '-o': 'ssh-option', '-S': 'program' },
};

/**
 * Environment variables whose value is a command a program runs: `PAGER='rm -rf ~' git log`,
 * `GIT_SSH_COMMAND='sh -c …' git fetch`, `EDITOR=… git commit`, `export GIT_EXTERNAL_DIFF=…`.
 * `shell`: the program runs the value through a shell; `program`: as one program, with arguments
 * of its own (`GIT_SSH`, `GIT_ASKPASS`). The normaliser reads no other variable's value.
 */
export const COMMAND_VARIABLES: Readonly<Record<string, 'shell' | 'program'>> = {
  PAGER: 'shell',
  GIT_PAGER: 'shell',
  MANPAGER: 'shell',
  SYSTEMD_PAGER: 'shell',
  BAT_PAGER: 'shell',
  DELTA_PAGER: 'shell',
  PSQL_PAGER: 'shell',
  EDITOR: 'shell',
  VISUAL: 'shell',
  GIT_EDITOR: 'shell',
  GIT_SEQUENCE_EDITOR: 'shell',
  SUDO_EDITOR: 'shell',
  SYSTEMD_EDITOR: 'shell',
  KUBE_EDITOR: 'shell',
  GIT_SSH_COMMAND: 'shell',
  GIT_EXTERNAL_DIFF: 'shell',
  GIT_PROXY_COMMAND: 'shell',
  RSYNC_RSH: 'shell',
  BROWSER: 'shell',
  PROMPT_COMMAND: 'shell',
  LESSOPEN: 'shell',
  LESSCLOSE: 'shell',
  GIT_SSH: 'program',
  GIT_ASKPASS: 'program',
  SSH_ASKPASS: 'program',
  SUDO_ASKPASS: 'program',
};

/** Of `COMMAND_VARIABLES`, the remote shells: git and rsync add a host and a remote command to what they run (`ssh -i key` is not a login). */
export const TRANSPORT_VARIABLES: ReadonlySet<string> = new Set(['GIT_SSH_COMMAND', 'GIT_SSH', 'RSYNC_RSH']);

/** ssh `-o` keys whose value runs a command on this machine. */
export const SSH_LOCAL_COMMAND_OPTIONS = /^\s*(proxycommand|localcommand|knownhostscommand)\s*[=\s]\s*([\s\S]*)$/i;

/** A shell the normaliser recurses into when it runs a command string (`bash -c 'cmd'`, `zsh -lc 'cmd'`). */
export interface ShellSpec {
  programs: readonly string[];
  /** Short options that take a value (`-o errexit`, `-O extglob`), in a cluster or alone. */
  valueOptions: string;
  /** Long options that take a value as the next word. */
  longValueOptions: readonly string[];
}

/** `bash`, `sh`, `zsh`, and shells of the same family. `fish -c` is parsed as bash; what does not parse is opaque. */
export const SHELLS: ShellSpec = {
  programs: ['bash', 'sh', 'zsh', 'dash', 'ksh', 'mksh', 'ash', 'fish', 'rbash', 'yash', 'posh'],
  valueOptions: 'oO',
  longValueOptions: ['--rcfile', '--init-file', '--emulate', '--init-command', '--command'],
};

/** An interpreter whose inline code the normaliser scans for shell-outs (`python -c`, `node -e`, `ruby -e`, `perl -e`). */
export interface InterpreterSpec {
  language: 'python' | 'javascript' | 'ruby' | 'perl';
  /** A program-name test: `python3.12`, `pypy3`, `nodejs`. */
  match: RegExp;
  /** Options whose value is inline code, short (`c` for `-c`) and long (`--eval`). */
  codeShort: string;
  codeLong: readonly string[];
  /** A subcommand that takes the code as its next word (`deno eval 'code'`). */
  codeSubcommand?: string;
  /** Short options that take a value, attached or as the next word. */
  valueShort: string;
  /** Short options that take an optional value, attached only; they end the cluster (`perl -i.bak`, `-0777`). */
  optionalShort: string;
  /** Long options that take a value as the next word. */
  valueLong: readonly string[];
  /** Short options after which the rest of the words are a module or script and its arguments, not inline code (`python -m`). */
  stopShort: string;
  /** Several code options are joined with newlines (`ruby -e a -e b`); otherwise the last one wins. */
  joinCode: boolean;
}

export const INTERPRETERS: readonly InterpreterSpec[] = [
  {
    language: 'python',
    match: /^(?:python|pypy)(?:\d+(?:\.\d+)*)?(?:-dbg)?$/,
    codeShort: 'c',
    codeLong: [],
    valueShort: 'WX',
    optionalShort: '',
    valueLong: ['--check-hash-based-pycs'],
    stopShort: 'm',
    joinCode: false,
  },
  {
    language: 'javascript',
    match: /^(?:node|nodejs|bun)$/,
    codeShort: 'ep',
    codeLong: ['--eval', '--print'],
    valueShort: 'rC',
    optionalShort: '',
    valueLong: ['--require', '--import', '--loader', '--experimental-loader', '--input-type', '--conditions', '--title', '--env-file', '--preload', '--cwd', '--config'],
    stopShort: '',
    joinCode: false,
  },
  {
    language: 'javascript',
    match: /^deno$/,
    codeShort: '',
    codeLong: [],
    codeSubcommand: 'eval',
    valueShort: '',
    optionalShort: '',
    valueLong: ['--import-map', '--config', '--location', '--seed', '--v8-flags', '--ext'],
    stopShort: '',
    joinCode: false,
  },
  {
    language: 'ruby',
    match: /^(?:ruby|jruby|truffleruby)(?:\d+(?:\.\d+)*)?$/,
    codeShort: 'e',
    codeLong: [],
    valueShort: 'rICEK',
    optionalShort: 'F0lixTW',
    valueLong: ['--encoding', '--external-encoding', '--internal-encoding', '--disable', '--enable'],
    stopShort: '',
    joinCode: true,
  },
  {
    language: 'perl',
    match: /^perl(?:\d+(?:\.\d+)*)?$/,
    codeShort: 'eE',
    codeLong: [],
    valueShort: 'IMm',
    optionalShort: 'i0lxCdDF',
    valueLong: [],
    stopShort: '',
    joinCode: true,
  },
];

// ---------------------------------------------------------------------------
// The option notation
// ---------------------------------------------------------------------------

export interface OptionDef {
  /** Takes a value: attached or the next word. */
  value: boolean;
  /** How many values it takes when `value` (`--bind=2` takes two); 1 otherwise. */
  count: number;
  /** Takes an optional value, attached only. */
  optional: boolean;
  /** With this option, no command runs. */
  noCommand: boolean;
}

export type OptionTable = ReadonlyMap<string, OptionDef>;

const tables = new Map<string, OptionTable>();

/** Parse the notation above into a lookup from option spelling (`-u`, `--user`) to its definition. Cached per string. */
export function optionTable(notation: string): OptionTable {
  const hit = tables.get(notation);
  if (hit) return hit;
  const out = new Map<string, OptionDef>();
  for (const token of notation.split(/\s+/)) {
    if (!token) continue;
    const m = /^(--?[^=?!]+)(=[1-9]?|\?)?(!)?$/.exec(token);
    if (!m) throw new Error(`bad option token ${token}`);
    const value = m[2]?.startsWith('=') === true;
    out.set(m[1]!, { value, count: value && m[2]!.length > 1 ? Number(m[2]!.slice(1)) : 1, optional: m[2] === '?', noCommand: m[3] === '!' });
  }
  tables.set(notation, out);
  return out;
}
