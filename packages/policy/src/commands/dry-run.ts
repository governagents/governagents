/**
 * SA-3: a per-segment exemption for the tool's mutation, never for other risks or commands.
 * Read original words: canonical flag sets lose ordering, quoting, values and `--`.
 * Unknown option arity, expansions and config overrides retain the existing classification.
 * kubectl: client/server, or bare (deprecated client); `none` cancels. Boolean modes are uncredited.
 * helm: bare/client/server; `none` cancels. npm/pnpm publish: last positive/negative boolean wins,
 * including =true/=false and adjacent true/false. AWS s3: bare --dryrun; EC2: last --dry-run/--no-dry-run.
 * Flags before the operation, quoted flag words, unknown options/modes and flags after `--` get no credit.
 * Any npm/pnpm dry-run config prefix gets no credit: the normaliser retains names, not secret-bearing values.
 * This is conservative even for true config values or valid root-level options. Publish lifecycle scripts and
 * server dry-run requests still run; this exemption concerns persistence of the specified operation only.
 * The generic shell action-class fallback is unchanged; this is never an unconditional pipeline allow.
 *
 * Sources checked 2026-11-21:
 * - https://github.com/kubernetes/kubectl/blob/master/pkg/cmd/util/helpers.go
 *   AddDryRunFlag uses NoOptDefVal="unchanged"; GetDryRunStrategy maps that bare sentinel to DryRunClient.
 *   The word following a bare flag is an operand, not its mode. Only =client/=server/=none select a mode here.
 * - https://docs.helm.sh/docs/helm/helm_upgrade/ (also helm_rollback and helm_uninstall)
 * - https://docs.npmjs.com/using-npm/config/ and https://github.com/npm/nopt/blob/main/lib/nopt-lib.js
 * - https://pnpm.io/cli/publish
 * - https://docs.aws.amazon.com/cli/latest/reference/s3/rm.html (also cp, mv and sync)
 * - https://docs.aws.amazon.com/cli/latest/reference/ec2/terminate-instances.html (also EC2_VERBS below)
 * - https://github.com/aws/aws-cli/blob/develop/awscli/arguments.py (shared destination for boolean opposites)
 * - https://github.com/spf13/pflag/blob/master/string.go (repeated string options overwrite)
 */
import type { NormalisedSegment } from './normalise';

interface Options {
  values: ReadonlySet<string>;
  booleans: ReadonlySet<string>;
}

const KUBE: Options = {
  values: new Set(['-n', '--namespace', '--context', '--kubeconfig', '--cluster', '--user', '--server', '-s', '--token', '--as', '--as-group', '--as-uid', '--certificate-authority', '--client-certificate', '--client-key', '--request-timeout', '--cache-dir', '-f', '--filename', '-k', '--kustomize', '-l', '--selector', '--field-selector', '-o', '--output', '--grace-period', '--timeout', '--cascade', '--field-manager', '-p', '--patch', '--patch-file', '--type', '--replicas', '--current-replicas', '--resource-version', '--validate']),
  booleans: new Set(['-A', '--all-namespaces', '--all', '-R', '--recursive', '--force', '--wait', '--now', '--ignore-not-found', '--overwrite', '--local', '--server-side', '--force-conflicts', '--save-config', '--insecure-skip-tls-verify']),
};
const HELM: Options = {
  values: new Set(['-n', '--namespace', '--kube-context', '--kubeconfig', '--kube-apiserver', '--kube-token', '--kube-ca-file', '-f', '--values', '--set', '--set-string', '--set-file', '--set-json', '--set-literal', '--version', '--timeout', '--description', '--repo', '--username', '--password', '--history-max', '--output', '-o']),
  booleans: new Set(['--install', '-i', '--wait', '--wait-for-jobs', '--atomic', '--force', '--cleanup-on-fail', '--create-namespace', '--reuse-values', '--reset-values', '--reset-then-reuse-values', '--no-hooks', '--skip-crds', '--debug', '--hide-secret', '--disable-openapi-validation', '--insecure-skip-tls-verify']),
};
const PUBLISH: Options = {
  values: new Set(['--tag', '--access', '--registry', '--otp', '--workspace', '-w', '--prefix', '-C', '--filter', '--publish-branch', '--userconfig', '--globalconfig', '--config']),
  booleans: new Set(['--ignore-scripts', '--no-git-checks', '--git-checks', '--force', '-f', '--json', '--silent', '--provenance', '--no-provenance', '--recursive', '-r', '--workspaces', '--include-workspace-root', '--report-summary']),
};
const AWS: Options = {
  values: new Set(['--profile', '--region', '--output', '--endpoint-url', '--query', '--ca-bundle', '--color', '--cli-read-timeout', '--cli-connect-timeout', '--cli-binary-format', '--cli-input-json', '--cli-input-yaml', '--exclude', '--include', '--page-size', '--expected-bucket-owner', '--request-payer', '--instance-ids', '--snapshot-id', '--volume-id', '--instance-id', '--attribute', '--value']),
  booleans: new Set(['--recursive', '--delete', '--quiet', '--only-show-errors', '--no-progress', '--debug', '--no-verify-ssl', '--no-paginate', '--no-cli-pager', '--no-sign-request', '--force', '--no-force', '--skip-os-shutdown', '--no-skip-os-shutdown', '--hibernate', '--no-hibernate']),
};
const KUBE_VERBS = new Set(['delete', 'replace', 'patch', 'scale', 'apply', 'create']);
const HELM_VERBS = new Set(['upgrade', 'install', 'uninstall', 'delete', 'del', 'un', 'rollback']);
const S3_VERBS = new Set(['rm', 'mv', 'sync', 'cp']);
// Only operations whose API documents DryRun. Other operations keep their existing risks.
const EC2_VERBS = new Set(['terminate-instances', 'stop-instances', 'delete-snapshot', 'delete-volume', 'modify-instance-attribute']);
const CONFIG_DRY_RUN = /^(?:npm|pnpm)_config_dry_run$/i;

/** True only for a supported, statically established non-persisting operation. Linear in word bytes. */
export function isNonMutatingDryRun(seg: NormalisedSegment): boolean {
  const p = seg.program;
  const options = p === 'kubectl' ? KUBE : p === 'helm' ? HELM : p === 'npm' || p === 'pnpm' ? PUBLISH : p === 'aws' ? AWS : null;
  if (!options || seg.runtimeArgs || seg.words.some(w => w.glob || w.expansions.length > 0)) return false;
  // The normaliser deliberately retains env names, not secret-bearing values. Do not guess their effective value.
  if ((p === 'npm' || p === 'pnpm') && seg.envPrefixNames.some(n => CONFIG_DRY_RUN.test(n))) return false;

  let verb = '', service = '', active = false, dry = false;
  const words = seg.words;
  for (let i = 1; i < words.length; i++) {
    const word = words[i]!, arg = word.value;
    if (arg === '--') break;
    if (!arg.startsWith('-')) {
      if (!verb) {
        if (p === 'aws' && !service) { service = arg; continue; }
        verb = arg;
        active = p === 'kubectl' ? KUBE_VERBS.has(verb) : p === 'helm' ? HELM_VERBS.has(verb) : p === 'aws'
          ? service === 's3' ? S3_VERBS.has(verb) : service === 'ec2' && EC2_VERBS.has(verb)
          : verb === 'publish';
        if (!active) return false;
      }
      continue;
    }

    const eq = arg.indexOf('=');
    const name = eq < 0 ? arg : arg.slice(0, eq);
    const value = eq < 0 ? undefined : arg.slice(eq + 1);
    if (name === '--dry-run' || name === '--no-dry-run' || name === '--dryrun') {
      // These are operation options, not inherited options of another subcommand. Quoted data is never evidence.
      if (!active || word.quoted) return false;
      if (p === 'kubectl' || p === 'helm') {
        if (name !== '--dry-run') return false;
        dry = value === undefined || value === 'client' || value === 'server';
      } else if (p === 'npm' || p === 'pnpm') {
        if (name === '--dryrun') return false;
        // nopt also consumes an adjacent true/false; quoted false can disable the flag too.
        let bool = value;
        if (bool === undefined && (words[i + 1]?.value === 'true' || words[i + 1]?.value === 'false')) bool = words[++i]!.value;
        if (bool !== undefined && bool !== 'true' && bool !== 'false') return false;
        dry = name === '--dry-run' ? bool !== 'false' : bool === 'false';
      } else if (service === 's3') {
        if (name !== '--dryrun' || value !== undefined) return false;
        dry = true;
      } else {
        if (name === '--dryrun' || value !== undefined) return false;
        dry = name === '--dry-run';
      }
      continue;
    }
    if (options.values.has(name)) {
      if (value === undefined) {
        // Review (reviewer 1): the tool may read a dash word as the next option rather than this option's value: a pflag
        // flag with NoOptDefVal (kubectl --validate, --cascade), a nopt String option (npm --tag), or a flag that is a
        // boolean in another tool (pnpm -w). Eating `--dry-run=none` or `--no-dry-run` as a value would credit a real
        // mutation, so a value option followed by a dash word (other than `-`, stdin) never earns credit.
        const next = words[++i];
        if (!next || next.value === '--' || (next.value.startsWith('-') && next.value !== '-')) return false;
      }
      continue;
    }
    if (options.booleans.has(name)) continue;
    // Attached short value (`-nprod`, `-fmanifest.yaml`), not an option contained in that value.
    if (!arg.startsWith('--') && arg.length > 2 && options.values.has(arg.slice(0, 2))) continue;
    return false;
  }
  return active && dry;
}
