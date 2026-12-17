/**
 * Built-in shell aliases.
 *
 * Coding agents run commands in a shell that loads the developer's aliases
 * (Claude Code snapshots them), so `gpf!` can mean `git push --force`. The
 * hook sends the developer's own aliases in `NormaliseContext.shellAliases`
 * when it can read them; they win over this table. This table covers the
 * common ones when it cannot: the names follow the widely installed
 * oh-my-zsh `git`, `kubectl` and `terraform` plugins, written out here as
 * plain expansions. An alias that the developer does not actually have only
 * makes the normaliser see a command that would fail with "command not
 * found", which over-reports rather than hides.
 *
 * Git aliases (`[alias]` in git config) are separate: the hook passes them in
 * `NormaliseContext.gitAliases`, and `git -c alias.x=…` defines one inline.
 *
 * Pure data: this module imports nothing.
 */
export const BUILTIN_SHELL_ALIASES: Readonly<Record<string, string>> = {
  g: 'git',
  ga: 'git add',
  gaa: 'git add --all',
  gb: 'git branch',
  gbd: 'git branch --delete',
  gbD: 'git branch --delete --force',
  gc: 'git commit --verbose',
  'gc!': 'git commit --verbose --amend',
  'gcan!': 'git commit --verbose --all --no-edit --amend',
  gcmsg: 'git commit --message',
  gco: 'git checkout',
  gcb: 'git checkout -b',
  gclean: 'git clean --interactive -d',
  gd: 'git diff',
  gl: 'git pull',
  gm: 'git merge',
  gp: 'git push',
  gpd: 'git push --dry-run',
  gpf: 'git push --force-with-lease --force-if-includes',
  'gpf!': 'git push --force',
  gpsup: 'git push --set-upstream origin $(git_current_branch)',
  ggpush: 'git push origin "$(git_current_branch)"',
  gpu: 'git push upstream',
  gpv: 'git push --verbose',
  gpoat: 'git push origin --all && git push origin --tags',
  gpristine: 'git reset --hard && git clean --force -dfx',
  grb: 'git rebase',
  grbi: 'git rebase --interactive',
  grh: 'git reset',
  grhh: 'git reset --hard',
  grhs: 'git reset --soft',
  groh: 'git reset origin/$(git_current_branch) --hard',
  grs: 'git restore',
  gst: 'git status',
  gstc: 'git stash clear',
  gstd: 'git stash drop',
  gwipe: 'git reset --hard && git clean --force -df',
  k: 'kubectl',
  kaf: 'kubectl apply -f',
  kdel: 'kubectl delete',
  kdelp: 'kubectl delete pods',
  kdelf: 'kubectl delete -f',
  keti: 'kubectl exec -t -i',
  tf: 'terraform',
  tfa: 'terraform apply',
  'tfa!': 'terraform apply -auto-approve',
  tfd: 'terraform destroy',
  'tfd!': 'terraform destroy -auto-approve',
  tfi: 'terraform init',
  tfp: 'terraform plan',
  d: 'docker',
  dc: 'docker compose',
  l: 'ls -CF',
  la: 'ls -A',
  ll: 'ls -alF',
};
