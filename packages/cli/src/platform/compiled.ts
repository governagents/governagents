/**
 * Whether `import.meta.path` belongs to a compiled program. Bun keeps every module of one under a folder that is not on
 * the disk: `/$bunfs/` on macOS and Linux, `B:\~BUN\` on Windows (`Bun.main` there says `B:/~BUN/`, so both separators
 * are read). Pure; in the hook graph.
 */
export function isCompiledModulePath(modulePath: string): boolean {
  return modulePath.startsWith('/$bunfs/') || /^B:[\\/]~BUN[\\/]/.test(modulePath);
}
