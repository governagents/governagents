import { createCedar } from './cedar-core';
import type { CedarEngine } from './cedar-engine';

export async function loadCedarWeb(wasmUrl: string): Promise<CedarEngine> {
  const web = await import('@cedar-policy/cedar-wasm/web');
  await web.default({ module_or_path: wasmUrl });
  return createCedar(web);
}
