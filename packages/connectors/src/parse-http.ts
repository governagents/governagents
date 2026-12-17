import { classifyHttpMethod } from '@governagents/policy';
export * from './parse';
export function classifyHttp(method: string): string {
  return classifyHttpMethod(method).actionClass;
}
