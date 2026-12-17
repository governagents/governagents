/**
 * The SQL and HTTP sub-classifiers together, for
 * `classifyCommand` and the classify step: every risk id they raise
 * over a normalised command, and the contract's `command.http`.
 *
 * Pure: imports only this directory.
 */
import type { ClassifierHttp } from '../contract';
import type { RiskId } from './catalog';
import { classifyHttpCommand, type HttpCommandClassification } from './http';
import type { NormalisedCommand } from './normalise';
import { classifyDatabaseCommand, type DbCommandClassification } from './sql';

export interface SubclassifierResult {
  /** Every id the SQL and HTTP sub-classifiers raised, unique and sorted. Tiers are 2.2's `tierFor`. */
  riskIds: RiskId[];
  /** For `ClassifierOutput.command.http`. */
  http: ClassifierHttp;
  database: DbCommandClassification;
  web: HttpCommandClassification;
}

export function classifySubcommands(n: NormalisedCommand, opts: { safeEnvNames?: readonly string[] } = {}): SubclassifierResult {
  const database = classifyDatabaseCommand(n);
  const web = classifyHttpCommand(n, opts);
  return { riskIds: [...new Set<RiskId>([...database.riskIds, ...web.riskIds])].sort(), http: web.http, database, web };
}
