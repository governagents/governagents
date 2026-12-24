/**
 * Windows security descriptors as SDDL, and the two trust rules applies to them ("Machine config"
 * and "State files keep the 0600 rule").
 *
 * The `bun:ffi` layer (`./win32-ffi.ts`) reads a file's owner and DACL from a
 * handle opened without following a reparse point and converts them with
 * `ConvertSecurityDescriptorToStringSecurityDescriptorW` (SDDL revision 1,
 * OWNER and DACL). Everything else is here, in pure TypeScript, so the rules
 * run on any host against fake descriptors. The SDDL grammar, the SID
 * strings and the access-right strings are Microsoft's
 * (learn.microsoft.com/windows/win32/secauthz/security-descriptor-string-format,
 * .../ace-strings, .../sid-strings, read 2026-10-20). Anything this parser
 * does not understand makes the descriptor unreadable, and an unreadable
 * descriptor is never trusted.
 *
 *   - `adminOnlyProblem` is the `isAdminOnly`: an allowlist, not a list of
 *     groups to refuse. The owner is SYSTEM, `BUILTIN\Administrators` or
 *     `NT SERVICE\TrustedInstaller`, and every ACE that grants a write-type
 *     right belongs to one of those three. For `<ProgramData>\GovernAgents` the
 *     DACL must also be protected (inheritance off).
 *   - `privateProblem` is the read side of the 0600 rule: the owner is the
 *     current user (or SYSTEM, or Administrators for a file an elevated
 *     process created), and no other principal is granted a write-type right
 *     (for a secret, any right at all).
 *   - `privateDaclSddl` is the 0600 rule itself: a protected DACL granting
 *     full control to the current user's SID and SYSTEM only.
 *
 * Pure: no I/O.
 */

// ---------------------------------------------------------------------------
// SIDs
// ---------------------------------------------------------------------------

export const SID = Object.freeze({
  SYSTEM: 'S-1-5-18',
  ADMINISTRATORS: 'S-1-5-32-544',
  /** `NT SERVICE\TrustedInstaller`: the service SID of the TrustedInstaller service. SDDL has no alias for it. */
  TRUSTED_INSTALLER: 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464',
  USERS: 'S-1-5-32-545',
  EVERYONE: 'S-1-1-0',
  AUTHENTICATED_USERS: 'S-1-5-11',
  INTERACTIVE: 'S-1-5-4',
  CREATOR_OWNER: 'S-1-3-0',
  OWNER_RIGHTS: 'S-1-3-4',
});

/**
 * The SDDL SID aliases whose SID does not depend on the machine or the domain
 * (learn.microsoft.com/windows/win32/secauthz/sid-strings). The domain-relative
 * aliases (`LA`, `LG`, `DA`, `DU`, …) are kept as `alias:<XX>`, which no
 * allowlist names, so they are never trusted.
 */
const SID_ALIASES: Readonly<Record<string, string>> = Object.freeze({
  AA: 'S-1-5-32-579', AC: 'S-1-15-2-1', AN: 'S-1-5-7', AO: 'S-1-5-32-548', AU: SID.AUTHENTICATED_USERS,
  BA: SID.ADMINISTRATORS, BG: 'S-1-5-32-546', BO: 'S-1-5-32-551', BU: SID.USERS, CD: 'S-1-5-32-574',
  CG: 'S-1-3-1', CO: SID.CREATOR_OWNER, CY: 'S-1-5-32-569', ED: 'S-1-5-9', ER: 'S-1-5-32-573', ES: 'S-1-5-32-576',
  HA: 'S-1-5-32-578', HI: 'S-1-16-12288', IS: 'S-1-5-32-568', IU: SID.INTERACTIVE, LS: 'S-1-5-19', LU: 'S-1-5-32-559',
  LW: 'S-1-16-4096', ME: 'S-1-16-8192', MP: 'S-1-16-8448', MS: 'S-1-5-32-577', MU: 'S-1-5-32-558', NO: 'S-1-5-32-556',
  NS: 'S-1-5-20', NU: 'S-1-5-2', OW: SID.OWNER_RIGHTS, PO: 'S-1-5-32-550', PS: 'S-1-5-10', PU: 'S-1-5-32-547',
  RA: 'S-1-5-32-575', RC: 'S-1-5-12', RD: 'S-1-5-32-555', RE: 'S-1-5-32-552', RM: 'S-1-5-32-580', RU: 'S-1-5-32-554',
  SI: 'S-1-16-16384', SO: 'S-1-5-32-549', SU: 'S-1-5-6', SY: SID.SYSTEM, WD: SID.EVERYONE, WR: 'S-1-5-33',
});

const NAMES: Readonly<Record<string, string>> = Object.freeze({
  [SID.SYSTEM]: 'SYSTEM', [SID.ADMINISTRATORS]: 'BUILTIN\\Administrators', [SID.TRUSTED_INSTALLER]: 'NT SERVICE\\TrustedInstaller',
  [SID.USERS]: 'BUILTIN\\Users', [SID.EVERYONE]: 'Everyone', [SID.AUTHENTICATED_USERS]: 'Authenticated Users',
  [SID.INTERACTIVE]: 'INTERACTIVE', [SID.CREATOR_OWNER]: 'CREATOR OWNER', [SID.OWNER_RIGHTS]: 'OWNER RIGHTS',
});

/** A readable name for a SID in a reason (well-known ones by name; any other as its SID string). */
export function principalName(sid: string): string {
  return NAMES[sid] ?? sid;
}

const SID_RE = /^S-1-\d+(?:-\d+)+$/;

function resolveSid(token: string): string | null {
  if (SID_RE.test(token)) return token;
  if (/^[A-Z]{2}$/.test(token)) return SID_ALIASES[token] ?? `alias:${token}`;
  return null;
}

// ---------------------------------------------------------------------------
// Access rights
// ---------------------------------------------------------------------------

export const RIGHT = Object.freeze({
  FILE_READ_DATA: 0x1,
  FILE_WRITE_DATA: 0x2,
  FILE_APPEND_DATA: 0x4,
  FILE_READ_EA: 0x8,
  FILE_WRITE_EA: 0x10,
  FILE_EXECUTE: 0x20,
  FILE_DELETE_CHILD: 0x40,
  FILE_READ_ATTRIBUTES: 0x80,
  FILE_WRITE_ATTRIBUTES: 0x100,
  DELETE: 0x10000,
  READ_CONTROL: 0x20000,
  WRITE_DAC: 0x40000,
  WRITE_OWNER: 0x80000,
  SYNCHRONIZE: 0x100000,
  GENERIC_ALL: 0x10000000,
  GENERIC_EXECUTE: 0x20000000,
  GENERIC_WRITE: 0x40000000,
  GENERIC_READ: 0x80000000,
});

/**
 * The write-type rights: write or append data, write attributes or
 * extended attributes, `DELETE`, `WRITE_DAC`, `WRITE_OWNER`, `GENERIC_WRITE`,
 * `GENERIC_ALL`, and `FILE_DELETE_CHILD` (which matters on a folder; counted
 * on a file too, which is stricter).
 */
export const WRITE_RIGHTS =
  RIGHT.FILE_WRITE_DATA | RIGHT.FILE_APPEND_DATA | RIGHT.FILE_WRITE_EA | RIGHT.FILE_WRITE_ATTRIBUTES | RIGHT.FILE_DELETE_CHILD |
  RIGHT.DELETE | RIGHT.WRITE_DAC | RIGHT.WRITE_OWNER | RIGHT.GENERIC_WRITE | RIGHT.GENERIC_ALL;

/** The SDDL access-right strings (ace-strings, "rights"). The mandatory-label ones (NR, NW, NX) belong in a SACL only. */
const RIGHT_CODES: Readonly<Record<string, number>> = Object.freeze({
  GA: RIGHT.GENERIC_ALL, GR: RIGHT.GENERIC_READ, GW: RIGHT.GENERIC_WRITE, GX: RIGHT.GENERIC_EXECUTE,
  RC: RIGHT.READ_CONTROL, SD: RIGHT.DELETE, WD: RIGHT.WRITE_DAC, WO: RIGHT.WRITE_OWNER,
  RP: 0x10, WP: 0x20, CC: 0x1, DC: 0x2, LC: 0x4, SW: 0x8, LO: 0x80, DT: 0x40, CR: 0x100,
  FA: 0x1f01ff, FR: 0x120089, FW: 0x120116, FX: 0x1200a0,
  KA: 0xf003f, KR: 0x20019, KX: 0x20019, KW: 0x20006,
});

function parseRights(s: string): number | null {
  if (/^0[xX][0-9a-fA-F]{1,8}$/.test(s)) return Number.parseInt(s.slice(2), 16) >>> 0;
  if (/^\d{1,10}$/.test(s)) { const n = Number(s); return n <= 0xffffffff ? n >>> 0 : null; }
  if (s === '' || s.length % 2 !== 0) return s === '' ? 0 : null;
  let mask = 0;
  for (let i = 0; i < s.length; i += 2) {
    const code = RIGHT_CODES[s.slice(i, i + 2)];
    if (code === undefined) return null;
    mask = (mask | code) >>> 0;
  }
  return mask;
}

// ---------------------------------------------------------------------------
// Descriptors
// ---------------------------------------------------------------------------

const ACE_FLAGS = new Set(['CI', 'OI', 'NP', 'IO', 'ID', 'SA', 'FA', 'TP', 'CR']);
/** ACE types that deny; every other type in a DACL is read as one that may grant, so an unknown type is never ignored. */
const DENY_TYPES = new Set(['D', 'OD', 'XD']);

export interface Ace {
  /** `A` (allowed), `D` (denied), `OA`, `XA`, …: the SDDL ace_type. */
  type: string;
  flags: string[];
  mask: number;
  /** The trustee as a SID string (`alias:XX` for a domain-relative alias). */
  sid: string;
}

export interface Dacl {
  protected: boolean;
  autoInherited: boolean;
  aces: Ace[];
}

export interface SecurityDescriptor {
  /** The owner SID; null when the string carries no owner. */
  owner: string | null;
  /** Null: no DACL at all (`D:NO_ACCESS_CONTROL` or none in the string), which grants everyone full access. */
  dacl: Dacl | null;
}

/** Split `(…)(…)` into the ACE bodies, balancing nested parentheses and quotes (conditional ACEs carry both). Null when unbalanced. */
function splitAces(s: string): string[] | null {
  const out: string[] = [];
  let i = 0;
  while (i < s.length) {
    if (s[i] !== '(') return null;
    let depth = 0;
    let quote = false;
    let j = i;
    for (; j < s.length; j += 1) {
      const c = s[j];
      if (quote) { if (c === '"') quote = false; continue; }
      if (c === '"') quote = true;
      else if (c === '(') depth += 1;
      else if (c === ')') { depth -= 1; if (depth === 0) break; }
    }
    if (depth !== 0) return null;
    out.push(s.slice(i + 1, j));
    i = j + 1;
  }
  return out;
}

function parseAce(body: string): Ace | null {
  const parts = body.split(';');
  if (parts.length < 6) return null;
  const [type, flagStr, rightsStr, , , trustee] = parts as [string, string, string, string, string, string];
  if (!/^[A-Z]{1,2}$/.test(type)) return null;
  if (flagStr.length % 2 !== 0) return null;
  const flags: string[] = [];
  for (let i = 0; i < flagStr.length; i += 2) {
    const f = flagStr.slice(i, i + 2);
    if (!ACE_FLAGS.has(f)) return null;
    flags.push(f);
  }
  const mask = parseRights(rightsStr);
  const sid = resolveSid(trustee);
  if (mask === null || sid === null) return null;
  return { type, flags, mask, sid };
}

/**
 * Parse an SDDL string with an owner and a DACL (`O:…G:…D:…S:…`, every part optional). Null for
 * anything it does not understand: an unknown SID form, right, flag or a malformed ACE.
 */
export function parseSddl(sddl: string): SecurityDescriptor | null {
  const s = sddl.trim();
  const at: Array<[string, number]> = [];
  // Section markers (`O:`, `G:`, `D:`, `S:`) sit outside parentheses; a colon appears nowhere else at that level.
  let depth = 0;
  let quote = false;
  for (let i = 0; i < s.length; i += 1) {
    const c = s[i];
    if (quote) { if (c === '"') quote = false; continue; }
    if (c === '"') quote = true;
    else if (c === '(') depth += 1;
    else if (c === ')') { depth -= 1; if (depth < 0) return null; }
    else if (depth === 0 && s[i + 1] === ':') {
      if (c !== 'O' && c !== 'G' && c !== 'D' && c !== 'S') return null;
      at.push([c, i]);
    } else if (depth === 0 && c === ':') {
      if (i === 0 || at.length === 0 || at[at.length - 1]![1] !== i - 1) return null;
    }
  }
  if (depth !== 0 || quote) return null;
  if (s !== '' && (at.length === 0 || at[0]![1] !== 0)) return null;
  const sections: Record<string, string> = {};
  for (let k = 0; k < at.length; k += 1) {
    const [name, start] = at[k]!;
    const end = k + 1 < at.length ? at[k + 1]![1] : s.length;
    if (name in sections) return null;
    sections[name] = s.slice(start + 2, end);
  }
  let owner: string | null = null;
  if (sections.O !== undefined) {
    owner = resolveSid(sections.O);
    if (owner === null) return null;
  }
  if (sections.G !== undefined && resolveSid(sections.G) === null) return null;
  let dacl: Dacl | null = null;
  if (sections.D !== undefined) {
    const m = /^([A-Z_]*)(.*)$/.exec(sections.D)!;
    const flagText = m[1]!;
    if (flagText.includes('NO_ACCESS_CONTROL')) {
      dacl = null;
    } else {
      const known = flagText.replace(/AI|AR|P/g, '');
      if (known !== '') return null;
      const bodies = splitAces(m[2]!);
      if (!bodies) return null;
      const aces: Ace[] = [];
      for (const b of bodies) {
        const ace = parseAce(b);
        if (!ace) return null;
        aces.push(ace);
      }
      dacl = { protected: flagText.includes('P'), autoInherited: flagText.includes('AI'), aces };
    }
  }
  return { owner, dacl };
}

/** Whether an ACE may grant (every type but the deny ones). */
export const grants = (ace: Ace) => !DENY_TYPES.has(ace.type);

// ---------------------------------------------------------------------------
// The rules
// ---------------------------------------------------------------------------

const ADMIN_PRINCIPALS: ReadonlySet<string> = new Set([SID.SYSTEM, SID.ADMINISTRATORS, SID.TRUSTED_INSTALLER]);

/**
 * Why `sd` is not admin-only, or null (`isAdminOnly`). `requireProtected` for `<ProgramData>\GovernAgents`,
 * whose DACL must not inherit from `ProgramData` (where users can create folders and children inherit
 * write-data rights).
 */
export function adminOnlyProblem(sd: SecurityDescriptor | null, where: string, opts: { requireProtected?: boolean } = {}): string | null {
  if (!sd) return `${where}: its security descriptor could not be read`;
  if (!sd.owner || !ADMIN_PRINCIPALS.has(sd.owner)) return `${where} is owned by ${sd.owner ? principalName(sd.owner) : 'nobody'}, not SYSTEM, Administrators or TrustedInstaller`;
  if (!sd.dacl) return `${where} has no DACL, so everyone can change it`;
  for (const ace of sd.dacl.aces) {
    if (!grants(ace) || (ace.mask & WRITE_RIGHTS) === 0) continue;
    if (!ADMIN_PRINCIPALS.has(ace.sid)) return `${where} grants a write right to ${principalName(ace.sid)}${ace.flags.includes('ID') ? ' (inherited)' : ''}`;
  }
  if (opts.requireProtected && !sd.dacl.protected) return `${where} inherits its permissions (its DACL is not protected)`;
  return null;
}

/**
 * Why `sd` is not private to the current user `userSid`, or null (the read side of the 0600 rule). The owner is
 * the user, SYSTEM or Administrators (an elevated process's default owner); no other principal is granted a
 * write-type right, or, for a `secret` (a key), any right.
 */
export function privateProblem(sd: SecurityDescriptor | null, userSid: string, where: string, opts: { secret?: boolean } = {}): string | null {
  if (!sd) return `${where}: its security descriptor could not be read`;
  const ours = (sid: string) => sid === userSid || sid === SID.SYSTEM || sid === SID.ADMINISTRATORS;
  if (!sd.owner || !ours(sd.owner)) return `${where} is owned by ${sd.owner ? principalName(sd.owner) : 'nobody'}, not by the account the hook runs as`;
  if (!sd.dacl) return `${where} has no DACL, so everyone can change it`;
  const mask = opts.secret ? 0xffffffff : WRITE_RIGHTS;
  for (const ace of sd.dacl.aces) {
    if (!grants(ace) || (ace.mask & mask) === 0 || ours(ace.sid)) continue;
    return `${where} ${opts.secret ? 'can be read' : 'can be changed'} by ${principalName(ace.sid)}`;
  }
  return null;
}

/** Whether `sd` is already the protected user-and-SYSTEM DACL the 0600 rule sets (so nothing needs re-securing). */
export function isPrivateDacl(sd: SecurityDescriptor | null, userSid: string): boolean {
  if (!sd?.dacl || !sd.dacl.protected) return false;
  return sd.dacl.aces.every((a) => !grants(a) || a.sid === userSid || a.sid === SID.SYSTEM);
}

/**
 * The 0600 rule on Windows: a protected DACL (inheritance off) granting full control to the current user's SID
 * and SYSTEM only. A folder's ACEs are inherited by the files and folders created in it (`OICI`), so every file
 * created inside starts restricted.
 */
export function privateDaclSddl(userSid: string, opts: { dir: boolean }): string {
  if (!SID_RE.test(userSid)) throw new Error(`not a SID: ${JSON.stringify(userSid)}`);
  const inherit = opts.dir ? 'OICI' : '';
  return `D:P(A;${inherit};FA;;;${userSid})(A;${inherit};FA;;;SY)`;
}

/**
 * It passes `adminOnlyProblem`.
 */
export const ADMIN_ONLY_DIR_SDDL = 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)';

/**
 * The OS serializer can abbreviate the current local Administrator SID as LA, including
 * ACE trustees. Resolve only the owner's identical abbreviation, using the raw owner SID
 * returned by GetSecurityInfo on the same handle. Other domain-relative aliases stay
 * unknown and untrusted. This does not add any principal to either trust allowlist.
 *
 * The built-in Administrator account's elevated programs create files owned by
 * `BUILTIN\Administrators`, so there the owner says nothing about `LA`. `localAdminSid`
 * asks Windows which SID it stands for; it is called only when `LA` is left, and null
 * leaves it unknown and untrusted.
 */
export function canonicalizeOwnerAlias(sddl: string, ownerSid: string, localAdminSid: () => string | null = () => null): string {
  if (!/^S-\d+(?:-\d+)+$/i.test(ownerSid)) throw new Error('the OS owner SID is invalid');
  const withLocalAdmin = (text: string): string => {
    if (!/;LA\)/.test(text)) return text;
    const sid = localAdminSid();
    return sid && SID_RE.test(sid) ? text.replace(/;LA(?=\))/g, `;${sid}`) : text;
  };
  const owner = /^O:([^:]*?)(?=[GDS]:|$)/.exec(sddl)?.[1];
  if (!owner) throw new Error('the OS descriptor has no owner');
  if (!/^[A-Z]{2}$/.test(owner)) {
    if (owner.toUpperCase() !== ownerSid.toUpperCase()) throw new Error('the OS owner SID disagrees with its descriptor');
    return withLocalAdmin(sddl);
  }
  return withLocalAdmin(sddl.replace(new RegExp(`(O:|;)${owner}(?=[GDS]:|\\)|$)`, 'g'), `$1${ownerSid}`));
}
