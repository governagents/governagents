/**
 * Why a Win32 call failed, read so the reason is not lost.
 *
 * `GetLastError` is a call of its own over `bun:ffi`. The runtime may call Windows on the same thread between the
 * failing call and that one, which can leave 0 ("no error") in place of the reason. A missing file then looks like an
 * unexplained failure instead of a missing file.
 *
 * So a call that failed and gave no reason is made again. Use this only for calls that change nothing when they fail
 * (opening, creating, moving or deleting a file, taking a lock, reading a credential), never for a started overlapped
 * operation: that one is still running, and a second call would start another.
 */

/** How many times a call that failed without a reason is made in all. The last answer is returned as it is. */
export const LOST_ERROR_TRIES = 5;

export interface Win32Outcome<T> {
  result: T;
  /** The `GetLastError` code; 0 when the call succeeded, or when it never gave a reason. */
  code: number;
}

/** Make `call`, and when it failed read `lastError`, calling again while the reason is lost. */
export function withLastError<T>(call: () => T, succeeded: (result: T) => boolean, lastError: () => number): Win32Outcome<T> {
  for (let tries = 1; ; tries += 1) {
    const result = call();
    if (succeeded(result)) return { result, code: 0 };
    const code = lastError();
    if (code !== 0 || tries >= LOST_ERROR_TRIES) return { result, code };
  }
}
