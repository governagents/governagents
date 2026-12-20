/**
 * Text from outside, made safe to show a person: control characters, text-direction marks and other characters that
 * print nothing are written out as `\u{...}`, so nothing in it is hidden. Line breaks and ordinary text stay as they are.
 * Pure; no imports, so the console uses it too.
 */
export function visibleText(text: string): string {
  return text.replace(/[\u0000-\u0009\u000b-\u001f\u007f-\u009f\u00ad\u180e\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufe00-\ufe0f\ufeff\ufff9-\ufffb]|[\u{e0000}-\u{e01ef}]/gu, (c) => `\\u{${c.codePointAt(0)!.toString(16)}}`);
}
