// Phase 8 A8 (security finding D-03): Unicode direction controls make text display differently
// from what it is, e.g. "invoice<U+202E>fdp.exe" shows as "invoiceexe.pdf" (right-to-left override).
//
// BIDI_CONTROL: the embeddings/overrides U+202A-202E, isolates U+2066-2069, marks U+200E/200F and
// the Arabic letter mark U+061C. Their presence in a subject or file name is a detection signal.
// stripBidi also drops zero-width space U+200B, word joiner U+2060 and BOM U+FEFF (invisible padding).
// ZWNJ/ZWJ (U+200C/200D) are kept: real scripts and emoji sequences need them.
const BIDI_CONTROL = /[\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/;
const STRIP = /[\u061C\u200B\u200E\u200F\u202A-\u202E\u2060\u2066-\u2069\uFEFF]/g;

/** True if the string contains a bidi control character. Non-strings are false. */
export function hasBidiControl(value) {
  return typeof value === 'string' && BIDI_CONTROL.test(value);
}

/** Remove bidi controls and invisible padding. Non-strings are returned unchanged. */
export function stripBidi(value) {
  return typeof value === 'string' ? value.replace(STRIP, '') : value;
}
