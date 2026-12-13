// Decision M8-3 (2026-12-12): the ONE place the UI states where the results come from.
// This exact sentence is the only text allowed past the E8/E9 phrase check
// (banned-phrases.json "allowed_once"); the check fails if it appears anywhere else
// in src/ or is missing. Change it only together with that file.
export const PROVENANCE =
  "Results on this site come from a local emulated AWS environment (Moto); runs on real AWS are pending.";
// The README section that says the same, in more detail (decision M8-4).
export const DETAILS_URL = "https://github.com/diyaaaaaaaaaaaaaa/Aegis#where-the-results-come-from";
