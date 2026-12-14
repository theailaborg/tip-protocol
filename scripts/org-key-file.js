/**
 * @file scripts/org-key-file.js
 * @description The organization key file register-org.js writes: the VP app's
 * envelope, locked with a 12-word recovery phrase (tip-key-export-v3).
 *
 * Older files were locked with the date of incorporation (or the founding date
 * of a Lab-issued organization) and also carried that date in the clear as
 * `incorporated`, so every file held its own unlock date. The date still feeds
 * the dedup proof and the Lab ledger, but it never goes into this file, and a
 * guard refuses to build a file that names it.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const { KEY_FILE_EXPORT, ORG_ID_BASIS } = require("../shared/constants");
const { datePassword, encryptPrivateKey, checkPhrase } = require("../shared/key-file");

const WARNING = "Locked with a 12-word recovery phrase. Anyone with this file and the phrase can sign as this organization. There is no way to open it without the phrase.";

// Field names that would carry a date of incorporation or founding.
const DATE_FIELD = /^(incorporated|incorporation_date|date_of_incorporation|founded|founded_on|founding_date|dob)$/i;

// Every common spelling of the date a reader could type into an unlock prompt.
function dateForms(isoDate) {
  const [y, m, d] = String(isoDate).split("-");
  return [`${y}-${m}-${d}`, `${m}/${d}/${y}`, `${m}-${d}-${y}`, `${d}/${m}/${y}`, `${d}-${m}-${y}`, datePassword(isoDate)];
}

/**
 * Throw if the key file names the date of incorporation or founding: a
 * date-named field, a field whose value is the date in one of the spellings
 * above, or a warning that mentions the date or tells the reader a date unlocks
 * the file. Values other than `warning` are compared exactly, not searched as
 * substrings: key hex, ciphertext and an ISO `exportedAt` written on the same
 * day can hold those digits by chance, and a false alarm here would fire after
 * the identity is already registered.
 */
function assertNoUnlockDate(keyFile, isoDate) {
  const forms = dateForms(isoDate);
  for (const [k, v] of Object.entries(keyFile)) {
    if (DATE_FIELD.test(k)) throw new Error(`org key file has a "${k}" field; it must not carry the date`);
    if (typeof v === "string" && forms.includes(v.trim())) {
      throw new Error(`org key file field "${k}" holds the date of incorporation or founding`);
    }
  }
  const warning = String(keyFile.warning || "");
  if (forms.some((f) => warning.includes(f)) || /incorporat|founding|founded|date/i.test(warning)) {
    throw new Error("org key file warning names a date");
  }
}

/**
 * Build the key file. `phrase` is the 12-word recovery phrase that locks it;
 * `incorporated` is used only by the guard and never written.
 *
 * @returns {{ keyFile: object, keyFileText: string }}
 */
function buildOrgKeyFile({
  tipId, keypair, phrase, incorporated, vpId, orgName, region, scheme, regNumber,
  labIssued = false, vpUrl = null, dedupHash, registeredAt, registeredOn, exportedAt,
}) {
  const checked = checkPhrase(phrase);
  if (!checked.ok || checked.phrase !== phrase) throw new Error("buildOrgKeyFile: a canonical 12-word recovery phrase is required");
  const keyFile = {
    version: KEY_FILE_EXPORT.PHRASE_VERSION,
    lock: KEY_FILE_EXPORT.PHRASE_LOCK,
    tipId,
    publicKey: keypair.publicKey,
    encrypted: encryptPrivateKey(keypair.privateKey, phrase),
    algorithm: KEY_FILE_EXPORT.ALGORITHM,
    sigAlgorithm: KEY_FILE_EXPORT.SIG_ALGORITHM,
    tip_id_type: "organization",
    vp_id: vpId,
    display_name: orgName,
    region,
    // Recorded so the dedup inputs stay auditable: they cannot be recovered
    // from the hash, and re-deriving them wrongly would mint a second identity.
    // The canonical value is what was hashed; the as-provided form is kept so a
    // later audit can read it back against the certificate it was copied from.
    // The date of incorporation or founding is left out on purpose. It unlocked
    // older files, and it is on the public register.
    registration_number: scheme.normalized,
    registration_number_as_provided: labIssued ? scheme.display : regNumber,
    registration_scheme: scheme.name,
    ...(labIssued ? { org_id_basis: ORG_ID_BASIS.LAB_ISSUED, lab_org_id: scheme.display, vp_ledger: vpUrl } : {}),
    dedup_hash: dedupHash,
    registered_at: registeredAt,
    registered_on: registeredOn,
    exportedAt,
    warning: WARNING,
  };
  assertNoUnlockDate(keyFile, incorporated);
  return { keyFile, keyFileText: JSON.stringify(keyFile, null, 2) };
}

module.exports = { buildOrgKeyFile, assertNoUnlockDate, dateForms, WARNING };
