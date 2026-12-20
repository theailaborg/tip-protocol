/**
 * @file tip-protocol/shared/org-id-schemes.js
 * @description Which identifier IS a company's identity, per jurisdiction.
 *
 * Lives beside gov-id.js so the accepted shapes and the canonical form that
 * gets hashed are read from one place. Patterns match the CANONICAL value, so
 * a partner may paste the number however their certificate prints it.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const crypto = require("crypto");
const { canonicalizeGovId, GOV_ID_MAX_CHARS } = require("./gov-id");
const { ISO_3166_ALPHA2, US_STATE_CODES, LAB_ORG_ID } = require("./constants");

// The dedup hash is Poseidon(reg_no, incorporation_date, country). The circuit
// cannot tell a company number from a tax number, so "one company = one
// identity" only holds if every registration for a country derives reg_no the
// same way. One Indian company legitimately holds a CIN, a PAN and several
// GSTINs: each would mint a separate, permanent, un-reconcilable identity.
//
// So: exactly one accepted identifier per jurisdiction, and reject anything
// that does not match its shape. A wrong value here cannot be detected later
// (the hash is one-way) and cannot be corrected (the entry is committed).
// India goes through resolveOrgId, which picks CIN, LLPIN or PAN from the PAN.
const ORG_ID_SCHEMES = Object.freeze({
  GB: [{ key: "company", name: "company number (Companies House)", re: /^[A-Z0-9]{8}$/,
         hint: "8 characters, keep leading zeros (e.g. 01234567). Not the VAT or UTR number" }],
  IN: [{ key: "company", name: "CIN", re: /^[A-Z0-9]{21}$/,
         hint: "21 characters (e.g. U74999MH2020PTC123456)" },
       { key: "llp", name: "LLPIN", re: /^[A-Z0-9]{7}$/,
         hint: "7 characters; LLPs are never issued a CIN" }],
  US: [{ key: "company", name: "EIN (federal)", re: /^\d{9}$/,
         hint: "9 digits, IRS-issued. NOT a state entity number: state numbers repeat across states" },
       { key: "state", name: "namespaced state number", re: /^US[A-Z]{2}[A-Z0-9]+$/,
         check: n => US_STATE_CODES.has(n.slice(2, 4)),
         hint: "only when no EIN exists, a real state code, e.g. US-DE-1234567" }],
  AU: [{ key: "company", name: "ACN", re: /^\d{9}$/, hint: "9 digits" }],
  FR: [{ key: "company", name: "SIREN", re: /^\d{9}$/, hint: "9 digits" }],
  JP: [{ key: "company", name: "Corporate Number", re: /^\d{13}$/, hint: "13 digits" }],
  DE: [{ key: "company", name: "court-qualified HRB/HRA", re: /^DEHR[AB]\d+[A-Z]{2,5}$/,
         hint: "HRB alone is only unique per local court, e.g. DE-HRB-12345-MUC" }],
});

// Returns the matching scheme, or throws with what the jurisdiction expects.
// An unlisted country stops the run rather than guessing: adding a row is a
// deliberate act (confirm whether that country has ONE national registry).
function resolveIdScheme(country, regNumber) {
  const schemes = ORG_ID_SCHEMES[country];
  if (!schemes) {
    throw new Error(
      `no registration-number scheme defined for ${country}.\n` +
      `    Add it to ORG_ID_SCHEMES after confirming that country's single national\n` +
      `    company registry. Do not substitute a tax or state identifier.`);
  }
  const normalized = canonicalizeGovId(regNumber);
  if (normalized.startsWith(LAB_ORG_ID.PREFIX)) {
    throw new Error(`"${regNumber}" is a Lab-issued org ID, not a registry number.`);
  }
  // encodeGovId truncates past this bound. Two companies sharing the first
  // GOV_ID_MAX_CHARS characters would then collapse into one permanent
  // identity, so refuse the value rather than silently shortening it.
  if (normalized.length > GOV_ID_MAX_CHARS) {
    throw new Error(
      `"${regNumber}" normalises to ${normalized.length} characters for ${country}, ` +
      `maximum ${GOV_ID_MAX_CHARS}.\n` +
      `    Longer values are truncated when hashed, which would merge two distinct\n` +
      `    companies into a single permanent identity.`);
  }
  const hit = schemes.find(s => s.re.test(normalized) && (!s.check || s.check(normalized)));
  if (!hit) {
    const opts = schemes.map(s => `      ${s.name}: ${s.hint}`).join("\n");
    throw new Error(
      `"${regNumber}" is not a valid registration number for ${country}.\n` +
      `    ${country} accepts:\n${opts}`);
  }
  const { check, ...scheme } = hit;
  return { ...scheme, normalized };
}

// Every Indian organization holds exactly one PAN for life; its 4th letter is
// the holder type. P (a person) and H (a Hindu undivided family) are not organizations.
const IN_PAN_RE = /^[A-Z]{3}([A-Z])[A-Z]\d{4}[A-Z]$/;
const IN_PAN_ORG_HOLDERS = Object.freeze({
  C: "company", F: "firm or LLP", A: "association of persons", T: "trust",
  B: "body of individuals", L: "local authority", J: "artificial juridical person", G: "government body",
});
// State code, PAN, entity number, Z, check character: one per state per PAN.
const IN_GSTIN_RE = /^\d{2}([A-Z]{5}\d{4}[A-Z])[A-Z0-9]Z[A-Z0-9]$/;

function _refuseGstin(value) {
  const m = IN_GSTIN_RE.exec(value);
  if (m) {
    throw new Error(
      `"${value}" is a GSTIN, a state tax registration (one per state, and it can be re-issued).\n` +
      `    Pass the PAN inside it instead: --pan ${m[1]}`);
  }
}

// India's identity number follows from the PAN: a company's is its CIN, every
// other organization's the PAN. A firm and an LLP share the 4th letter F, so both
// are kept under the PAN: one of them can never come back as the other. checkIds
// are the organization's other numbers, whose hashes must not already be registered either.
function _resolveIndia(regNumber, pan, partnershipFirm) {
  const panNorm = pan ? canonicalizeGovId(pan) : "";
  _refuseGstin(panNorm);
  if (regNumber) {
    const regNorm = canonicalizeGovId(regNumber);
    _refuseGstin(regNorm);
    if (IN_PAN_RE.test(regNorm)) throw new Error(`"${regNumber}" is a PAN: pass it as --pan, not --reg-number.`);
  }
  if (!panNorm) {
    throw new Error("IN needs the organization's PAN (--pan): every Indian organization holds exactly one, for life.");
  }
  const m = IN_PAN_RE.exec(panNorm);
  if (!m) throw new Error(`"${pan}" is not a PAN: 5 letters, 4 digits, 1 letter (e.g. ABCDE1234F).`);
  const holder = m[1];
  const kind = IN_PAN_ORG_HOLDERS[holder];
  if (!kind) {
    const who = { P: "belongs to a person", H: "belongs to a Hindu undivided family" }[holder];
    throw new Error(who
      ? `PAN ${panNorm} ${who}, not an organization.`
      : `PAN ${panNorm} has holder type ${holder}, which is not an organization type we accept (4th letter C, F, A, B, G, J, L or T). Check the PAN.`);
  }
  if (partnershipFirm && holder !== "F") {
    throw new Error(`--partnership-firm fits a firm's PAN (4th letter F); ${panNorm} is a ${kind}'s.`);
  }
  const reg = regNumber ? resolveIdScheme("IN", regNumber) : null;
  if (holder === "C") {
    if (!reg || reg.key !== "company") {
      throw new Error(`PAN ${panNorm} is a company's: pass its CIN (--reg-number) too. A company's identity is its CIN.`);
    }
    return { ...reg, checkIds: [panNorm] };
  }
  if (holder === "F") {
    if (reg && reg.key === "llp") {
      if (partnershipFirm) throw new Error("an LLPIN means an LLP: drop --partnership-firm.");
      return { key: "pan", name: "PAN (LLP)", normalized: panNorm, checkIds: [reg.normalized] };
    }
    if (reg) throw new Error(`PAN ${panNorm} is a firm's or an LLP's, which has no CIN.`);
    if (!partnershipFirm) {
      throw new Error(
        `PAN ${panNorm} is a firm's or an LLP's, and the PAN cannot tell them apart.\n` +
        `    An LLP passes its LLPIN (--reg-number). A partnership firm passes --partnership-firm\n` +
        `    after the GST portal shows its constitution as "Partnership".`);
    }
    return { key: "pan", name: "PAN (partnership firm)", normalized: panNorm, checkIds: [] };
  }
  if (reg) throw new Error(`PAN ${panNorm} is a ${kind}'s, which has no CIN or LLPIN: pass the PAN alone.`);
  return { key: "pan", name: `PAN (${kind})`, normalized: panNorm, checkIds: [] };
}

// The identity number for an organization, plus the other numbers it holds.
function resolveOrgId(country, { regNumber = null, pan = null, partnershipFirm = false } = {}) {
  if (country === "IN") return _resolveIndia(regNumber, pan, partnershipFirm);
  if (pan || partnershipFirm) throw new Error("--pan and --partnership-firm apply to India (IN) only.");
  return { ...resolveIdScheme(country, regNumber), checkIds: [] };
}

const LAB_SCHEME = Object.freeze({ key: "lab", name: "Lab-issued org ID" });
const LAB_RE = new RegExp(
  `^${LAB_ORG_ID.PREFIX}([A-Z]{2})([${LAB_ORG_ID.ALPHABET}]{${LAB_ORG_ID.RANDOM_CHARS}})(\\d{2})$`);

// Every character becomes exactly two digits (country letters 10..35, random
// characters their alphabet index), so MOD 97-10 catches every single
// substitution and adjacent transposition. IBAN's mixed widths miss about 1%.
function _labDigits(cc, random) {
  const two = n => String(n).padStart(2, "0");
  return [...cc].map(c => two(c.charCodeAt(0) - 55)).join("") +
    [...random].map(c => two(LAB_ORG_ID.ALPHABET.indexOf(c))).join("");
}

function _mod97(digits) {
  let rem = 0;
  for (const d of digits) rem = (rem * 10 + (d.charCodeAt(0) - 48)) % 97;
  return rem;
}

function _labRegion(region) {
  const cc = String(region || "").toUpperCase();
  if (!ISO_3166_ALPHA2.has(cc)) throw new Error(`"${region}" is not an ISO 3166-1 alpha-2 country code.`);
  return cc;
}

function generateLabOrgId(region) {
  const cc = _labRegion(region);
  let random = "";
  for (let i = 0; i < LAB_ORG_ID.RANDOM_CHARS; i++) {
    random += LAB_ORG_ID.ALPHABET[crypto.randomInt(LAB_ORG_ID.ALPHABET.length)];
  }
  const check = String(98 - _mod97(`${_labDigits(cc, random)}00`)).padStart(2, "0");
  return `${LAB_ORG_ID.PREFIX}-${cc}-${random}-${check}`;
}

// Strict: no Crockford look-alike folding, so a mistyped ID is refused, not reinterpreted.
function parseLabOrgId(value, region) {
  const cc = _labRegion(region);
  const normalized = canonicalizeGovId(value);
  const m = LAB_RE.exec(normalized);
  if (!m) {
    throw new Error(
      `"${value}" is not a Lab-issued org ID (expected ${LAB_ORG_ID.PREFIX}-<CC>-<${LAB_ORG_ID.RANDOM_CHARS} chars>-<2 digits>).`);
  }
  if (m[1] !== cc) throw new Error(`"${value}" was issued for ${m[1]}, not ${cc}.`);
  if (_mod97(`${_labDigits(m[1], m[2])}${m[3]}`) !== 1) {
    throw new Error(`"${value}" fails its check digits; it was mistyped.`);
  }
  return { ...LAB_SCHEME, normalized, display: `${LAB_ORG_ID.PREFIX}-${m[1]}-${m[2]}-${m[3]}` };
}

module.exports = { ORG_ID_SCHEMES, resolveIdScheme, resolveOrgId, generateLabOrgId, parseLabOrgId, LAB_SCHEME };
