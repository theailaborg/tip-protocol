/**
 * Consent example tests. They start one unmodified TIP node from this
 * repository (local_node.js) and go through its public HTTP API.
 *
 *   node --test examples/consent-provenance/test/consent.test.js
 *
 * License: TIPCL-1.0 (see LICENSE.txt at the repository root).
 */

"use strict";

const { test, before, after, describe } = require("node:test");
const assert = require("node:assert/strict");
const path = require("path");

const ROOT = path.resolve(__dirname, "..", "..", "..");
const tip = require(path.join(ROOT, "shared", "crypto"));
const consent = require("../consent");
const { contentHash, registerBody, retractBody, tipNode } = require("../tip_client");
const { startNode } = require("../local_node");

let local;
let node;
const people = {};
let counter = 0;

/** A fresh piece of text content, different on every call. */
function freshText(label) {
  counter += 1;
  return `consent example ${label} number ${counter} ${tip.randomHex(8)}`;
}

async function addPerson(name) {
  const tipId = `tip://id/US-${tip.shake256(`consent-test-${name}`).slice(0, 16)}`;
  people[name] = await local.addIdentity(tipId, tip.shake256(`consent-test-seed-${name}`).slice(0, 64));
  return people[name];
}

/** `who` registers `text` as an ordinary content record. Returns its CTID. */
async function register(who, text, originCode, extras = {}) {
  const reply = await node.register(registerBody({
    tipId: who.tip_id, privateKey: who.privateKey, content: text, originCode, extras,
  }));
  local.commit();
  return reply.ctid;
}

/** The subject puts a signed record on TIP by registering its id. Returns the anchor CTID. */
function anchor(who, record) {
  return register(who, consent.anchorText(record), "AG");
}

async function retract(who, ctid) {
  await node.retract(ctid, retractBody({ tipId: who.tip_id, privateKey: who.privateKey, ctid }));
  local.commit();
}

function consentFrom(subject, { text, publisher, making = "recorded", covers = ["face", "voice"], notAfter } = {}) {
  return consent.issueConsent({
    subject: subject.tip_id, privateKey: subject.privateKey,
    contentHash: contentHash(text), publisher: publisher.tip_id,
    covers, making, issuedAt: Date.now(), notAfter,
  });
}

/** Subject consents and anchors; publisher registers the content carrying it. */
async function publishWithConsent({ subject, publisher, originCode = "OH", making = "recorded", notAfter }) {
  const text = freshText("clip");
  const record = consentFrom(subject, { text, publisher, making, notAfter });
  const anchorCtid = await anchor(subject, record);
  const ctid = await register(publisher, text, originCode, consent.consentExtras([{ record, anchor: anchorCtid }]));
  return { text, record, anchorCtid, ctid };
}

before(async () => {
  local = await startNode();
  node = tipNode(local.url);
  for (const name of ["studio", "maya", "sam", "eve", "leaver"]) await addPerson(name);
});

after(async () => {
  await local.close();
});

describe("records", () => {
  test("a consent is signed by the subject and any edit breaks it", () => {
    const { maya, studio } = people;
    const record = consentFrom(maya, { text: "some clip", publisher: studio });
    assert.equal(consent.shapeProblem(record), null);
    assert.equal(consent.verifySignature(record, maya.publicKey), true);
    assert.equal(consent.verifySignature(record, people.eve.publicKey), false);

    const edited = { body: { ...record.body, making: "synthetic" }, sig: record.sig };
    assert.equal(consent.verifySignature(edited, maya.publicKey), false);
    assert.notEqual(consent.recordId(edited), consent.recordId(record));
  });

  test("unknown fields, bad covers and bad labels are refused", () => {
    const { maya, studio } = people;
    const record = consentFrom(maya, { text: "some clip", publisher: studio });
    const withBody = (patch) => ({ body: { ...record.body, ...patch }, sig: record.sig });
    assert.match(consent.shapeProblem(withBody({ scope: "everything" })), /unknown fields/);
    assert.match(consent.shapeProblem(withBody({ covers: [] })), /at least one/);
    assert.match(consent.shapeProblem(withBody({ covers: ["face", "face"] })), /repeated/);
    assert.match(consent.shapeProblem(withBody({ covers: ["soul"] })), /unknown items/);
    assert.match(consent.shapeProblem(withBody({ sig_alg: "Ed25519" })), /algorithm labels/);
    assert.match(consent.shapeProblem(withBody({ making: "anything" })), /making/);
    assert.match(consent.shapeProblem(withBody({ not_after: record.body.issued_at })), /not_after/);
    assert.throws(() => consent.issueConsent({
      subject: maya.tip_id, privateKey: maya.privateKey, contentHash: "abc", publisher: studio.tip_id,
      covers: ["face"], making: "recorded", issuedAt: Date.now(),
    }), /content_hash/);
  });

  test("what was agreed must fit how the content was made", () => {
    assert.equal(consent.makingFitsOrigin("recorded", "OH"), true);
    assert.equal(consent.makingFitsOrigin("recorded", "AG"), false);
    assert.equal(consent.makingFitsOrigin("edited", "AG"), false);
    assert.equal(consent.makingFitsOrigin("synthetic", "AG"), true);
    assert.equal(consent.makingFitsOrigin("edited", "AA"), true);
    assert.equal(consent.makingFitsOrigin("synthetic", "MX"), true);
    assert.equal(consent.makingFitsOrigin("synthetic", "OH"), false);
  });
});

describe("consent on an unmodified node", () => {
  test("a consent that stands is reported as consented", async () => {
    const { maya, studio } = people;
    const { ctid, anchorCtid } = await publishWithConsent({ subject: maya, publisher: studio });
    const result = await consent.checkContent(node, ctid);
    assert.equal(result.summary, "consented");
    assert.deepEqual(result.people, [{
      subject: maya.tip_id, result: "consented", covers: ["face", "voice"], making: "recorded", anchor: anchorCtid,
    }]);
  });

  test("content that carries no consent is no_statement, not unconsented", async () => {
    const ctid = await register(people.studio, freshText("landscape"), "OH");
    const result = await consent.checkContent(node, ctid);
    assert.equal(result.summary, "no_statement");
    assert.deepEqual(result.people, []);
  });

  test("a consent copied onto different content is refused", async () => {
    const { maya, studio } = people;
    const first = await publishWithConsent({ subject: maya, publisher: studio });
    const ctid = await register(studio, freshText("other clip"), "OH",
      consent.consentExtras([{ record: first.record, anchor: first.anchorCtid }]));
    const result = await consent.checkContent(node, ctid);
    assert.equal(result.summary, "not_consented");
    assert.equal(result.people[0].result, "invalid");
    assert.match(result.people[0].reason, /different content/);
  });

  test("a consent given to one publisher does not cover another", async () => {
    const { maya, studio, eve } = people;
    const text = freshText("clip");
    const record = consentFrom(maya, { text, publisher: studio });
    const anchorCtid = await anchor(maya, record);
    const ctid = await register(eve, text, "OH", consent.consentExtras([{ record, anchor: anchorCtid }]));
    const result = await consent.checkContent(node, ctid);
    assert.equal(result.people[0].result, "invalid");
    assert.match(result.people[0].reason, /different publisher/);
  });

  test("a consent written in someone's name by another person is refused", async () => {
    const { maya, eve } = people;
    const text = freshText("clip");
    // Eve writes "Maya consents", signs it with her own key and puts it on TIP herself.
    const forged = consent.issueConsent({
      subject: maya.tip_id, privateKey: eve.privateKey, contentHash: contentHash(text), publisher: eve.tip_id,
      covers: ["face"], making: "recorded", issuedAt: Date.now(),
    });
    const anchorCtid = await anchor(eve, forged);
    const ctid = await register(eve, text, "OH", consent.consentExtras([{ record: forged, anchor: anchorCtid }]));
    const result = await consent.checkContent(node, ctid);
    assert.equal(result.people[0].result, "invalid");
    assert.match(result.people[0].reason, /not registered by the subject/);
  });

  test("a record the subject never signed is refused even if its anchor is theirs", async () => {
    const { maya, eve } = people;
    const text = freshText("clip");
    const forged = consent.issueConsent({
      subject: maya.tip_id, privateKey: eve.privateKey, contentHash: contentHash(text), publisher: eve.tip_id,
      covers: ["face"], making: "recorded", issuedAt: Date.now(),
    });
    const anchorCtid = await anchor(maya, forged); // the right anchor, the wrong signature
    const ctid = await register(eve, text, "OH", consent.consentExtras([{ record: forged, anchor: anchorCtid }]));
    const result = await consent.checkContent(node, ctid);
    assert.equal(result.people[0].result, "invalid");
    assert.match(result.people[0].reason, /signature is not by the subject/);
  });

  test("a consent pointed at an anchor for another record is refused", async () => {
    const { maya, studio } = people;
    const earlier = await publishWithConsent({ subject: maya, publisher: studio });
    const text = freshText("clip");
    const record = consentFrom(maya, { text, publisher: studio });
    const ctid = await register(studio, text, "OH", consent.consentExtras([{ record, anchor: earlier.anchorCtid }]));
    const result = await consent.checkContent(node, ctid);
    assert.equal(result.people[0].result, "invalid");
    assert.match(result.people[0].reason, /different record/);
  });

  test("a consent the subject never put on TIP is refused", async () => {
    const { maya, studio } = people;
    const text = freshText("clip");
    const record = consentFrom(maya, { text, publisher: studio });
    // The CTID the anchor would have, had Maya registered it.
    const neverRegistered = tip.generateCTID("AG", consent.anchorContentHash(record).slice(0, 14), maya.tip_id);
    const ctid = await register(studio, text, "OH", consent.consentExtras([{ record, anchor: neverRegistered }]));
    const result = await consent.checkContent(node, ctid);
    assert.equal(result.people[0].result, "invalid");
    assert.match(result.people[0].reason, /anchor not found/);
  });

  test("agreeing to be recorded is not agreeing to an AI made version", async () => {
    const { maya, studio } = people;
    const { ctid } = await publishWithConsent({ subject: maya, publisher: studio, originCode: "AG", making: "recorded" });
    const result = await consent.checkContent(node, ctid);
    assert.equal(result.summary, "not_consented");
    assert.equal(result.people[0].result, "invalid");
    assert.match(result.people[0].reason, /recorded depiction, the content is declared AG/);
  });

  test("a consent to a synthetic depiction covers AI generated content", async () => {
    const { maya, studio } = people;
    const { ctid } = await publishWithConsent({ subject: maya, publisher: studio, originCode: "AG", making: "synthetic" });
    assert.equal((await consent.checkContent(node, ctid)).summary, "consented");
  });

  test("the subject withdraws by retracting the anchor", async () => {
    const { maya, studio } = people;
    const { ctid, anchorCtid } = await publishWithConsent({ subject: maya, publisher: studio });
    assert.equal((await consent.checkContent(node, ctid)).summary, "consented");
    await retract(maya, anchorCtid);
    const result = await consent.checkContent(node, ctid);
    assert.equal(result.summary, "not_consented");
    assert.equal(result.people[0].result, "withdrawn");
  });

  test("only the subject can withdraw", async () => {
    const { maya, studio, eve } = people;
    const { ctid, anchorCtid } = await publishWithConsent({ subject: maya, publisher: studio });
    await assert.rejects(retract(eve, anchorCtid), /refused/);
    assert.equal((await consent.checkContent(node, ctid)).summary, "consented");
  });

  test("a consent stops counting after not_after", async () => {
    const { maya, studio } = people;
    const day = 24 * 3600 * 1000;
    const { ctid } = await publishWithConsent({ subject: maya, publisher: studio, notAfter: Date.now() + day });
    assert.equal((await consent.checkContent(node, ctid)).summary, "consented");
    const later = await consent.checkContent(node, ctid, { now: Date.now() + 2 * day });
    assert.equal(later.people[0].result, "expired");
  });

  test("with two people shown, both must stand", async () => {
    const { maya, sam, studio } = people;
    const text = freshText("duet");
    const a = consentFrom(maya, { text, publisher: studio });
    const b = consentFrom(sam, { text, publisher: studio });
    const anchorA = await anchor(maya, a);
    const anchorB = await anchor(sam, b);
    const ctid = await register(studio, text, "OH",
      consent.consentExtras([{ record: a, anchor: anchorA }, { record: b, anchor: anchorB }]));
    assert.equal((await consent.checkContent(node, ctid)).summary, "consented");
    await retract(sam, anchorB);
    const result = await consent.checkContent(node, ctid);
    assert.equal(result.summary, "not_consented");
    assert.deepEqual(result.people.map((p) => p.result), ["consented", "withdrawn"]);
  });

  test("a consent from a revoked identity no longer counts", async () => {
    const { leaver, studio } = people;
    const { ctid } = await publishWithConsent({ subject: leaver, publisher: studio });
    assert.equal((await consent.checkContent(node, ctid)).summary, "consented");
    local.revoke(leaver.tip_id);
    const result = await consent.checkContent(node, ctid);
    assert.equal(result.people[0].result, "invalid");
    assert.match(result.people[0].reason, /revoked/);
  });
});

describe("objection on an unmodified node", () => {
  async function object(who, { text, ctid, reason = "not_me" }) {
    const record = consent.issueObjection({
      subject: who.tip_id, privateKey: who.privateKey, contentHash: contentHash(text), ctid,
      covers: ["face", "voice"], reason, issuedAt: Date.now(),
    });
    return { record, anchor: await anchor(who, record) };
  }

  test("a verified person objects to content that shows them", async () => {
    const { sam, eve } = people;
    const text = freshText("fake speech");
    const ctid = await register(eve, text, "AG");
    assert.equal((await consent.checkContent(node, ctid)).summary, "no_statement");

    const objection = await object(sam, { text, ctid });
    const result = await consent.checkContent(node, ctid, { objections: [objection] });
    assert.equal(result.summary, "objected");
    assert.deepEqual(result.objections, [{
      subject: sam.tip_id, result: "objected", reason: "not_me", covers: ["face", "voice"], anchor: objection.anchor,
    }]);
  });

  test("an objection outweighs a consent from someone else", async () => {
    const { maya, sam, studio } = people;
    const { text, ctid } = await publishWithConsent({ subject: maya, publisher: studio });
    const objection = await object(sam, { text, ctid, reason: "no_consent" });
    const result = await consent.checkContent(node, ctid, { objections: [objection] });
    assert.equal(result.summary, "objected");
    assert.equal(result.people[0].result, "consented");
  });

  test("an objection to other content does not carry over", async () => {
    const { sam, eve } = people;
    const text = freshText("fake speech");
    const ctid = await register(eve, text, "AG");
    const elsewhere = await object(sam, { text: freshText("something else") });
    const result = await consent.checkContent(node, ctid, { objections: [elsewhere] });
    assert.equal(result.summary, "no_statement");
    assert.equal(result.objections[0].result, "invalid");
  });

  test("an objection in someone's name by another person is refused", async () => {
    const { sam, eve, studio } = people;
    const text = freshText("real interview");
    const ctid = await register(studio, text, "OH");
    const forged = consent.issueObjection({
      subject: sam.tip_id, privateKey: eve.privateKey, contentHash: contentHash(text), ctid,
      covers: ["face"], reason: "not_me", issuedAt: Date.now(),
    });
    const result = await consent.checkContent(node, ctid, { objections: [{ record: forged, anchor: await anchor(eve, forged) }] });
    assert.equal(result.summary, "no_statement");
    assert.equal(result.objections[0].result, "invalid");
  });

  test("an objection can be withdrawn", async () => {
    const { sam, eve } = people;
    const text = freshText("fake speech");
    const ctid = await register(eve, text, "AG");
    const objection = await object(sam, { text, ctid });
    await retract(sam, objection.anchor);
    const result = await consent.checkContent(node, ctid, { objections: [objection] });
    assert.equal(result.summary, "no_statement");
    assert.equal(result.objections[0].result, "withdrawn");
  });
});
