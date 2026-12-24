/**
 * A narrated run of the consent example on one unmodified, in-memory TIP node.
 *
 *   npm install                                   # at the repository root, once
 *   node examples/consent-provenance/demo.js
 *
 * Synthetic people and text. Nothing leaves this machine.
 *
 * License: TIPCL-1.0 (see LICENSE.txt at the repository root).
 */

"use strict";

const path = require("path");

const ROOT = path.resolve(__dirname, "..", "..");
const tip = require(path.join(ROOT, "shared", "crypto"));
const consent = require("./consent");
const { contentHash, registerBody, retractBody, tipNode } = require("./tip_client");
const { startNode } = require("./local_node");

async function main() {
  const local = await startNode();
  const node = tipNode(local.url);
  const say = (line = "") => console.log(line);

  const person = async (name) => {
    const tipId = `tip://id/US-${tip.shake256(`consent-demo-${name}`).slice(0, 16)}`;
    return local.addIdentity(tipId, tip.shake256(`consent-demo-seed-${name}`).slice(0, 64));
  };
  const register = async (who, text, originCode, extras = {}) => {
    const reply = await node.register(registerBody({
      tipId: who.tip_id, privateKey: who.privateKey, content: text, originCode, extras,
    }));
    local.commit();
    return reply.ctid;
  };
  const report = async (label, ctid, opts) => {
    const r = await consent.checkContent(node, ctid, opts);
    say(`   ${label}: ${r.summary}`);
    for (const p of r.people) say(`      person ${p.subject}: ${p.result}${p.reason ? ` (${p.reason})` : ""}`);
    for (const o of r.objections) say(`      objection from ${o.subject}: ${o.result} (${o.reason})`);
    return r;
  };

  try {
    const studio = await person("studio");
    const maya = await person("maya");
    const eve = await person("eve");

    say("1. Maya agrees to one interview clip, as recorded, published by the studio.");
    const clip = "Interview with Maya, recorded 3 March.";
    const agreed = consent.issueConsent({
      subject: maya.tip_id, privateKey: maya.privateKey, contentHash: contentHash(clip),
      publisher: studio.tip_id, covers: ["face", "voice"], making: "recorded", issuedAt: Date.now(),
    });
    const anchor = await register(maya, consent.anchorText(agreed), "AG");
    say(`   Maya puts the consent on TIP herself: ${anchor}`);
    const clipCtid = await register(studio, clip, "OH", consent.consentExtras([{ record: agreed, anchor }]));
    say(`   The studio registers the clip with the consent inside its signed record: ${clipCtid}`);
    await report("check", clipCtid);

    say();
    say("2. The studio reuses the same consent on an AI made version of Maya.");
    const fake = "Maya announces a product she never saw.";
    const fakeCtid = await register(studio, fake, "AG", consent.consentExtras([{ record: agreed, anchor }]));
    await report("check", fakeCtid);

    say();
    say("3. Eve writes a consent in Maya's name for that AI made version and anchors it herself.");
    const forged = consent.issueConsent({
      subject: maya.tip_id, privateKey: eve.privateKey, contentHash: contentHash(fake + " v2"),
      publisher: studio.tip_id, covers: ["face", "voice"], making: "synthetic", issuedAt: Date.now(),
    });
    const forgedAnchor = await register(eve, consent.anchorText(forged), "AG");
    const forgedCtid = await register(studio, fake + " v2", "AG", consent.consentExtras([{ record: forged, anchor: forgedAnchor }]));
    await report("check", forgedCtid);

    say();
    say("4. Maya objects to the AI made version: that is not me.");
    const objection = consent.issueObjection({
      subject: maya.tip_id, privateKey: maya.privateKey, contentHash: contentHash(fake), ctid: fakeCtid,
      covers: ["face", "voice"], reason: "not_me", issuedAt: Date.now(),
    });
    const objectionAnchor = await register(maya, consent.anchorText(objection), "AG");
    await report("check", fakeCtid, { objections: [{ record: objection, anchor: objectionAnchor }] });

    say();
    say("5. Later, Maya withdraws her consent to the interview clip.");
    await node.retract(anchor, retractBody({ tipId: maya.tip_id, privateKey: maya.privateKey, ctid: anchor }));
    local.commit();
    await report("check", clipCtid);
  } finally {
    await local.close();
  }
}

main().catch((err) => { console.error(err); process.exit(1); });
