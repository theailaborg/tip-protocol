/**
 * @file scripts/partner-readme.js
 * @description The README.md written at the root of every partner credentials
 * folder (generated/<partner>/) and shipped as the first file in the bundle.
 * Shared by register-org.js and register-node.js so both write the same text.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const fs = require("fs");
const path = require("path");

// make-secure-bundle.sh swaps the first line for the second when it packs a
// test bundle (one carrying genesis.json); keep both in step with the script.
const NETWORK_LINE_MAINNET = "Network: TIP production (mainnet)";
const NETWORK_LINE_TEST = "Network: TIP test network (the genesis.json in this bundle)";

const PARTNER_README = `# Your TIP credentials, and how to handle them

${NETWORK_LINE_MAINNET}

Everything here proves your organization and your node on that
network. Treat each file the way you treat a signing
certificate or an HSM-backed key: these are not credentials we can
reissue on request. Take an offline backup of both key files before you
deploy, store the backups with your company signing material, and tell
us immediately if any file here is ever lost or exposed, so we can act
on it with you.

Everything reaches the key holder you named through one private link
from the TIP VP, which expires after 72 hours: the organization key
file and its 12 recovery words and, if you run a node, the node key
(NODE-KEY__...tip.json), node.env, this README and, on the test
network, genesis.json. The setup commands come from us in a separate
message.

## Do not share anything

Do not share the link, any file from it or the 12 recovery words with
anyone, inside or outside your organization.
Nobody from The AI Lab will ever ask you for them. If anyone does, do
not answer, and tell us at tip@theailab.org.

## org/ : your organization identity

Your organization key is a \`.tip.json\` file that signs content as
you, locked with its 12-word recovery phrase. If we ever send it as an
ORG-IDENTITY__...tip.json file instead of on the link, the 12 words
reach your key holder separately.

It is not needed to run your node. Keep it off the node host entirely,
stored wherever you keep company signing material. File mode 0600,
never committed to version control, never sent over an unencrypted
channel. Import the file into the TIP VP app and enter the 12 words to
sign as your organization. Write the words down and keep them apart
from the file. Anyone with both can sign as you, and without the words
the file can never be opened. A file issued before the recovery phrase
is locked with your date of incorporation (your founding date if you
hold a Lab-issued ID, MM/DD/YYYY) instead.

## node/ : your node identity and configuration

The node key (NODE-KEY__...tip.json) runs your node. It lives on the
node host and is read by the node process at boot. File mode 0600,
owned by the container user (uid 1001).

The \`.env\` file is your node configuration. It carries live
credentials, so the same rules apply: file mode 0600, never committed,
and used only from this node. The content classifier key in it is
yours alone; if it leaks we revoke it and issue you a new one. The
metrics token is shared by every node on the network, so a leak forces
a rotation for every operator.

## Running your node

Run the node key on one machine at a time. Two machines running the
same key sign conflicting data and the network removes that node. To
move to a new host, stop the old node completely before starting the
new one.

We announce every node release by email. A release with an activation
date changes the network rules at that moment: install it before then,
or your node stops agreeing with the network and drops out of it.

## If something goes wrong

If either key file is lost, exposed, or even possibly exposed, contact
us at tip@theailab.org before doing anything else. Acting early is what
keeps a mistake from becoming an incident.
`;

// Overwritten on each run so it always reflects the current layout.
function writePartnerReadme(partnerRoot) {
  fs.writeFileSync(path.join(partnerRoot, "README.md"), PARTNER_README);
}

module.exports = { PARTNER_README, NETWORK_LINE_MAINNET, NETWORK_LINE_TEST, writePartnerReadme };
