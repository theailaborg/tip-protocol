/**
 * @file @tip-protocol/node/src/schemas/_schema-map.js
 * @description THE tx_type → schema-module map. Consumers that dispatch on
 * a tx's schema (commit-handler signature verification, tx-owner chain
 * resolution) import this one map; tx types absent here resolve through
 * TX_SIGNATURE_REGISTRY (see _registry.js , a contract lives in exactly
 * one of the two, never both).
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const { TX_TYPES } = require("../../../shared/constants");

const SCHEMA_FOR_TX_TYPE = Object.freeze({
  [TX_TYPES.REGISTER_CONTENT]: require("./content-register"),
  [TX_TYPES.REGISTER_IDENTITY]: require("./register-identity"),
  [TX_TYPES.BIND_DOMAIN]: require("./bind-domain"),
  [TX_TYPES.UPDATE_PROFILE]: require("./update-profile"),
  [TX_TYPES.PRESCAN_REVIEW_TRIGGERED]: require("./prescan-review-triggered"),
  [TX_TYPES.PRESCAN_REVIEW_DISMISSED]: require("./prescan-review-dismissed"),
  [TX_TYPES.PRESCAN_REVIEW_CONFIRMED]: require("./prescan-review-confirmed"),
  [TX_TYPES.PRESCAN_REVIEW_RECUSED]: require("./prescan-review-recused"),
  [TX_TYPES.PRESCAN_REVIEW_CLAIMED]: require("./prescan-review-claimed"),
  [TX_TYPES.PRESCAN_REVIEW_CLOSED]: require("./prescan-review-closed"),
  [TX_TYPES.PRESCAN_COMPLETED]: require("./prescan-completed"),
  [TX_TYPES.KEY_ROTATED]: require("./key-rotated"),
  [TX_TYPES.KEY_RECOVERY]: require("./key-recovery"),
  [TX_TYPES.INTEREST_REGISTERED]: require("./interest-registered"),
  [TX_TYPES.LINK_PLATFORM]: require("./link-platform"),
  [TX_TYPES.UNLINK_PLATFORM]: require("./unlink-platform"),
  [TX_TYPES.ORG_MEMBER_INVITED]: require("./org-member-invited"),
  [TX_TYPES.ORG_MEMBER_INVITE_CANCELLED]: require("./org-member-invite-cancelled"),
  [TX_TYPES.ORG_MEMBER_ADDED]: require("./org-member-added"),
  [TX_TYPES.ORG_MEMBER_REMOVED]: require("./org-member-removed"),
  [TX_TYPES.SITE_SNAPSHOT]: require("./site-snapshot"),
  [TX_TYPES.ORG_MEMBER_ROLES_CHANGED]: require("./org-member-roles-changed"),
  [TX_TYPES.ORG_REGISTRY_ATTACHED]: require("./org-registry-attached"),
});

module.exports = { SCHEMA_FOR_TX_TYPE };
