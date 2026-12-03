/**
 * @file @tip-protocol/node/src/schemas/content-by-urls.js
 * @description Body validation for POST /v1/content/by-urls: { urls: string[] },
 * 1..CONTENT_BY_URLS.MAX_URLS http(s) URLs, each checked as GET /v1/content?url=.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const { schemaError } = require("./_common");
const { httpUrl } = require("./content-list");
const { CONTENT_BY_URLS } = require("../../../shared/constants");

function validateRequest(body) {
  const urls = body && body.urls;
  if (!Array.isArray(urls) || urls.length < 1 || urls.length > CONTENT_BY_URLS.MAX_URLS) {
    throw schemaError(400, `urls must be an array of 1 to ${CONTENT_BY_URLS.MAX_URLS} URLs`, "urls_invalid");
  }
  for (const u of urls) {
    if (typeof u !== "string") throw schemaError(400, "each url must be a string", "url_invalid");
    httpUrl(u, "url");
  }
  return { urls: [...new Set(urls)] };
}

module.exports = { validateRequest };
