/**
 * @file @tip-protocol/node/src/db/index.js
 * @description DB adapter factory. Returns a KnexAdapter for server-side DBs
 * (postgres, mariadb, mssql, oracle) or null to let dag.js use its built-in
 * SQLite/MemoryStore path. Null means "none is configured", never "it failed".
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const KNEX_DRIVERS = new Set(["postgres", "mariadb", "mysql", "mssql", "sqlserver", "oracle"]);
const LOCAL_DRIVERS = new Set(["sqlite", "memory"]);

function resolveDriver(config) {
  const d = ((config && config.dbDriver) || process.env.DB_DRIVER || "").toLowerCase().trim();
  if (d) return d;
  const env = (process.env.NODE_ENV || "development").toLowerCase();
  return (env === "production" || env === "staging") ? "postgres" : "sqlite";
}

function createStore(config, log) {
  const driver = resolveDriver(config);
  if (LOCAL_DRIVERS.has(driver)) return null;
  // "postgresql" would otherwise start the node on its local file.
  if (!KNEX_DRIVERS.has(driver)) {
    throw new Error(`DB_DRIVER "${driver}" is not known. Known: ${[...LOCAL_DRIVERS, ...KNEX_DRIVERS].join(", ")}`);
  }
  const { KnexAdapter } = require("./knex-adapter");
  return new KnexAdapter(driver, config, log);
}

module.exports = { createStore, resolveDriver };
