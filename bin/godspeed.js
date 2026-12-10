#!/usr/bin/env node

import { domainToASCII } from "node:url";
import { isIP } from "node:net";
import {
  resolve4,
  resolve6,
  resolveCname,
  resolveMx,
  resolveNs,
  resolveSoa,
  resolveTxt,
} from "node:dns/promises";

const VERSION = "1.0.0";
const DNS_LOOKUPS = [
  ["A", resolve4],
  ["AAAA", resolve6],
  ["CNAME", resolveCname],
  ["MX", resolveMx],
  ["NS", resolveNs],
  ["SOA", resolveSoa],
  ["TXT", resolveTxt],
];

function showHelp() {
  console.log(`Godspeed ${VERSION} - authorized passive domain lookup

Usage:
  godspeed investigate --target <domain> --authorized
  godspeed --help
  godspeed --version

Collects public RDAP registration data and standard DNS records. It does not
scan ports, enumerate services, or exploit systems. Use only for domains you
are authorized to investigate.`);
}

function parseArgs(args) {
  if (args.length === 0 || args.includes("--help") || args.includes("-h")) {
    return { action: "help" };
  }
  if (args.length === 1 && args[0] === "--version") {
    return { action: "version" };
  }
  if (args[0] !== "investigate") {
    throw new Error(`Unknown command: ${args[0]}`);
  }

  let target;
  let authorized = false;
  for (let i = 1; i < args.length; i += 1) {
    if (args[i] === "--target") {
      if (!args[i + 1] || args[i + 1].startsWith("--")) {
        throw new Error("--target requires a domain");
      }
      target = args[++i];
    } else if (args[i] === "--authorized") {
      authorized = true;
    } else {
      throw new Error(`Unknown option: ${args[i]}`);
    }
  }

  if (!authorized) {
    throw new Error(
      "Authorization confirmation required: pass --authorized only for a domain you are permitted to investigate.",
    );
  }
  if (!target) {
    throw new Error("--target is required");
  }

  return { action: "investigate", target };
}

function normalizeDomain(input) {
  const domain = domainToASCII(input.trim().replace(/\.$/, "").toLowerCase());
  if (!domain) {
    throw new Error("Invalid domain name");
  }
  if (domain === "localhost" || domain.endsWith(".localhost")) {
    throw new Error("Localhost targets are not allowed");
  }
  if (isIP(domain)) {
    throw new Error("IP addresses are outside this CLI's domain-only scope");
  }
  if (domain.length > 253) {
    throw new Error("Domain is too long");
  }

  const labels = domain.split(".");
  if (
    labels.length < 2 ||
    labels.some(
      (label) =>
        label.length > 63 ||
        !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label),
    )
  ) {
    throw new Error("A valid fully qualified domain name is required");
  }
  return domain;
}

function formatRecord(type, value) {
  if (type === "MX") {
    return { preference: value.priority, exchange: value.exchange };
  }
  if (type === "SOA") {
    return {
      primary_server: value.nsname,
      responsible_person: value.hostmaster,
      serial: value.serial,
    };
  }
  if (type === "TXT") {
    return value.join("");
  }
  return value;
}

async function collectDns(domain) {
  const records = {};
  for (const [type, lookup] of DNS_LOOKUPS) {
    try {
      const answer = await lookup(domain);
      records[type] = {
        status: "completed",
        records: (Array.isArray(answer) ? answer : [answer]).map((value) =>
          formatRecord(type, value),
        ),
      };
    } catch (error) {
      const noRecords = ["ENODATA", "ENOTFOUND"].includes(error.code);
      records[type] = {
        status: noRecords ? "no_records" : "query_failed",
        records: [],
        ...(noRecords ? {} : { error: error.message }),
      };
    }
  }
  return records;
}

async function collectRdap(domain) {
  const source = `https://rdap.org/domain/${encodeURIComponent(domain)}`;
  const response = await fetch(source, {
    headers: { accept: "application/rdap+json" },
    signal: AbortSignal.timeout(15_000),
  });
  if (!response.ok) {
    throw new Error(`RDAP returned HTTP ${response.status}`);
  }

  const raw = await response.json();
  const events = Object.fromEntries(
    (raw.events ?? [])
      .filter((event) => event.eventAction)
      .map((event) => [event.eventAction, event.eventDate]),
  );
  const registrar = (raw.entities ?? []).find((entity) =>
    entity.roles?.includes("registrar"),
  );

  return {
    status: "completed",
    source,
    domain: raw.ldhName ?? domain,
    registrar: registrar?.handle ?? null,
    registration_date: events.registration ?? null,
    expiration_date: events.expiration ?? null,
    nameservers: (raw.nameservers ?? [])
      .map((nameserver) => nameserver.ldhName)
      .filter(Boolean),
    status_values: raw.status ?? [],
  };
}

async function investigate(input) {
  const domain = normalizeDomain(input);
  const [rdap, dns] = await Promise.all([
    collectRdap(domain),
    collectDns(domain),
  ]);
  return {
    tool: "Godspeed",
    target: domain,
    authorized: true,
    scope: "passive public RDAP and DNS data",
    collected_at: new Date().toISOString(),
    rdap,
    dns,
  };
}

async function main() {
  const parsed = parseArgs(process.argv.slice(2));
  if (parsed.action === "help") {
    showHelp();
    return;
  }
  if (parsed.action === "version") {
    console.log(`Godspeed ${VERSION}`);
    return;
  }

  const result = await investigate(parsed.target);
  console.log(JSON.stringify(result, null, 2));
}

main().catch((error) => {
  console.error(`Godspeed: ${error.message}`);
  process.exitCode = 1;
});
