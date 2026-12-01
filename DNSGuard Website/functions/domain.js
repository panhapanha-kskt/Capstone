"use strict";

const { isIP } = require("node:net");
const { domainToASCII } = require("node:url");

function normalizeDomain(value) {
  if (value === undefined || value === null || value === "") return "";
  if (typeof value !== "string") {
    throw new TypeError("Enter a valid domain without a URL or path.");
  }

  const candidate = value.trim().replace(/\.$/, "");
  if (!candidate) return "";

  if (candidate.includes("/") || /[\s:?#@\\]/.test(candidate)) {
    throw new TypeError("Enter a valid domain without a URL or path.");
  }

  const domain = domainToASCII(candidate).toLowerCase();
  const labels = domain.split(".");
  if (
    !domain ||
    domain.length > 253 ||
    isIP(domain) ||
    labels.length < 2 ||
    labels.some(
      (label) =>
        label.length > 63 ||
        !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label),
    )
  ) {
    throw new TypeError("Enter a valid domain without a URL or path.");
  }

  return domain;
}

module.exports = { normalizeDomain };
