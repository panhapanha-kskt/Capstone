"use strict";

// Pure helpers for the emulator-only demo backend (demoBackend.js).
// Nothing here talks to Firebase, so it can be unit tested with `node --test`.

const crypto = require("node:crypto");
const { addBillingPeriod } = require("./productLogic");

const FREE_TRIAL_DAYS = 14;

// Must stay in step with src/demoPlans.js (the website's plan catalog).
const DEMO_PLANS = [
  {
    id: "free-demo",
    name: "Free Trial",
    monthlyPriceCents: 0,
    yearlyPriceCents: 0,
    sortOrder: 1,
  },
  {
    id: "pro",
    name: "Pro",
    monthlyPriceCents: 4900,
    yearlyPriceCents: 49000,
    sortOrder: 2,
  },
  {
    id: "enterprise",
    name: "Enterprise",
    monthlyPriceCents: 12900,
    yearlyPriceCents: 129000,
    sortOrder: 3,
  },
];

function getDemoPlan(planId) {
  return DEMO_PLANS.find((plan) => plan.id === planId) || null;
}

function getPlanPriceCents(plan, interval) {
  return interval === "yearly" ? plan.yearlyPriceCents : plan.monthlyPriceCents;
}

// Registration is limited to Gmail addresses. Returns the normalized
// (trimmed, lower-case) address, or null when it is not an @gmail.com address.
function normalizeGmailAddress(value) {
  if (typeof value !== "string") return null;
  const email = value.trim().toLowerCase();
  if (email.length > 254) return null;
  const match = /^([a-z0-9](?:[a-z0-9.+_-]{0,62}[a-z0-9])?)@gmail\.com$/.exec(email);
  if (!match || match[1].includes("..")) return null;
  return email;
}

// Usernames: 3-30 characters, letters/digits plus . _ - (not at the start).
// Returns { username, key } where key is the lower-case form used for uniqueness.
function normalizeUsername(value) {
  if (typeof value !== "string") return null;
  const username = value.trim();
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]{2,29}$/.test(username)) return null;
  return { username, key: username.toLowerCase() };
}

// At least 12 characters (128 at most) with a letter, a number, and a symbol.
// The website (src/Auth.jsx) shows the same rule; this is the check that counts.
function isValidPassword(value) {
  if (typeof value !== "string") return false;
  const length = Array.from(value).length;
  return (
    length >= 12 &&
    length <= 128 &&
    /\p{L}/u.test(value) &&
    /\p{N}/u.test(value) &&
    /[^\p{L}\p{N}\s]/u.test(value)
  );
}

// Access token: DNSG- plus 32 random hex characters in groups of four (128 bits).
// dashboard/server.py accepts this shape (CUSTOMER_TOKEN_RE); it is also the
// third sign-in factor for the SOC, so it must not be guessable.
function createDemoKey() {
  const hex = crypto.randomBytes(16).toString("hex").toUpperCase();
  return `DNSG-${hex.match(/.{4}/g).join("-")}`;
}

function isDemoKey(value) {
  return typeof value === "string" && /^DNSG(?:-[A-F0-9]{4}){8}$/.test(value);
}

// Works out the status and period for a subscription that is being started,
// renewed, or moved to another plan.
function demoSubscriptionPeriod(plan, interval, { now = new Date(), renewFrom = null } = {}) {
  if (interval !== "monthly" && interval !== "yearly") {
    throw new TypeError("Billing interval must be monthly or yearly.");
  }
  const start = renewFrom instanceof Date && renewFrom > now ? new Date(renewFrom) : new Date(now);
  if (getPlanPriceCents(plan, interval) === 0) {
    const end = new Date(start);
    end.setUTCDate(end.getUTCDate() + FREE_TRIAL_DAYS);
    return { status: "Trialing", startDate: start, expiryDate: end };
  }
  return { status: "Active", startDate: start, expiryDate: addBillingPeriod(start, interval) };
}

function createInvoiceNumber(now = new Date()) {
  const day = now.toISOString().slice(0, 10).replaceAll("-", "");
  return `INV-${day}-${crypto.randomBytes(3).toString("hex").toUpperCase()}`;
}

function cleanText(value, maxLength) {
  if (typeof value !== "string") return "";
  return value.replace(/[\u0000-\u001f\u007f]/g, " ").trim().slice(0, maxLength);
}

module.exports = {
  DEMO_PLANS,
  FREE_TRIAL_DAYS,
  cleanText,
  createDemoKey,
  createInvoiceNumber,
  demoSubscriptionPeriod,
  getDemoPlan,
  getPlanPriceCents,
  isDemoKey,
  isValidPassword,
  normalizeGmailAddress,
  normalizeUsername,
};
