"use strict";

const crypto = require("node:crypto");

const PLAN_CATALOG = [
  {
    id: "starter",
    name: "Starter",
    monthlyPriceCents: 0,
    yearlyPriceCents: 0,
    maxDomains: 1,
    sortOrder: 1,
    active: true,
  },
  {
    id: "pro",
    name: "Pro",
    monthlyPriceCents: 4900,
    yearlyPriceCents: 49000,
    maxDomains: 5,
    sortOrder: 2,
    active: true,
  },
  {
    id: "enterprise",
    name: "Enterprise",
    monthlyPriceCents: 12900,
    yearlyPriceCents: 129000,
    maxDomains: null,
    sortOrder: 3,
    active: true,
  },
];

function hashActivationKey(key) {
  return crypto.createHash("sha256").update(key, "utf8").digest("hex");
}

function createActivationKey() {
  const hex = crypto.randomBytes(16).toString("hex").toUpperCase();
  return `DNSG-${hex.match(/.{4}/g).join("-")}`;
}

function addBillingPeriod(start, interval) {
  const end = new Date(start);
  if (interval === "yearly") {
    const month = end.getUTCMonth();
    end.setUTCFullYear(end.getUTCFullYear() + 1);
    if (end.getUTCMonth() !== month) {
      end.setUTCDate(0);
    }
    return end;
  }

  if (interval !== "monthly") {
    throw new TypeError("Billing interval must be monthly or yearly.");
  }

  const originalDay = end.getUTCDate();
  end.setUTCDate(1);
  end.setUTCMonth(end.getUTCMonth() + 1);
  const lastDay = new Date(Date.UTC(end.getUTCFullYear(), end.getUTCMonth() + 1, 0)).getUTCDate();
  end.setUTCDate(Math.min(originalDay, lastDay));
  return end;
}

function getSubscriptionAccess(subscription, now = new Date()) {
  if (!subscription || !subscription.expiryDate) {
    return { allowed: false, status: "inactive" };
  }
  const expiry = subscription.expiryDate.toDate
    ? subscription.expiryDate.toDate()
    : new Date(subscription.expiryDate);
  if (Number.isNaN(expiry.getTime())) {
    return { allowed: false, status: "inactive" };
  }
  if (expiry <= now) {
    return { allowed: false, status: "expired" };
  }
  if (subscription.status === "Active") {
    return { allowed: true, status: "active" };
  }
  if (subscription.status === "Trialing") {
    return { allowed: true, status: "trialing" };
  }
  if (subscription.status === "Cancelled" && subscription.cancelAtPeriodEnd === true) {
    return { allowed: true, status: "cancelled_until_period_end" };
  }
  return { allowed: false, status: "inactive" };
}

function canAddDomain(maxDomains, activeDomainCount) {
  return maxDomains === null || activeDomainCount < maxDomains;
}

function domainBelongsTo(qname, verifiedDomain) {
  if (typeof qname !== "string" || typeof verifiedDomain !== "string") {
    return false;
  }
  const name = qname.trim().replace(/\.$/, "").toLowerCase();
  const root = verifiedDomain.trim().replace(/\.$/, "").toLowerCase();
  return Boolean(name && root && (name === root || name.endsWith(`.${root}`)));
}

function isValidRequestId(value) {
  return typeof value === "string" && /^[A-Za-z0-9_-]{16,64}$/.test(value);
}

module.exports = {
  PLAN_CATALOG,
  addBillingPeriod,
  canAddDomain,
  createActivationKey,
  domainBelongsTo,
  getSubscriptionAccess,
  hashActivationKey,
  isValidRequestId,
};
