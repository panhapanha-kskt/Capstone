"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const {
  PLAN_CATALOG,
  addBillingPeriod,
  canAddDomain,
  createActivationKey,
  domainBelongsTo,
  getSubscriptionAccess,
  hashActivationKey,
  isValidRequestId,
} = require("./productLogic");

test("plan catalog enforces Starter, Pro and unlimited Enterprise domain limits", () => {
  const [starter, pro, enterprise] = PLAN_CATALOG;

  assert.equal(starter.maxDomains, 1);
  assert.equal(canAddDomain(starter.maxDomains, 0), true);
  assert.equal(canAddDomain(starter.maxDomains, 1), false);
  assert.equal(pro.maxDomains, 5);
  assert.equal(canAddDomain(pro.maxDomains, 4), true);
  assert.equal(canAddDomain(pro.maxDomains, 5), false);
  assert.equal(enterprise.maxDomains, null);
  assert.equal(canAddDomain(enterprise.maxDomains, 1000), true);
  assert.equal(pro.monthlyPriceCents, 4900);
  assert.equal(enterprise.yearlyPriceCents, 129000);
});

test("activation keys are random product keys and only their hash is persisted", () => {
  const first = createActivationKey();
  const second = createActivationKey();

  assert.match(first, /^DNSG-(?:[A-F0-9]{4}-){7}[A-F0-9]{4}$/);
  assert.notEqual(first, second);
  assert.equal(hashActivationKey(first).length, 64);
  assert.notEqual(hashActivationKey(first), first);
});

test("domain scope includes the verified root and proper subdomains only", () => {
  assert.equal(domainBelongsTo("example.com", "example.com"), true);
  assert.equal(domainBelongsTo("api.example.com.", "example.com"), true);
  assert.equal(domainBelongsTo("notexample.com", "example.com"), false);
  assert.equal(domainBelongsTo("example.com.attacker.test", "example.com"), false);
});

test("subscriptions expire at the end date and cancellations retain access only until then", () => {
  const now = new Date("2026-11-30T00:00:00.000Z");
  assert.deepEqual(
    getSubscriptionAccess({ status: "Active", expiryDate: "2026-12-01T00:00:00.000Z" }, now),
    { allowed: true, status: "active" },
  );
  assert.deepEqual(
    getSubscriptionAccess({
      status: "Cancelled",
      cancelAtPeriodEnd: true,
      expiryDate: "2026-12-01T00:00:00.000Z",
    }, now),
    { allowed: true, status: "cancelled_until_period_end" },
  );
  assert.deepEqual(
    getSubscriptionAccess({ status: "Active", expiryDate: "2026-11-30T00:00:00.000Z" }, now),
    { allowed: false, status: "expired" },
  );
});

test("billing periods handle month ends and leap days in UTC", () => {
  assert.equal(
    addBillingPeriod(new Date("2026-01-31T12:00:00.000Z"), "monthly").toISOString(),
    "2026-02-28T12:00:00.000Z",
  );
  assert.equal(
    addBillingPeriod(new Date("2024-02-29T12:00:00.000Z"), "yearly").toISOString(),
    "2025-02-28T12:00:00.000Z",
  );
});

test("idempotency request ids are bounded and path-safe", () => {
  assert.equal(isValidRequestId("d8b15e10-0d3b-4ad3"), true);
  assert.equal(isValidRequestId("short"), false);
  assert.equal(isValidRequestId("bad/request/id-1234"), false);
});
