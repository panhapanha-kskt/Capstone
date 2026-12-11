"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const {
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
} = require("./demoLogic");

test("registration accepts only gmail.com addresses", () => {
  assert.equal(normalizeGmailAddress("  Some.User+soc@Gmail.com "), "some.user+soc@gmail.com");
  assert.equal(normalizeGmailAddress("a@gmail.com"), "a@gmail.com");
  for (const rejected of [
    "user@yahoo.com",
    "user@gmail.com.evil.test",
    "user@notgmail.com",
    "user@mail.gmail.com",
    "user@gmail.co",
    "@gmail.com",
    ".user@gmail.com",
    "user.@gmail.com",
    "us..er@gmail.com",
    "us er@gmail.com",
    "user@gmail.com\nbcc@evil.test",
    "",
    null,
    42,
  ]) {
    assert.equal(normalizeGmailAddress(rejected), null, String(rejected));
  }
});

test("usernames are 3-30 safe characters and compared case-insensitively", () => {
  assert.deepEqual(normalizeUsername(" Panha_01 "), { username: "Panha_01", key: "panha_01" });
  assert.deepEqual(normalizeUsername("a.b-c"), { username: "a.b-c", key: "a.b-c" });
  for (const rejected of ["ab", "_abc", "has space", "x".repeat(31), "bad/slash", "", null]) {
    assert.equal(normalizeUsername(rejected), null, String(rejected));
  }
});

test("passwords need 12+ characters with a letter, a number, and a symbol", () => {
  assert.equal(isValidPassword("Capstone#2026"), true);
  assert.equal(isValidPassword("abcdefgh1!kl"), true);
  assert.equal(isValidPassword("Short#2026a"), false, "11 characters");
  assert.equal(isValidPassword("NoNumbersHere!!"), false);
  assert.equal(isValidPassword("NoSymbolsHere123"), false);
  assert.equal(isValidPassword("123456789012!@#"), false, "no letter");
  assert.equal(isValidPassword("Only spaces 12345"), false, "a space is not a symbol");
  assert.equal(isValidPassword(`Aa1!${"x".repeat(125)}`), false, "129 characters");
  assert.equal(isValidPassword(undefined), false);
});

test("access tokens match the format the SOC dashboard accepts", () => {
  const keys = new Set();
  for (let index = 0; index < 200; index += 1) {
    const key = createDemoKey();
    assert.match(key, /^DNSG(?:-[A-F0-9]{4}){8}$/);
    assert.equal(key.length, 44);
    assert.equal(isDemoKey(key), true);
    keys.add(key);
  }
  assert.equal(keys.size, 200);
  assert.equal(isDemoKey("DNSG-AAAA-BBBB-CCCC"), false);
  assert.equal(isDemoKey("DEMO-AAAA-BBBB-CCCC"), false);
  assert.equal(isDemoKey("DNSG-aaaa-bbbb-cccc-dddd-eeee-ffff-0000-1111"), false);
});

test("plans mirror the website catalog", () => {
  assert.deepEqual(DEMO_PLANS.map((plan) => plan.id), ["free-demo", "pro", "enterprise"]);
  assert.equal(getDemoPlan("starter"), null);
  assert.equal(getPlanPriceCents(getDemoPlan("pro"), "monthly"), 4900);
  assert.equal(getPlanPriceCents(getDemoPlan("pro"), "yearly"), 49000);
});

test("free plan is a 14-day trial; paid plans follow the billing interval", () => {
  const now = new Date("2026-12-10T00:00:00Z");
  const trial = demoSubscriptionPeriod(getDemoPlan("free-demo"), "monthly", { now });
  assert.equal(trial.status, "Trialing");
  assert.equal(
    trial.expiryDate.getTime() - now.getTime(),
    FREE_TRIAL_DAYS * 24 * 60 * 60 * 1000,
  );

  const monthly = demoSubscriptionPeriod(getDemoPlan("pro"), "monthly", { now });
  assert.equal(monthly.status, "Active");
  assert.equal(monthly.expiryDate.toISOString(), "2027-01-10T00:00:00.000Z");
  const yearly = demoSubscriptionPeriod(getDemoPlan("enterprise"), "yearly", { now });
  assert.equal(yearly.expiryDate.toISOString(), "2027-12-10T00:00:00.000Z");
  assert.throws(() => demoSubscriptionPeriod(getDemoPlan("pro"), "weekly", { now }), TypeError);
});

test("renewal extends from the current period end, never from the past", () => {
  const now = new Date("2026-12-10T00:00:00Z");
  const plan = getDemoPlan("pro");
  const future = demoSubscriptionPeriod(plan, "monthly", {
    now, renewFrom: new Date("2026-12-25T00:00:00Z"),
  });
  assert.equal(future.expiryDate.toISOString(), "2027-01-25T00:00:00.000Z");
  const lapsed = demoSubscriptionPeriod(plan, "monthly", {
    now, renewFrom: new Date("2026-11-01T00:00:00Z"),
  });
  assert.equal(lapsed.expiryDate.toISOString(), "2027-01-10T00:00:00.000Z");
});

test("invoice numbers are dated and text is cleaned", () => {
  assert.match(createInvoiceNumber(new Date("2026-12-10T05:00:00Z")), /^INV-20261210-[A-F0-9]{6}$/);
  assert.equal(cleanText("  Acme\r\nCorp  ", 50), "Acme  Corp");
  assert.equal(cleanText("abcdef", 3), "abc");
  assert.equal(cleanText(12, 3), "");
});
