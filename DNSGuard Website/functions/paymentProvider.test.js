"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { MockPaymentProvider } = require("./paymentProvider");

test("mock provider returns success without calling an external service", async () => {
  const provider = new MockPaymentProvider();

  assert.deepEqual(await provider.process("test-success"), {
    result: "succeeded_demo",
    message: "Mock payment succeeded.",
  });
});

test("mock provider represents declined and timed out outcomes", async () => {
  const provider = new MockPaymentProvider();

  assert.equal((await provider.process("test-declined")).result, "declined_demo");
  assert.equal((await provider.process("test-timeout")).result, "timeout_demo");
});

test("mock provider rejects unrecognized payment outcomes", async () => {
  const provider = new MockPaymentProvider();

  await assert.rejects(provider.process("card-number"), /mock payment outcomes/i);
});
