"use strict";

const DEMO_OUTCOMES = new Set([
  "test-success",
  "test-declined",
  "test-timeout",
]);

class PaymentProvider {
  async process() {
    throw new Error("A payment provider must implement process().");
  }
}

class MockPaymentProvider extends PaymentProvider {
  async process(outcome) {
    if (!DEMO_OUTCOMES.has(outcome)) {
      throw new Error("Choose one of the available mock payment outcomes.");
    }

    if (outcome === "test-success") {
      return { result: "succeeded_demo", message: "Mock payment succeeded." };
    }

    if (outcome === "test-declined") {
      return { result: "declined_demo", message: "Mock payment was declined." };
    }

    return { result: "timeout_demo", message: "Mock payment timed out." };
  }
}

module.exports = {
  DEMO_OUTCOMES,
  MockPaymentProvider,
  PaymentProvider,
};
