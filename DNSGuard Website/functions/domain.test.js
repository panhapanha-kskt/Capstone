"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { normalizeDomain } = require("./domain");

test("normalizes a domain name and trailing dot", () => {
  assert.equal(normalizeDomain("  Example.COM. "), "example.com");
});

test("normalizes internationalized domain names", () => {
  assert.equal(normalizeDomain("münich.example"), "xn--mnich-kva.example");
});

test("allows an empty domain to be removed", () => {
  assert.equal(normalizeDomain(""), "");
});

test("rejects URLs, IP addresses, and invalid domain labels", () => {
  for (const value of [
    "https://example.com",
    "example.com/path",
    "192.0.2.1",
    "-bad.example",
    "bad..example",
  ]) {
    assert.throws(() => normalizeDomain(value), /valid domain/);
  }
});
