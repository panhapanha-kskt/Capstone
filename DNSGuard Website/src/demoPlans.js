export const DEMO_PLANS = [
  {
    id: "free-demo",
    name: "Free Demo",
    monthlyPriceCents: 0,
    yearlyPriceCents: 0,
    description: "Explore DNSGuard with a local demo workspace.",
    features: [
      "DNS query overview",
      "Sample or local detection results",
      "14-day demo trial · one primary domain",
      "No production activation",
    ],
    sortOrder: 1,
  },
  {
    id: "pro",
    name: "Pro",
    monthlyPriceCents: 4900,
    yearlyPriceCents: 49000,
    description: "A prototype plan for growing security teams.",
    features: [
      "DNS tunneling detection overview",
      "Threat breakdown and activity history",
      "Demo activation key after mock success",
      "Watermarked demo invoices",
    ],
    sortOrder: 2,
  },
  {
    id: "enterprise",
    name: "Enterprise",
    monthlyPriceCents: 12900,
    yearlyPriceCents: 129000,
    description: "A prototype plan for larger environments.",
    features: [
      "All Pro demo features",
      "Organization team roles",
      "Expanded dashboard preview",
      "Demo-only subscription controls",
    ],
    sortOrder: 3,
  },
];

export function getPlanPriceCents(plan, interval) {
  return interval === "yearly"
    ? plan.yearlyPriceCents
    : plan.monthlyPriceCents;
}

export function formatMoney(cents, currency = "USD") {
  return new Intl.NumberFormat("en-US", {
    style: "currency",
    currency,
  }).format((Number(cents) || 0) / 100);
}
