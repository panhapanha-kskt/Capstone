export const PLANS = [
  {
    id: "starter",
    name: "Starter",
    monthlyPriceCents: 0,
    yearlyPriceCents: 0,
    maxDomains: 1,
    description: "For evaluating a single verified domain.",
    features: [
      "1 verified domain",
      "Local DNS monitoring workflow",
      "DNS anomaly detection overview",
      "Owner workspace access",
    ],
    sortOrder: 1,
  },
  {
    id: "pro",
    name: "Pro",
    monthlyPriceCents: 4900,
    yearlyPriceCents: 49000,
    maxDomains: 5,
    description: "For small security teams monitoring several domains.",
    features: [
      "Up to 5 verified domains",
      "Local DNS monitoring workflow",
      "Detection history and severity summaries",
      "Owner and Viewer roles",
    ],
    sortOrder: 2,
  },
  {
    id: "enterprise",
    name: "Enterprise",
    monthlyPriceCents: 12900,
    yearlyPriceCents: 129000,
    maxDomains: null,
    description: "For organizations with multiple monitored domains.",
    features: [
      "Unlimited verified domains",
      "Local DNS monitoring workflow",
      "Detection history and severity summaries",
      "Owner and Viewer roles",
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
