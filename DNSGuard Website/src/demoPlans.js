export const DEMO_PLANS = [
  {
    id: "free-demo",
    name: "Free Trial",
    monthlyPriceCents: 0,
    yearlyPriceCents: 0,
    description: "Try DNSGuard with your own workspace for 14 days.",
    features: [
      "14-day trial · one primary domain",
      "SOC console access token",
      "DNS query overview",
      "Input Domain",
    ],
    sortOrder: 1,
  },
  {
    id: "pro",
    name: "Pro",
    monthlyPriceCents: 4900,
    yearlyPriceCents: 49000,
    description: "For growing security teams.",
    features: [
      "Everything in Free Trial",
      "DNS tunneling detection alerts",
      "Threat breakdown and activity history",
      "Invoices and billing history",
    ],
    sortOrder: 2,
  },
  {
    id: "enterprise",
    name: "Enterprise",
    monthlyPriceCents: 12900,
    yearlyPriceCents: 129000,
    description: "For larger environments and teams.",
    features: [
      "Everything in Pro",
      "Organization team roles",
      "Yearly billing option",
      "Priority workspace support",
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
