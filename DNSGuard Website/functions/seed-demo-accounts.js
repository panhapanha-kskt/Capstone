"use strict";

const { initializeApp } = require("firebase-admin/app");
const { getAuth } = require("firebase-admin/auth");
const { getFirestore, FieldValue } = require("firebase-admin/firestore");

if (
  !process.env.FIREBASE_AUTH_EMULATOR_HOST ||
  !process.env.FIRESTORE_EMULATOR_HOST
) {
  throw new Error(
    "Demo accounts may only be seeded when both Firebase emulators are running.",
  );
}

initializeApp({ projectId: process.env.GCLOUD_PROJECT || "dnsguard-9e0e1" });

const auth = getAuth();
const db = getFirestore();

const plans = [
  {
    id: "free-demo",
    name: "Free Demo",
    monthlyPriceCents: 0,
    yearlyPriceCents: 0,
    description: "Explore the local DNSGuard demo.",
    features: [
      "DNS query overview",
      "Sample or local detection results",
      "14-day demo trial · one primary domain",
      "No production activation",
    ],
    active: true,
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
    active: true,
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
    active: true,
    sortOrder: 3,
  },
];

const demoAccounts = [
  {
    email: "owner@demo.dnsguard.local",
    password: "DemoOwner!2026",
    fullName: "Demo Owner",
    role: "Owner",
  },
  {
    email: "admin@demo.dnsguard.local",
    password: "DemoAdmin!2026",
    fullName: "Demo Admin",
    role: "Admin",
  },
  {
    email: "viewer@demo.dnsguard.local",
    password: "DemoViewer!2026",
    fullName: "Demo Viewer",
    role: "Viewer",
  },
];

async function ensureUser(account) {
  try {
    const user = await auth.getUserByEmail(account.email);
    return await auth.updateUser(user.uid, {
      password: account.password,
      displayName: account.fullName,
      emailVerified: true,
      disabled: false,
    });
  } catch (error) {
    if (error.code !== "auth/user-not-found") throw error;
    return auth.createUser({
      email: account.email,
      password: account.password,
      displayName: account.fullName,
      emailVerified: true,
    });
  }
}

async function seed() {
  const organizationId = "dnsguard-demo-organization";
  const organizationRef = db.collection("organizations").doc(organizationId);
  const accounts = [];

  for (const account of demoAccounts) {
    const user = await ensureUser(account);
    accounts.push({ ...account, uid: user.uid });
  }

  const batch = db.batch();
  batch.set(
    organizationRef,
    {
      name: "DNSGuard Demo Organization",
      ownerId: accounts[0].uid,
      demoOnly: true,
      createdAt: FieldValue.serverTimestamp(),
      updatedAt: FieldValue.serverTimestamp(),
    },
    { merge: true },
  );

  for (const account of accounts) {
    batch.set(
      db.collection("users").doc(account.uid),
      {
        uid: account.uid,
        fullName: account.fullName,
        companyName: "DNSGuard Demo Organization",
        email: account.email,
        accountType: "customer",
        orgId: organizationId,
        createdAt: FieldValue.serverTimestamp(),
      },
      { merge: true },
    );
    batch.set(
      organizationRef.collection("members").doc(account.uid),
      {
        uid: account.uid,
        email: account.email,
        fullName: account.fullName,
        role: account.role,
        active: true,
        createdAt: FieldValue.serverTimestamp(),
      },
      { merge: true },
    );
  }

  for (const plan of plans) {
    batch.set(db.collection("plans").doc(plan.id), plan, { merge: true });
  }

  await batch.commit();
  console.log("Seeded Firebase Emulator demo accounts and plans:");
  for (const account of accounts) {
    console.log(`${account.role}: ${account.email} / ${account.password}`);
  }
}

seed().catch((error) => {
  console.error("Could not seed demo accounts:", error);
  process.exitCode = 1;
});
