"use strict";

// Emulator-only demo backend used by the DNSGuard website:
// Gmail registration, mock checkout, demo access tokens, organization settings.
//
// Every callable refuses to run outside the Firebase Emulator Suite. No real
// payment is collected and the DEMO- tokens are not production licenses. The
// local SOC dashboard (dashboard/server.py) reads the same Firestore documents
// to decide whether a workspace may link the local DNS capture.

const { onCall, HttpsError } = require("firebase-functions/v2/https");
const { getAuth } = require("firebase-admin/auth");
const { FieldValue, getFirestore } = require("firebase-admin/firestore");
const { getSubscriptionAccess } = require("./productLogic");
const { MockPaymentProvider, DEMO_OUTCOMES } = require("./paymentProvider");
const { normalizeDomain } = require("./domain");
const {
  cleanText,
  createDemoKey,
  createInvoiceNumber,
  demoSubscriptionPeriod,
  getDemoPlan,
  getPlanPriceCents,
  isValidPassword,
  normalizeGmailAddress,
  normalizeUsername,
} = require("./demoLogic");

const paymentProvider = new MockPaymentProvider();
const MANAGER_ROLES = ["Owner", "Admin"];
const CHECKOUT_ACTIONS = ["checkout", "upgrade", "downgrade", "renew"];
// Payment methods offered at checkout. Billing is a sandbox: the provider
// approves these without charging anything. The test-* values force a declined
// or timed-out result for testing.
const PAYMENT_METHODS = ["card", "bank_transfer", "invoice"];

function db() {
  return getFirestore();
}

function requireLocalRuntime() {
  if (process.env.FUNCTIONS_EMULATOR !== "true") {
    throw new HttpsError("failed-precondition", "This demo service only runs in the local Firebase emulator.");
  }
}

function toDate(value) {
  if (!value) return null;
  if (typeof value.toDate === "function") return value.toDate();
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? null : parsed;
}

function createdAtMillis(record) {
  const created = toDate(record.createdAt);
  return created ? created.getTime() : 0;
}

// Returns { uid, orgId, role } for an active member holding one of `roles`.
async function requireMember(request, roles) {
  requireLocalRuntime();
  if (!request.auth) {
    throw new HttpsError("unauthenticated", "Sign in to continue.");
  }
  const uid = request.auth.uid;
  const userSnapshot = await db().collection("users").doc(uid).get();
  const orgId = userSnapshot.exists ? userSnapshot.data().orgId : null;
  if (typeof orgId !== "string" || !orgId) {
    throw new HttpsError("failed-precondition", "Your account is not linked to a workspace.");
  }
  const member = await db().collection("organizations").doc(orgId)
    .collection("members").doc(uid).get();
  if (!member.exists || member.data().active !== true) {
    throw new HttpsError("permission-denied", "You are not an active member of this workspace.");
  }
  const role = member.data().role;
  if (roles && !roles.includes(role)) {
    throw new HttpsError("permission-denied", "Your organization role cannot perform this action.");
  }
  return { uid, orgId, role };
}

function auditRecord(orgId, uid, action, details) {
  return {
    orgId,
    actorUid: uid,
    action,
    details,
    createdAt: FieldValue.serverTimestamp(),
  };
}

// ---------------------------------------------------------------------------
// Registration: Gmail address + username + password.
// ---------------------------------------------------------------------------
// The website sends { warmup: true } when the Register form or Checkout page
// opens, so the emulator starts the function while the customer is still typing
// (the first call of each function is several seconds slower than the rest).
function isWarmUp(request) {
  return Boolean(request.data && request.data.warmup === true);
}

// Opens the Firestore and Auth connections (their first use takes a few seconds)
// with harmless reads, so the customer's real request does not pay for it.
async function warmUp() {
  await Promise.all([
    db().collection("usernames").doc("warm-up").get().catch(() => {}),
    getAuth().getUserByEmail("warm-up@warm-up.invalid").catch(() => {}),
  ]);
  return { ok: true, warm: true };
}

exports.registerDemoAccount = onCall(async (request) => {
  requireLocalRuntime();
  if (isWarmUp(request)) return warmUp();
  const data = request.data || {};

  const email = normalizeGmailAddress(data.email);
  if (!email) {
    throw new HttpsError("invalid-argument", "Use a Gmail address (name@gmail.com) to register.");
  }
  const name = normalizeUsername(data.username);
  if (!name) {
    throw new HttpsError(
      "invalid-argument",
      "Username must be 3-30 characters: letters, numbers, dot, underscore, or hyphen.",
    );
  }
  if (!isValidPassword(data.password)) {
    throw new HttpsError("invalid-argument", "Password must be at least 12 characters and include a letter, a number, and a symbol.");
  }
  const organizationName =
    cleanText(data.organizationName, 100) || `${name.username}'s workspace`;

  const usernameRef = db().collection("usernames").doc(name.key);
  if ((await usernameRef.get()).exists) {
    throw new HttpsError("already-exists", "That username is already taken.");
  }

  let user;
  try {
    user = await getAuth().createUser({
      email,
      password: data.password,
      displayName: name.username,
    });
  } catch (error) {
    if (error && error.code === "auth/email-already-exists") {
      throw new HttpsError("already-exists", "This Gmail address is already registered. Please log in.");
    }
    if (error && error.code === "auth/invalid-password") {
      throw new HttpsError("invalid-argument", "Password must be at least 12 characters and include a letter, a number, and a symbol.");
    }
    throw error;
  }

  const organizationRef = db().collection("organizations").doc();
  try {
    await db().runTransaction(async (transaction) => {
      const taken = await transaction.get(usernameRef);
      if (taken.exists) {
        throw new HttpsError("already-exists", "That username is already taken.");
      }
      transaction.create(usernameRef, {
        uid: user.uid,
        username: name.username,
        createdAt: FieldValue.serverTimestamp(),
      });
      transaction.create(organizationRef, {
        name: organizationName,
        ownerId: user.uid,
        ownerUid: user.uid,
        status: "active",
        domain: "",
        domainStatus: "not_added",
        monitoringSuspended: false,
        demoOnly: true,
        createdAt: FieldValue.serverTimestamp(),
        updatedAt: FieldValue.serverTimestamp(),
      });
      transaction.create(organizationRef.collection("members").doc(user.uid), {
        uid: user.uid,
        email,
        username: name.username,
        fullName: name.username,
        role: "Owner",
        active: true,
        createdAt: FieldValue.serverTimestamp(),
      });
      transaction.create(db().collection("users").doc(user.uid), {
        uid: user.uid,
        email,
        username: name.username,
        usernameKey: name.key,
        fullName: name.username,
        companyName: organizationName,
        accountType: "customer",
        orgId: organizationRef.id,
        role: "Owner",
        createdAt: FieldValue.serverTimestamp(),
      });
      transaction.create(db().collection("audit_logs").doc(), auditRecord(
        organizationRef.id, user.uid, "account.registered", { username: name.username },
      ));
    });
  } catch (error) {
    // Do not leave a sign-in without a workspace behind.
    await getAuth().deleteUser(user.uid).catch(() => {});
    throw error;
  }

  return { ok: true, uid: user.uid, orgId: organizationRef.id, username: name.username };
});

// ---------------------------------------------------------------------------
// Mock checkout: records the payment test and, on success, the subscription,
// invoice, and DEMO- access token.
// ---------------------------------------------------------------------------
exports.runDemoCheckout = onCall(async (request) => {
  requireLocalRuntime();
  if (isWarmUp(request)) return warmUp();
  const { uid, orgId } = await requireMember(request, MANAGER_ROLES);
  const data = request.data || {};

  const plan = getDemoPlan(data.planId);
  if (!plan) {
    throw new HttpsError("invalid-argument", "Choose one of the available demo plans.");
  }
  const interval = data.interval || "monthly";
  if (interval !== "monthly" && interval !== "yearly") {
    throw new HttpsError("invalid-argument", "Choose monthly or yearly billing.");
  }
  const action = data.action || "checkout";
  if (!CHECKOUT_ACTIONS.includes(action)) {
    throw new HttpsError("invalid-argument", "Choose checkout, upgrade, downgrade, or renew.");
  }
  if (!PAYMENT_METHODS.includes(data.paymentMethod) && !DEMO_OUTCOMES.has(data.paymentMethod)) {
    throw new HttpsError("invalid-argument", "Choose one of the available payment methods.");
  }
  const billing = data.billingDetails || {};
  const billingDetails = {
    contactName: cleanText(billing.contactName, 120),
    companyName: cleanText(billing.companyName, 120),
    email: cleanText(billing.email, 254),
  };
  if (
    !billingDetails.contactName
    || !billingDetails.companyName
    || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(billingDetails.email)
  ) {
    throw new HttpsError("invalid-argument", "Enter a billing contact, organization, and a valid billing email.");
  }
  const amountCents = getPlanPriceCents(plan, interval);
  const payment = await paymentProvider.process(
    PAYMENT_METHODS.includes(data.paymentMethod) ? "test-success" : data.paymentMethod,
  );

  const paymentRecord = {
    orgId,
    planId: plan.id,
    planName: plan.name,
    interval,
    action,
    amountCents,
    currency: "USD",
    provider: "sandbox",
    paymentMethod: data.paymentMethod,
    result: payment.result,
    realPaymentCollected: false,
    createdBy: uid,
    createdAt: FieldValue.serverTimestamp(),
  };

  if (payment.result !== "succeeded_demo") {
    const batch = db().batch();
    batch.create(db().collection("payments").doc(), { ...paymentRecord, status: "demo_failed" });
    batch.create(db().collection("audit_logs").doc(), auditRecord(
      orgId, uid, "checkout.failed", { planId: plan.id, interval, result: payment.result },
    ));
    await batch.commit();
    return {
      outcome: payment.result,
      message: payment.result === "declined_demo"
        ? "The payment was declined. No subscription or access token was created."
        : "The payment timed out. No subscription or access token was created.",
      activationKey: null,
    };
  }

  const organizationRef = db().collection("organizations").doc(orgId);
  const now = new Date();
  const result = await db().runTransaction(async (transaction) => {
    const [organization, subscriptionsSnapshot, keysSnapshot] = await Promise.all([
      transaction.get(organizationRef),
      transaction.get(db().collection("subscriptions").where("orgId", "==", orgId)),
      transaction.get(db().collection("activation_keys").where("orgId", "==", orgId)),
    ]);
    if (!organization.exists) {
      throw new HttpsError("not-found", "This workspace no longer exists.");
    }
    // The free trial is once per workspace: otherwise it could be restarted forever, or
    // replace a paid plan that still has time left.
    if (amountCents === 0 && !subscriptionsSnapshot.empty) {
      throw new HttpsError(
        "failed-precondition",
        "The free trial is available once per workspace. Choose Pro or Enterprise to continue.",
      );
    }

    const current = subscriptionsSnapshot.docs
      .map((document) => ({ id: document.id, ...document.data() }))
      .filter((subscription) => getSubscriptionAccess(subscription, now).allowed)
      .sort((left, right) => createdAtMillis(right) - createdAtMillis(left))[0] || null;

    // A plan change or renewal keeps the same subscription document and
    // token, so a linked SOC capture stays linked.
    const renewFrom = current && current.planId === plan.id ? toDate(current.expiryDate) : null;
    const period = demoSubscriptionPeriod(plan, interval, { now, renewFrom });
    const subscriptionRef = current
      ? db().collection("subscriptions").doc(current.id)
      : db().collection("subscriptions").doc();
    const subscriptionFields = {
      orgId,
      planId: plan.id,
      planName: plan.name,
      interval,
      status: period.status,
      cancelAtPeriodEnd: false,
      amountCents,
      currency: "USD",
      expiryDate: period.expiryDate,
      demoOnly: true,
      updatedAt: FieldValue.serverTimestamp(),
    };
    if (current) {
      transaction.update(subscriptionRef, subscriptionFields);
    } else {
      transaction.create(subscriptionRef, {
        ...subscriptionFields,
        startDate: period.startDate,
        createdAt: FieldValue.serverTimestamp(),
      });
    }

    const keys = keysSnapshot.docs.map((document) => ({ id: document.id, ...document.data() }));
    const existingKey = keys
      .find((key) => key.status === "active" && key.subscriptionId === subscriptionRef.id);
    let activationKey = existingKey ? existingKey.key : null;
    let keyId = existingKey ? existingKey.id : null;
    if (!existingKey) {
      const keyRef = db().collection("activation_keys").doc();
      activationKey = createDemoKey();
      keyId = keyRef.id;
      transaction.create(keyRef, {
        orgId,
        subscriptionId: subscriptionRef.id,
        key: activationKey,
        status: "active",
        demoOnly: true,
        createdBy: uid,
        createdAt: FieldValue.serverTimestamp(),
      });
    }
    // One working token per workspace: tokens of older, ended subscriptions stop
    // being "active" so the SOC and the website never pick a stale one.
    keys
      .filter((key) => key.status === "active" && key.id !== keyId)
      .forEach((key) => transaction.update(db().collection("activation_keys").doc(key.id), {
        status: "replaced",
        replacedAt: FieldValue.serverTimestamp(),
        replacedBy: keyId,
      }));

    const invoiceRef = db().collection("invoices").doc();
    transaction.create(invoiceRef, {
      orgId,
      invoiceNumber: createInvoiceNumber(now),
      subscriptionId: subscriptionRef.id,
      planId: plan.id,
      planName: plan.name,
      interval,
      amountCents,
      currency: "USD",
      status: "demo_paid",
      billingDetails,
      demoOnly: true,
      createdAt: FieldValue.serverTimestamp(),
    });
    transaction.create(db().collection("payments").doc(), {
      ...paymentRecord,
      status: "demo_paid",
      subscriptionId: subscriptionRef.id,
      invoiceId: invoiceRef.id,
    });
    transaction.create(db().collection("audit_logs").doc(), auditRecord(
      orgId, uid, `subscription.${current ? action === "checkout" ? "changed" : action : "started"}`,
      { planId: plan.id, interval, subscriptionId: subscriptionRef.id, activationKeyId: keyId },
    ));

    return {
      subscriptionId: subscriptionRef.id,
      status: period.status,
      expiryDate: period.expiryDate.toISOString(),
      activationKey,
      keyIssued: !existingKey,
    };
  });

  return {
    outcome: "succeeded_demo",
    message: "Your subscription is active.",
    ...result,
  };
});

// ---------------------------------------------------------------------------
// Subscription and token management.
// ---------------------------------------------------------------------------
exports.manageDemoSubscription = onCall(async (request) => {
  const { uid, orgId } = await requireMember(request, MANAGER_ROLES);
  const data = request.data || {};
  if (data.action !== "cancel") {
    throw new HttpsError("invalid-argument", "Only cancellation is supported here.");
  }
  if (typeof data.subscriptionId !== "string" || !data.subscriptionId) {
    throw new HttpsError("invalid-argument", "Subscription is required.");
  }
  const subscriptionRef = db().collection("subscriptions").doc(data.subscriptionId);
  await db().runTransaction(async (transaction) => {
    const subscription = await transaction.get(subscriptionRef);
    if (!subscription.exists || subscription.data().orgId !== orgId) {
      throw new HttpsError("not-found", "Subscription not found in this workspace.");
    }
    if (!["Active", "Trialing", "Past due"].includes(subscription.data().status)) {
      throw new HttpsError("failed-precondition", "This subscription is not active.");
    }
    transaction.update(subscriptionRef, {
      status: "Cancelled",
      cancelAtPeriodEnd: true,
      cancelledAt: FieldValue.serverTimestamp(),
      updatedAt: FieldValue.serverTimestamp(),
    });
    transaction.create(db().collection("audit_logs").doc(), auditRecord(
      orgId, uid, "subscription.cancelled", { subscriptionId: subscriptionRef.id },
    ));
  });
  return { ok: true, status: "Cancelled", cancelAtPeriodEnd: true };
});

exports.revokeDemoActivationKey = onCall(async (request) => {
  const { uid, orgId } = await requireMember(request, MANAGER_ROLES);
  const keyId = request.data && request.data.keyId;
  if (typeof keyId !== "string" || !keyId) {
    throw new HttpsError("invalid-argument", "Access token is required.");
  }
  const keyRef = db().collection("activation_keys").doc(keyId);
  await db().runTransaction(async (transaction) => {
    const key = await transaction.get(keyRef);
    if (!key.exists || key.data().orgId !== orgId) {
      throw new HttpsError("not-found", "Access token not found in this workspace.");
    }
    transaction.update(keyRef, {
      status: "revoked",
      revokedAt: FieldValue.serverTimestamp(),
      revokedBy: uid,
    });
    transaction.create(db().collection("audit_logs").doc(), auditRecord(
      orgId, uid, "activation_key.revoked", { activationKeyId: keyId },
    ));
  });
  return { ok: true, status: "revoked" };
});

// ---------------------------------------------------------------------------
// Organization settings and simulated domain verification.
// ---------------------------------------------------------------------------
exports.updateDemoOrganization = onCall(async (request) => {
  const { uid, orgId } = await requireMember(request, MANAGER_ROLES);
  const data = request.data || {};
  const name = cleanText(data.name, 100);
  if (!name) {
    throw new HttpsError("invalid-argument", "Organization name is required.");
  }
  let domain;
  try {
    domain = normalizeDomain(data.domain);
  } catch (error) {
    throw new HttpsError("invalid-argument", error.message);
  }

  const organizationRef = db().collection("organizations").doc(orgId);
  return db().runTransaction(async (transaction) => {
    const organization = await transaction.get(organizationRef);
    if (!organization.exists) {
      throw new HttpsError("not-found", "This workspace no longer exists.");
    }
    const previous = organization.data();
    const domainChanged = (previous.domain || "") !== domain;
    const domainStatus = !domain
      ? "not_added"
      : domainChanged
        ? "pending_verification"
        : previous.domainStatus || "pending_verification";
    transaction.update(organizationRef, {
      name,
      domain,
      domainStatus,
      updatedAt: FieldValue.serverTimestamp(),
    });
    transaction.create(db().collection("audit_logs").doc(), auditRecord(
      orgId, uid, "organization.updated", { domainChanged },
    ));
    return { ok: true, name, domain, domainStatus };
  });
});

exports.simulateDemoDomainVerification = onCall(async (request) => {
  const { uid, orgId } = await requireMember(request, MANAGER_ROLES);
  const organizationRef = db().collection("organizations").doc(orgId);
  return db().runTransaction(async (transaction) => {
    const organization = await transaction.get(organizationRef);
    if (!organization.exists || !organization.data().domain) {
      throw new HttpsError("failed-precondition", "Save a primary domain before verifying it.");
    }
    transaction.update(organizationRef, {
      domainStatus: "verified_demo",
      domainVerifiedAt: FieldValue.serverTimestamp(),
      updatedAt: FieldValue.serverTimestamp(),
    });
    transaction.create(db().collection("audit_logs").doc(), auditRecord(
      orgId, uid, "domain.verified_demo", { domain: organization.data().domain, simulated: true },
    ));
    return { ok: true, domainStatus: "verified_demo" };
  });
});

// ---------------------------------------------------------------------------
// Reset: clears subscriptions, billing, tokens, and DNS demo records.
// Accounts, team roles, and audit history are kept.
// ---------------------------------------------------------------------------
exports.resetDemoData = onCall(async (request) => {
  const { uid, orgId } = await requireMember(request, ["Owner"]);
  if (!request.data || request.data.confirmation !== "RESET DEMO DATA") {
    throw new HttpsError("invalid-argument", "Type RESET DEMO DATA to confirm.");
  }
  const deleted = {};
  for (const name of [
    "subscriptions", "invoices", "payments", "activation_keys", "dns_results", "dns_alerts",
  ]) {
    const snapshot = await db().collection(name).where("orgId", "==", orgId).get();
    deleted[name] = snapshot.size;
    for (let index = 0; index < snapshot.docs.length; index += 400) {
      const batch = db().batch();
      snapshot.docs.slice(index, index + 400).forEach((document) => batch.delete(document.ref));
      await batch.commit();
    }
  }
  await db().collection("audit_logs").add(auditRecord(orgId, uid, "demo.reset", deleted));
  return { ok: true, deleted };
});
