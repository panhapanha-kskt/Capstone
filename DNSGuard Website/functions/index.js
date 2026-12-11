"use strict";

const crypto = require("node:crypto");
const dns = require("node:dns").promises;
const { onCall, HttpsError } = require("firebase-functions/v2/https");
const { setGlobalOptions } = require("firebase-functions/v2");
const { initializeApp } = require("firebase-admin/app");
const { getAuth } = require("firebase-admin/auth");
const { FieldValue, getFirestore } = require("firebase-admin/firestore");
const {
  PLAN_CATALOG,
  addBillingPeriod,
  canAddDomain,
  createActivationKey,
  getSubscriptionAccess,
  hashActivationKey,
  isValidRequestId,
} = require("./productLogic");
const { normalizeGmailAddress } = require("./demoLogic");

// Same region the website calls (src/firebase.js) and Firestore uses.
setGlobalOptions({ region: "asia-southeast1" });

initializeApp();
const db = getFirestore();

function requireLocalRuntime() {
  if (process.env.FUNCTIONS_EMULATOR !== "true") {
    throw new HttpsError("failed-precondition", "This service is configured for local use only.");
  }
}

function requireAuth(request) {
  requireLocalRuntime();
  if (!request.auth) {
    throw new HttpsError("unauthenticated", "Sign in to continue.");
  }
  return request.auth.uid;
}

function requireString(value, field, maxLength) {
  if (typeof value !== "string" || !value.trim() || value.length > maxLength) {
    throw new HttpsError("invalid-argument", `${field} is required and must be at most ${maxLength} characters.`);
  }
  return value.trim();
}

function requireOrganizationId(uid) {
  return db.collection("users").doc(uid).get().then((snapshot) => {
    const orgId = snapshot.exists ? snapshot.data().orgId : null;
    if (typeof orgId !== "string" || !orgId) {
      throw new HttpsError("failed-precondition", "Create or join an organization first.");
    }
    return orgId;
  });
}

async function requireOwner(uid) {
  const orgId = await requireOrganizationId(uid);
  const member = await db.collection("organizations").doc(orgId)
    .collection("members").doc(uid).get();
  if (!member.exists || member.data().active === false || member.data().role !== "Owner") {
    throw new HttpsError("permission-denied", "Organization owner access is required.");
  }
  return orgId;
}

async function requireOrganizationMember(uid) {
  const orgId = await requireOrganizationId(uid);
  const member = await db.collection("organizations").doc(orgId)
    .collection("members").doc(uid).get();
  if (!member.exists || member.data().active === false) {
    throw new HttpsError("permission-denied", "You are not an active organization member.");
  }
  return { orgId, role: member.data().role };
}

async function requirePlatformAdmin(uid) {
  const admin = await db.collection("admins").doc(uid).get();
  if (!admin.exists || admin.data().active === false) {
    throw new HttpsError("permission-denied", "Platform administrator access is required.");
  }
}

function addAudit(transaction, orgId, uid, action, details) {
  transaction.create(db.collection("audit_logs").doc(), {
    orgId,
    actorUid: uid,
    action,
    details,
    createdAt: FieldValue.serverTimestamp(),
  });
}

function stableDomainId(domain) {
  return crypto.createHash("sha256").update(domain).digest("hex");
}

function stableOperationId(orgId, requestId) {
  return crypto.createHash("sha256").update(`${orgId}:${requestId}`).digest("hex");
}

function normalizeDomain(value) {
  const domain = requireString(value, "Domain", 253)
    .toLowerCase()
    .replace(/\.$/, "");
  const labels = domain.split(".");
  if (labels.length < 2 || labels.some((label) => (
    !label || label.length > 63 ||
    !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label)
  ))) {
    throw new HttpsError("invalid-argument", "Enter a valid fully qualified domain name.");
  }
  return domain;
}

async function getOrganizationSubscriptions(orgId) {
  const snapshot = await db.collection("subscriptions").where("orgId", "==", orgId).get();
  return snapshot.docs.map((document) => ({ id: document.id, ...document.data() }));
}

async function findCurrentSubscription(orgId, now = new Date()) {
  const subscriptions = await getOrganizationSubscriptions(orgId);
  return subscriptions
    .filter((subscription) => getSubscriptionAccess(subscription, now).allowed)
    .sort((left, right) => {
      const leftDate = left.createdAt && left.createdAt.toDate
        ? left.createdAt.toDate().getTime() : 0;
      const rightDate = right.createdAt && right.createdAt.toDate
        ? right.createdAt.toDate().getTime() : 0;
      return rightDate - leftDate;
    })[0] || null;
}

async function getCatalogPlan(planId) {
  const plan = PLAN_CATALOG.find((item) => item.id === planId);
  if (!plan) {
    throw new HttpsError("invalid-argument", "Choose a valid subscription plan.");
  }
  return plan;
}

exports.bootstrapOrganization = onCall(async (request) => {
  const uid = requireAuth(request);
  const user = await getAuth().getUser(uid);
  const displayName = requireString(
    request.data && request.data.organizationName || user.displayName || user.email || "My organization",
    "Organization name",
    100,
  );
  const userRef = db.collection("users").doc(uid);
  const existingUser = await userRef.get();
  if (existingUser.exists && existingUser.data().orgId) {
    const orgId = existingUser.data().orgId;
    const membership = await db.collection("organizations").doc(orgId)
      .collection("members").doc(uid).get();
    if (membership.exists && membership.data().active !== false) {
      return { ok: true, orgId, existing: true };
    }
    throw new HttpsError("permission-denied", "Your saved organization membership is inactive.");
  }

  // New workspaces are created by registerDemoAccount, which only accepts Gmail.
  if (!normalizeGmailAddress(user.email)) {
    throw new HttpsError("permission-denied", "Register with a Gmail address to create a workspace.");
  }

  const organizationRef = db.collection("organizations").doc();
  const batch = db.batch();
  batch.set(organizationRef, {
    name: displayName,
    ownerUid: uid,
    status: "active",
    createdAt: FieldValue.serverTimestamp(),
    updatedAt: FieldValue.serverTimestamp(),
  });
  batch.set(organizationRef.collection("members").doc(uid), {
    uid,
    email: user.email || null,
    role: "Owner",
    active: true,
    createdAt: FieldValue.serverTimestamp(),
  });
  batch.set(userRef, {
    uid,
    email: user.email || null,
    displayName: user.displayName || null,
    orgId: organizationRef.id,
    role: "Owner",
    updatedAt: FieldValue.serverTimestamp(),
  }, { merge: true });
  PLAN_CATALOG.forEach((plan) => {
    batch.set(db.collection("plans").doc(plan.id), {
      ...plan,
      updatedAt: FieldValue.serverTimestamp(),
    }, { merge: true });
  });
  await batch.commit();
  return { ok: true, orgId: organizationRef.id, existing: false };
});

exports.activateSubscription = onCall(async (request) => {
  const uid = requireAuth(request);
  const orgId = await requireOwner(uid);
  const data = request.data || {};
  const action = data.action || "buy";
  if (!["buy", "upgrade", "downgrade", "renew"].includes(action)) {
    throw new HttpsError("invalid-argument", "Choose buy, upgrade, downgrade, or renew.");
  }
  const requestId = requireString(data.requestId, "Request ID", 80);
  if (!isValidRequestId(requestId)) {
    throw new HttpsError("invalid-argument", "Request ID must be a UUID or 16-64 safe characters.");
  }
  const plan = await getCatalogPlan(requireString(data.planId, "Plan", 30));
  const interval = data.interval || "monthly";
  if (!["monthly", "yearly"].includes(interval)) {
    throw new HttpsError("invalid-argument", "Choose monthly or yearly billing.");
  }

  const rawKey = createActivationKey();
  const keyId = crypto.randomUUID();
  const keyHash = hashActivationKey(rawKey);
  const operationRef = db.collection("subscription_operations")
    .doc(stableOperationId(orgId, requestId));
  const subscriptionRef = db.collection("subscriptions").doc();
  const keyRef = db.collection("activation_keys").doc(keyId);
  const secretRef = db.collection("activation_key_secrets").doc(keyId);
  const auditRef = db.collection("audit_logs").doc();
  const now = new Date();
  const endsAt = addBillingPeriod(now, interval);

  const result = await db.runTransaction(async (transaction) => {
    const [operation, subscriptionsSnapshot, organizationSnapshot] = await Promise.all([
      transaction.get(operationRef),
      transaction.get(db.collection("subscriptions").where("orgId", "==", orgId)),
      transaction.get(db.collection("organizations").doc(orgId)),
    ]);
    if (operation.exists) {
      const saved = operation.data();
      return {
        ok: true,
        duplicate: true,
        subscriptionId: saved.subscriptionId,
        status: "Active",
        activationKey: null,
        keyIssued: false,
        message: "This request was already completed. The activation key is only shown once.",
      };
    }
    if (!organizationSnapshot.exists || organizationSnapshot.data().status === "suspended") {
      throw new HttpsError("failed-precondition", "This organization is suspended.");
    }

    const subscriptions = subscriptionsSnapshot.docs
      .map((document) => ({ id: document.id, ...document.data() }))
      .sort((left, right) => {
        const leftDate = left.createdAt && left.createdAt.toDate
          ? left.createdAt.toDate().getTime() : 0;
        const rightDate = right.createdAt && right.createdAt.toDate
          ? right.createdAt.toDate().getTime() : 0;
        return rightDate - leftDate;
      });
    const current = subscriptions.find((subscription) => (
      getSubscriptionAccess(subscription, now).allowed
    )) || null;
    const latest = subscriptions[0] || null;

    if (action === "buy" && current) {
      throw new HttpsError("failed-precondition", "An active subscription already exists.");
    }
    if ((action === "upgrade" || action === "downgrade") && !current) {
      throw new HttpsError("failed-precondition", "An active subscription is required to change plans.");
    }
    if (action === "renew" && latest && latest.planId !== plan.id) {
      throw new HttpsError("failed-precondition", "Renew the current plan; use upgrade or downgrade to change plans.");
    }
    if (action === "upgrade" || action === "downgrade") {
      const currentPlan = PLAN_CATALOG.find((item) => item.id === current.planId);
      if (!currentPlan) {
        throw new HttpsError("failed-precondition", "The current subscription plan is unavailable.");
      }
      if (action === "upgrade" && plan.monthlyPriceCents <= currentPlan.monthlyPriceCents) {
        throw new HttpsError("invalid-argument", "Choose a higher-priced plan to upgrade.");
      }
      if (action === "downgrade" && plan.monthlyPriceCents >= currentPlan.monthlyPriceCents) {
        throw new HttpsError("invalid-argument", "Choose a lower-priced plan to downgrade.");
      }
    }

    const periodStart = action === "renew" && latest && latest.expiryDate &&
      latest.expiryDate.toDate && latest.expiryDate.toDate() > now
      ? latest.expiryDate.toDate() : now;
    const periodEnd = addBillingPeriod(periodStart, interval);
    if (current) {
      transaction.update(db.collection("subscriptions").doc(current.id), {
        status: "Cancelled",
        cancelAtPeriodEnd: false,
        replacedAt: FieldValue.serverTimestamp(),
        updatedAt: FieldValue.serverTimestamp(),
      });
    }
    transaction.create(subscriptionRef, {
      orgId,
      planId: plan.id,
      planName: plan.name,
      interval,
      status: "Active",
      cancelAtPeriodEnd: false,
      amountCents: interval === "yearly" ? plan.yearlyPriceCents : plan.monthlyPriceCents,
      currency: "USD",
      startDate: periodStart,
      expiryDate: periodEnd,
      createdAt: FieldValue.serverTimestamp(),
      updatedAt: FieldValue.serverTimestamp(),
    });
    transaction.create(keyRef, {
      orgId,
      subscriptionId: subscriptionRef.id,
      status: "active",
      lastFour: rawKey.slice(-4),
      createdAt: FieldValue.serverTimestamp(),
      createdBy: uid,
    });
    transaction.create(secretRef, {
      orgId,
      keyHash,
      activationKeyId: keyId,
      status: "active",
      createdAt: FieldValue.serverTimestamp(),
    });
    transaction.create(operationRef, {
      orgId,
      requestId,
      action,
      planId: plan.id,
      interval,
      subscriptionId: subscriptionRef.id,
      activationKeyId: keyId,
      createdAt: FieldValue.serverTimestamp(),
    });
    transaction.create(auditRef, {
      orgId,
      actorUid: uid,
      action: `subscription.${action}`,
      details: {
        planId: plan.id,
        interval,
        subscriptionId: subscriptionRef.id,
        activationKeyId: keyId,
        paymentCollected: false,
        note: "No payment collected",
      },
      createdAt: FieldValue.serverTimestamp(),
    });
    return {
      ok: true,
      duplicate: false,
      subscriptionId: subscriptionRef.id,
      status: "Active",
      activationKey: rawKey,
      keyIssued: true,
      message: "Subscription activated. No payment was collected. Save this activation key now.",
      expiryDate: periodEnd.toISOString(),
    };
  });
  return result;
});

exports.cancelSubscription = onCall(async (request) => {
  const uid = requireAuth(request);
  const orgId = await requireOwner(uid);
  const subscription = await findCurrentSubscription(orgId);
  if (!subscription) {
    throw new HttpsError("failed-precondition", "There is no active subscription to cancel.");
  }
  const ref = db.collection("subscriptions").doc(subscription.id);
  await db.runTransaction(async (transaction) => {
    const current = await transaction.get(ref);
    if (!current.exists || !getSubscriptionAccess(current.data()).allowed) {
      throw new HttpsError("failed-precondition", "The subscription is no longer active.");
    }
    transaction.update(ref, {
      cancelAtPeriodEnd: true,
      updatedAt: FieldValue.serverTimestamp(),
    });
    addAudit(transaction, orgId, uid, "subscription.cancel_scheduled", {
      subscriptionId: subscription.id,
      effectiveAt: current.data().expiryDate || null,
      paymentCollected: false,
    });
  });
  return { ok: true, status: "Cancelled", effectiveAt: subscription.expiryDate || null };
});

exports.addDomain = onCall(async (request) => {
  const uid = requireAuth(request);
  const orgId = await requireOwner(uid);
  const domain = normalizeDomain(request.data && request.data.domain);
  const domainId = stableDomainId(domain);
  const token = crypto.randomBytes(24).toString("base64url");
  const recordName = `_dnsguard-verification.${domain}`;
  const recordValue = `dnsguard-verification=${token}`;
  const domainRef = db.collection("domains").doc(domainId);
  const subscriptionQuery = db.collection("subscriptions").where("orgId", "==", orgId);

  const result = await db.runTransaction(async (transaction) => {
    const [organization, domainDocuments, subscriptionsSnapshot] = await Promise.all([
      transaction.get(db.collection("organizations").doc(orgId)),
      transaction.get(db.collection("domains").where("orgId", "==", orgId)),
      transaction.get(subscriptionQuery),
    ]);
    if (!organization.exists || organization.data().status === "suspended") {
      throw new HttpsError("failed-precondition", "This organization is suspended.");
    }
    const subscription = subscriptionsSnapshot.docs
      .map((document) => ({ id: document.id, ...document.data() }))
      .filter((item) => getSubscriptionAccess(item).allowed)
      .sort((left, right) => {
        const leftDate = left.createdAt && left.createdAt.toDate
          ? left.createdAt.toDate().getTime() : 0;
        const rightDate = right.createdAt && right.createdAt.toDate
          ? right.createdAt.toDate().getTime() : 0;
        return rightDate - leftDate;
      })[0];
    if (!subscription) {
      throw new HttpsError("failed-precondition", "An active subscription is required to add a domain.");
    }
    const plan = PLAN_CATALOG.find((item) => item.id === subscription.planId);
    if (!plan) {
      throw new HttpsError("failed-precondition", "The subscription plan is unavailable.");
    }
    const activeDomains = domainDocuments.docs
      .map((document) => document.data())
      .filter((item) => item.status !== "removed");
    const alreadyAdded = activeDomains.some((item) => item.domain === domain);
    if (!alreadyAdded && !canAddDomain(plan.maxDomains, activeDomains.length)) {
      throw new HttpsError("resource-exhausted", `Your ${plan.name} plan allows ${plan.maxDomains} domain(s).`);
    }
    const current = await transaction.get(domainRef);
    if (current.exists && current.data().status !== "removed") {
      throw new HttpsError("already-exists", "This domain is already in your organization.");
    }
    transaction.set(domainRef, {
      orgId,
      domain,
      status: "pending_verification",
      verificationRecordName: recordName,
      verificationRecordValue: recordValue,
      verificationToken: token,
      addedBy: uid,
      createdAt: FieldValue.serverTimestamp(),
      updatedAt: FieldValue.serverTimestamp(),
    });
    addAudit(transaction, orgId, uid, "domain.added", { domain, domainId });
    return { domainId, domain, status: "pending_verification", recordName, recordValue };
  });
  return result;
});

exports.verifyDomain = onCall(async (request) => {
  const uid = requireAuth(request);
  const { orgId } = await requireOrganizationMember(uid);
  const domainId = requireString(request.data && request.data.domainId, "Domain ID", 128);
  const domainRef = db.collection("domains").doc(domainId);
  const snapshot = await domainRef.get();
  if (!snapshot.exists || snapshot.data().orgId !== orgId || snapshot.data().status === "removed") {
    throw new HttpsError("not-found", "Domain not found in your organization.");
  }
  const domainData = snapshot.data();
  if (domainData.status === "verified") {
    return { ok: true, domainId, domain: domainData.domain, status: "verified", alreadyVerified: true };
  }

  let records;
  try {
    records = await dns.resolveTxt(domainData.verificationRecordName);
  } catch (error) {
    if (["ENODATA", "ENOTFOUND", "ESERVFAIL", "ETIMEOUT", "ECONNREFUSED"].includes(error.code)) {
      throw new HttpsError(
        "failed-precondition",
        `The required TXT record was not found. Add ${domainData.verificationRecordValue} at ${domainData.verificationRecordName} and try again.`,
      );
    }
    throw new HttpsError("internal", `DNS TXT lookup failed: ${error.message}`);
  }
  const expected = domainData.verificationRecordValue;
  const matches = records.some((record) => record.join("") === expected);
  if (!matches) {
    throw new HttpsError(
      "failed-precondition",
      `The required TXT record was not found. Add ${expected} at ${domainData.verificationRecordName} and try again.`,
    );
  }

  await db.runTransaction(async (transaction) => {
    const current = await transaction.get(domainRef);
    if (!current.exists || current.data().orgId !== orgId || current.data().status === "removed") {
      throw new HttpsError("not-found", "Domain was removed before verification completed.");
    }
    transaction.update(domainRef, {
      status: "verified",
      verifiedAt: FieldValue.serverTimestamp(),
      updatedAt: FieldValue.serverTimestamp(),
    });
    addAudit(transaction, orgId, uid, "domain.verified", {
      domain: domainData.domain,
      domainId,
      verificationMethod: "dns_txt",
    });
  });
  return { ok: true, domainId, domain: domainData.domain, status: "verified" };
});

exports.removeDomain = onCall(async (request) => {
  const uid = requireAuth(request);
  const orgId = await requireOwner(uid);
  const domainId = requireString(request.data && request.data.domainId, "Domain ID", 128);
  const domainRef = db.collection("domains").doc(domainId);
  await db.runTransaction(async (transaction) => {
    const domain = await transaction.get(domainRef);
    if (!domain.exists || domain.data().orgId !== orgId || domain.data().status === "removed") {
      throw new HttpsError("not-found", "Domain not found in your organization.");
    }
    transaction.update(domainRef, {
      status: "removed",
      removedAt: FieldValue.serverTimestamp(),
      removedBy: uid,
      updatedAt: FieldValue.serverTimestamp(),
    });
    addAudit(transaction, orgId, uid, "domain.removed", {
      domain: domain.data().domain,
      domainId,
    });
  });
  return { ok: true, status: "removed" };
});

exports.revokeActivationKey = onCall(async (request) => {
  const uid = requireAuth(request);
  const orgId = await requireOwner(uid);
  const keyId = requireString(request.data && request.data.keyId, "Activation key ID", 128);
  const keyRef = db.collection("activation_keys").doc(keyId);
  const secretRef = db.collection("activation_key_secrets").doc(keyId);
  await db.runTransaction(async (transaction) => {
    const [key, secret] = await Promise.all([
      transaction.get(keyRef),
      transaction.get(secretRef),
    ]);
    if (!key.exists || key.data().orgId !== orgId) {
      throw new HttpsError("not-found", "Activation key not found.");
    }
    if (key.data().status !== "active") {
      throw new HttpsError("failed-precondition", "This activation key is not active.");
    }
    transaction.update(keyRef, {
      status: "revoked",
      revokedAt: FieldValue.serverTimestamp(),
      revokedBy: uid,
    });
    if (secret.exists) {
      transaction.update(secretRef, {
        status: "revoked",
        revokedAt: FieldValue.serverTimestamp(),
      });
    }
    addAudit(transaction, orgId, uid, "activation_key.revoked", { keyId });
  });
  return { ok: true, status: "revoked" };
});

exports.regenerateActivationKey = onCall(async (request) => {
  const uid = requireAuth(request);
  const orgId = await requireOwner(uid);
  const rawKey = createActivationKey();
  const keyId = crypto.randomUUID();
  const keyRef = db.collection("activation_keys").doc(keyId);
  const secretRef = db.collection("activation_key_secrets").doc(keyId);
  const keySnapshot = await db.collection("activation_keys").where("orgId", "==", orgId).get();
  const activeKey = keySnapshot.docs.find((document) => document.data().status === "active");
  if (!activeKey) {
    throw new HttpsError("failed-precondition", "No active activation key exists to regenerate.");
  }
  const subscriptionId = activeKey.data().subscriptionId;

  await db.runTransaction(async (transaction) => {
    const [oldKey, organization, subscription] = await Promise.all([
      transaction.get(activeKey.ref),
      transaction.get(db.collection("organizations").doc(orgId)),
      transaction.get(db.collection("subscriptions").doc(subscriptionId)),
    ]);
    if (!oldKey.exists || oldKey.data().status !== "active") {
      throw new HttpsError("failed-precondition", "The activation key changed; refresh and try again.");
    }
    if (!organization.exists || organization.data().status === "suspended" ||
      !subscription.exists || !getSubscriptionAccess(subscription.data()).allowed) {
      throw new HttpsError("failed-precondition", "An active organization subscription is required.");
    }
    transaction.update(activeKey.ref, {
      status: "revoked",
      revokedAt: FieldValue.serverTimestamp(),
      revokedBy: uid,
    });
    const oldSecret = db.collection("activation_key_secrets").doc(activeKey.id);
    transaction.set(oldSecret, {
      status: "revoked",
      revokedAt: FieldValue.serverTimestamp(),
    }, { merge: true });
    transaction.create(keyRef, {
      orgId,
      subscriptionId,
      status: "active",
      lastFour: rawKey.slice(-4),
      createdAt: FieldValue.serverTimestamp(),
      createdBy: uid,
    });
    transaction.create(secretRef, {
      orgId,
      keyHash: hashActivationKey(rawKey),
      activationKeyId: keyId,
      status: "active",
      createdAt: FieldValue.serverTimestamp(),
    });
    addAudit(transaction, orgId, uid, "activation_key.regenerated", {
      previousKeyId: activeKey.id,
      keyId,
    });
  });
  return {
    ok: true,
    keyId,
    activationKey: rawKey,
    message: "Save this activation key now. It cannot be shown again.",
  };
});
exports.addViewer = onCall(async (request) => {
  const uid = requireAuth(request);
  const orgId = await requireOwner(uid);
  const email = requireString(request.data && request.data.email, "Email", 254).toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    throw new HttpsError("invalid-argument", "Enter a valid email address.");
  }
  let user;
  try {
    user = await getAuth().getUserByEmail(email);
  } catch (error) {
    if (error.code === "auth/user-not-found") {
      throw new HttpsError("not-found", "That person must create an account before being added.");
    }
    throw error;
  }
  if (user.uid === uid) {
    throw new HttpsError("invalid-argument", "The organization owner is already a member.");
  }
  const memberRef = db.collection("organizations").doc(orgId).collection("members").doc(user.uid);
  const userRef = db.collection("users").doc(user.uid);
  await db.runTransaction(async (transaction) => {
    const [member, profile] = await Promise.all([
      transaction.get(memberRef),
      transaction.get(userRef),
    ]);
    if (profile.exists && profile.data().orgId && profile.data().orgId !== orgId) {
      throw new HttpsError("failed-precondition", "This account already belongs to another organization.");
    }
    transaction.set(memberRef, {
      uid: user.uid,
      email,
      role: "Viewer",
      active: true,
      createdAt: member.exists ? member.data().createdAt : FieldValue.serverTimestamp(),
      updatedAt: FieldValue.serverTimestamp(),
    }, { merge: true });
    transaction.set(userRef, {
      uid: user.uid,
      email,
      displayName: user.displayName || null,
      orgId,
      role: "Viewer",
      updatedAt: FieldValue.serverTimestamp(),
    }, { merge: true });
    addAudit(transaction, orgId, uid, "team.viewer_added", { memberUid: user.uid, email });
  });
  return { ok: true, memberUid: user.uid, role: "Viewer" };
});

exports.removeViewer = onCall(async (request) => {
  const uid = requireAuth(request);
  const orgId = await requireOwner(uid);
  const memberUid = requireString(request.data && request.data.memberUid, "Member UID", 128);
  const memberRef = db.collection("organizations").doc(orgId).collection("members").doc(memberUid);
  await db.runTransaction(async (transaction) => {
    const member = await transaction.get(memberRef);
    if (!member.exists || member.data().role !== "Viewer" || member.data().active === false) {
      throw new HttpsError("not-found", "Active viewer not found.");
    }
    transaction.update(memberRef, {
      active: false,
      removedAt: FieldValue.serverTimestamp(),
      removedBy: uid,
    });
    addAudit(transaction, orgId, uid, "team.viewer_removed", { memberUid });
  });
  return { ok: true };
});

exports.submitContactRequest = onCall(async (request) => {
  requireLocalRuntime();
  const data = request.data || {};
  const name = requireString(data.name, "Name", 100);
  const email = requireString(data.email, "Email", 254).toLowerCase();
  const message = requireString(data.message, "Message", 3000);
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    throw new HttpsError("invalid-argument", "Enter a valid email address.");
  }
  const ref = db.collection("contact_requests").doc();
  await ref.create({
    name,
    email,
    message,
    status: "new",
    createdAt: FieldValue.serverTimestamp(),
  });
  return { ok: true, message: "Your message has been received." };
});

exports.adminListOrganizations = onCall(async (request) => {
  const uid = requireAuth(request);
  await requirePlatformAdmin(uid);
  const snapshot = await db.collection("organizations").get();
  const organizations = await Promise.all(snapshot.docs.map(async (document) => {
    const [subscriptions, domains, sensors] = await Promise.all([
      db.collection("subscriptions").where("orgId", "==", document.id).get(),
      db.collection("domains").where("orgId", "==", document.id).get(),
      db.collection("sensors").where("orgId", "==", document.id).get(),
    ]);
    const current = subscriptions.docs
      .map((item) => item.data())
      .find((item) => getSubscriptionAccess(item).allowed) || null;
    return {
      id: document.id,
      name: document.data().name || "Organization",
      status: document.data().status || "active",
      subscription: current ? {
        planId: current.planId,
        planName: current.planName,
        status: current.status,
        expiryDate: current.expiryDate || null,
      } : null,
      domainCount: domains.docs.filter((item) => item.data().status !== "removed").length,
      sensorCount: sensors.size,
    };
  }));
  return { organizations };
});

exports.adminSetOrganizationStatus = onCall(async (request) => {
  const uid = requireAuth(request);
  await requirePlatformAdmin(uid);
  const orgId = requireString(request.data && request.data.orgId, "Organization ID", 128);
  const status = request.data && request.data.status;
  if (!["active", "suspended"].includes(status)) {
    throw new HttpsError("invalid-argument", "Status must be active or suspended.");
  }
  const organizationRef = db.collection("organizations").doc(orgId);
  await db.runTransaction(async (transaction) => {
    const organization = await transaction.get(organizationRef);
    if (!organization.exists) {
      throw new HttpsError("not-found", "Organization not found.");
    }
    transaction.update(organizationRef, {
      status,
      updatedAt: FieldValue.serverTimestamp(),
      suspendedAt: status === "suspended" ? FieldValue.serverTimestamp() : null,
      suspendedBy: status === "suspended" ? uid : null,
    });
    addAudit(transaction, orgId, uid, status === "suspended" ? "organization.suspended" : "organization.reactivated", {});
  });
  return { ok: true, status };
});

exports.adminReactivateSubscription = onCall(async (request) => {
  const uid = requireAuth(request);
  await requirePlatformAdmin(uid);
  const subscriptionId = requireString(request.data && request.data.subscriptionId, "Subscription ID", 128);
  const ref = db.collection("subscriptions").doc(subscriptionId);
  const result = await db.runTransaction(async (transaction) => {
    const subscription = await transaction.get(ref);
    if (!subscription.exists) {
      throw new HttpsError("not-found", "Subscription not found.");
    }
    const data = subscription.data();
    const plan = PLAN_CATALOG.find((item) => item.id === data.planId);
    if (!plan) {
      throw new HttpsError("failed-precondition", "Subscription plan not found.");
    }
    const end = addBillingPeriod(new Date(), data.interval === "yearly" ? "yearly" : "monthly");
    transaction.update(ref, {
      status: "Active",
      cancelAtPeriodEnd: false,
      startDate: new Date(),
      expiryDate: end,
      updatedAt: FieldValue.serverTimestamp(),
    });
    addAudit(transaction, data.orgId, uid, "subscription.admin_reactivated", {
      subscriptionId,
      paymentCollected: false,
    });
    return end.toISOString();
  });
  return { ok: true, expiryDate: result, paymentCollected: false };
});

exports.adminListSensors = onCall(async (request) => {
  const uid = requireAuth(request);
  await requirePlatformAdmin(uid);
  const snapshot = await db.collection("sensors").get();
  return {
    sensors: snapshot.docs.map((document) => {
      const data = document.data();
      const lastSeenAt = data.lastSeenAt && data.lastSeenAt.toDate
        ? data.lastSeenAt.toDate() : null;
      const online = Boolean(lastSeenAt && Date.now() - lastSeenAt.getTime() < 5 * 60 * 1000);
      return {
        id: document.id,
        orgId: data.orgId,
        domainId: data.domainId || null,
        status: data.status || "unknown",
        online,
        lastSeenAt: lastSeenAt ? lastSeenAt.toISOString() : null,
      };
    }),
  };
});

exports.adminListAlerts = onCall(async (request) => {
  const uid = requireAuth(request);
  await requirePlatformAdmin(uid);
  const snapshot = await db.collection("dns_alerts").limit(200).get();
  return {
    alerts: snapshot.docs.map((document) => ({
      id: document.id,
      ...document.data(),
    })),
  };
});

exports.adminListAuditLogs = onCall(async (request) => {
  const uid = requireAuth(request);
  await requirePlatformAdmin(uid);
  const snapshot = await db.collection("audit_logs").limit(300).get();
  return {
    auditLogs: snapshot.docs.map((document) => ({
      id: document.id,
      ...document.data(),
    })),
  };
});

// Emulator-only demo backend used by the website: Gmail registration, mock
// checkout, DEMO- access tokens, and organization settings (see demoBackend.js).
Object.assign(exports, require("./demoBackend"));
