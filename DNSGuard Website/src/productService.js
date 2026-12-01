import { httpsCallable } from "firebase/functions";
import { functions } from "./firebase";

async function callFunction(name, payload = {}) {
  const callable = httpsCallable(functions, name);
  const response = await callable(payload);
  return response.data;
}

export function bootstrapOrganization(payload) {
  return callFunction("bootstrapOrganization", payload);
}

export function activateSubscription(payload) {
  return callFunction("activateSubscription", payload);
}

export function cancelSubscription() {
  return callFunction("cancelSubscription");
}

export function addDomain(payload) {
  return callFunction("addDomain", payload);
}

export function verifyDomain(payload) {
  return callFunction("verifyDomain", payload);
}

export function removeDomain(payload) {
  return callFunction("removeDomain", payload);
}

export function revokeActivationKey(payload) {
  return callFunction("revokeActivationKey", payload);
}

export function regenerateActivationKey() {
  return callFunction("regenerateActivationKey");
}

export function addViewer(payload) {
  return callFunction("addViewer", payload);
}

export function removeViewer(payload) {
  return callFunction("removeViewer", payload);
}

export function submitContactRequest(payload) {
  return callFunction("submitContactRequest", payload);
}

export function adminListOrganizations() {
  return callFunction("adminListOrganizations");
}

export function adminSetOrganizationStatus(payload) {
  return callFunction("adminSetOrganizationStatus", payload);
}

export function adminReactivateSubscription(payload) {
  return callFunction("adminReactivateSubscription", payload);
}

export function adminListSensors() {
  return callFunction("adminListSensors");
}

export function adminListAlerts() {
  return callFunction("adminListAlerts");
}

export function adminListAuditLogs() {
  return callFunction("adminListAuditLogs");
}

export function getProductErrorMessage(error) {
  const code = error?.code || "";
  const details = error?.message || "";
  const messages = {
    "functions/unauthenticated": "Please sign in again to continue.",
    "functions/permission-denied": "Your account does not have permission to perform this action.",
    "functions/failed-precondition": details,
    "functions/invalid-argument": details,
    "functions/not-found": details,
    "functions/already-exists": details,
    "functions/resource-exhausted": details,
    "functions/internal": details,
  };
  return messages[code] || details || "The request could not be completed. Please try again.";
}
