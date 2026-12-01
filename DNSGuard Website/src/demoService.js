import { httpsCallable } from "firebase/functions";
import { functions } from "./firebase";

async function callDemoFunction(name, payload) {
  const callable = httpsCallable(functions, name);
  const response = await callable(payload);
  return response.data;
}

export function bootstrapDemoOrganization(payload) {
  return callDemoFunction("bootstrapDemoOrganization", payload);
}

export function runDemoCheckout(payload) {
  return callDemoFunction("runDemoCheckout", payload);
}

export function manageDemoSubscription(payload) {
  return callDemoFunction("manageDemoSubscription", payload);
}

export function revokeDemoActivationKey(payload) {
  return callDemoFunction("revokeDemoActivationKey", payload);
}

export function updateDemoOrganization(payload) {
  return callDemoFunction("updateDemoOrganization", payload);
}

export function simulateDemoDomainVerification() {
  return callDemoFunction("simulateDemoDomainVerification", {});
}

export function resetDemoData(payload) {
  return callDemoFunction("resetDemoData", payload);
}

export function getDemoErrorMessage(error) {
  const code = error?.code || "";
  const messages = {
    "functions/unauthenticated": "Please sign in again to continue.",
    "functions/permission-denied": "Your organization role cannot perform this action.",
    "functions/failed-precondition": error?.message,
    "functions/invalid-argument": error?.message,
    "functions/not-found": error?.message,
  };
  return messages[code] || "The demo request could not be completed. Please try again.";
}
