import { httpsCallable } from "firebase/functions";
import { functions } from "./firebase";

async function callDemoFunction(name, payload) {
  // Generous timeout: a first call can be slow while the local Functions emulator loads.
  const callable = httpsCallable(functions, name, { timeout: 120_000 });
  const response = await callable(payload);
  return response.data;
}

// Starts a backend function ahead of time so the customer's real request is fast.
// Failures are ignored: the real request reports any problem.
export function warmUpFunction(name) {
  httpsCallable(functions, name, { timeout: 120_000 })({ warmup: true }).catch(() => {});
}

export function registerDemoAccount(payload) {
  return callDemoFunction("registerDemoAccount", payload);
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
    "functions/already-exists": error?.message,
    "functions/deadline-exceeded":
      "The request took too long. Check Billing and Activation Keys before trying again, so you are not charged twice.",
  };
  return messages[code] || "The request could not be completed. Please try again.";
}
