import { useEffect, useState } from "react";
import { formatMoney, getPlanPriceCents } from "./demoPlans";
import { getDemoErrorMessage, warmUpFunction } from "./demoService";
import "./Checkout.css";

const steps = ["Plan", "Billing details", "Payment", "Review"];

const PAYMENT_METHODS = [
  ["card", "Credit or debit card", "Visa, Mastercard, and other major cards."],
  ["bank_transfer", "Bank transfer", "Pay from your business bank account."],
  ["invoice", "Pay by invoice", "Receive an invoice with 14-day terms."],
];

const SOC_CONSOLE_URL =
  `${import.meta.env.VITE_DASHBOARD_API_URL || "http://127.0.0.1:9000"}/login`;

function Checkout({
  plan,
  initialInterval = "monthly",
  billingProfile,
  onBack,
  onDone,
  onContinue,
}) {
  const [step, setStep] = useState(0);
  const [interval, setInterval] = useState(initialInterval);
  const [contactName, setContactName] = useState(
    billingProfile?.fullName || "",
  );
  const [companyName, setCompanyName] = useState(
    billingProfile?.companyName || "",
  );
  const [email, setEmail] = useState(billingProfile?.email || "");
  const [paymentMethod, setPaymentMethod] = useState("");
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    warmUpFunction("runDemoCheckout");
  }, []);

  if (!plan) return null;

  const amountCents = getPlanPriceCents(plan, interval);

  const paymentLabel =
    PAYMENT_METHODS.find(([value]) => value === paymentMethod)?.[1] || "";

  async function copyToken() {
    try {
      await navigator.clipboard.writeText(result.activationKey);
      setCopied(true);
    } catch {
      setCopied(false);
    }
  }

  async function submitPayment() {
    setLoading(true);
    setError("");

    try {
      const response = await onContinue({
        interval,
        paymentMethod,
        billingDetails: { contactName, companyName, email },
      });
      setResult(response);
      setStep(4);
    } catch (requestError) {
      setError(getDemoErrorMessage(requestError));
    } finally {
      setLoading(false);
    }
  }

  function next() {
    setError("");
    setStep((current) => Math.min(current + 1, 3));
  }

  return (
    <main className="checkout-page">
      <div className="checkout-container">
        <button className="checkout-back" type="button" onClick={onBack} disabled={loading}>
          ← Back to plans
        </button>

        <div className="checkout-heading">
          <span className="checkout-label">DNSGUARD CHECKOUT</span>
          <h1>{step === 4 ? "Order confirmation" : "Complete your subscription"}</h1>
          {step < 4 && (
            <p>
              Choose your billing term and payment method. Your SOC access
              token is issued as soon as the order is confirmed.
            </p>
          )}
        </div>

        {step < 4 ? (
          <>
            <ol className="checkout-steps" aria-label="Checkout progress">
              {steps.map((label, index) => (
                <li
                  key={label}
                  className={index <= step ? "current" : ""}
                  aria-current={index === step ? "step" : undefined}
                >
                  <span>{index + 1}</span>
                  {label}
                </li>
              ))}
            </ol>

            <section className="checkout-card checkout-wizard">
              {step === 0 && (
                <>
                  <h2>Select plan and term</h2>
                  <p className="checkout-description">
                    Choose monthly or yearly billing.
                  </p>
                  <div className="checkout-plan-preview">
                    <div>
                      <strong>{plan.name}</strong>
                      <span>{plan.description}</span>
                    </div>
                    <strong>{formatMoney(amountCents)}</strong>
                  </div>
                  <div className="checkout-duration-options">
                    {["monthly", "yearly"].map((option) => (
                      <button
                        key={option}
                        type="button"
                        className={`checkout-duration ${
                          interval === option ? "selected" : ""
                        }`}
                        onClick={() => setInterval(option)}
                      >
                        <strong>
                          {option === "monthly" ? "Monthly" : "Yearly"}
                        </strong>
                        <span>
                          {formatMoney(getPlanPriceCents(plan, option))}
                          {option === "monthly" ? " / month" : " / year"}
                        </span>
                      </button>
                    ))}
                  </div>
                  <p className="checkout-note">
                    You can change or cancel your plan at any time.
                  </p>
                </>
              )}

              {step === 1 && (
                <>
                  <h2>Billing contact</h2>
                  <p className="checkout-description">
                    These details appear on your invoice.
                  </p>
                  <div className="checkout-form">
                    <label>
                      Contact name
                      <input
                        value={contactName}
                        onChange={(event) => setContactName(event.target.value)}
                        maxLength={120}
                        autoComplete="name"
                        required
                      />
                    </label>
                    <label>
                      Organization
                      <input
                        value={companyName}
                        onChange={(event) => setCompanyName(event.target.value)}
                        maxLength={120}
                        autoComplete="organization"
                        required
                      />
                    </label>
                    <label>
                      Billing email
                      <input
                        type="email"
                        value={email}
                        onChange={(event) => setEmail(event.target.value)}
                        maxLength={254}
                        autoComplete="email"
                        required
                      />
                    </label>
                  </div>
                </>
              )}

              {step === 2 && (
                <>
                  <h2>Payment method</h2>
                  <p className="checkout-description">
                    Select how you would like to pay for this subscription.
                  </p>
                  <div className="mock-payment-options">
                    {PAYMENT_METHODS.map(([value, label, description]) => (
                      <button
                        key={value}
                        type="button"
                        className={`mock-payment-option ${
                          paymentMethod === value ? "selected" : ""
                        }`}
                        onClick={() => setPaymentMethod(value)}
                        aria-pressed={paymentMethod === value}
                      >
                        <strong>{label}</strong>
                        <span>{description}</span>
                      </button>
                    ))}
                  </div>
                  <p className="checkout-note">
                    Sandbox billing: your payment method is not charged.
                  </p>
                </>
              )}

              {step === 3 && (
                <>
                  <h2>Review your order</h2>
                  <div className="checkout-summary-list">
                    <div>
                      <span>Plan</span>
                      <strong>{plan.name}</strong>
                    </div>
                    <div>
                      <span>Billing term</span>
                      <strong>{interval === "yearly" ? "Yearly" : "Monthly"}</strong>
                    </div>
                    <div>
                      <span>Billing contact</span>
                      <strong>{contactName}</strong>
                    </div>
                    <div>
                      <span>Organization</span>
                      <strong>{companyName}</strong>
                    </div>
                    <div>
                      <span>Payment method</span>
                      <strong>{paymentLabel}</strong>
                    </div>
                    <div className="checkout-due">
                      <span>Total</span>
                      <strong>{formatMoney(amountCents)}</strong>
                    </div>
                  </div>
                  <p className="checkout-note">
                    Sandbox billing: your payment method is not charged.
                  </p>
                </>
              )}

              {error && (
                <div className="checkout-error" role="alert">
                  {error}
                </div>
              )}

              <div className="checkout-actions">
                {step > 0 && (
                  <button
                    className="checkout-secondary"
                    type="button"
                    onClick={() => setStep((current) => current - 1)}
                    disabled={loading}
                  >
                    Back
                  </button>
                )}
                {step < 3 ? (
                  <button
                    className="checkout-continue"
                    type="button"
                    onClick={next}
                    disabled={
                      (step === 1 &&
                        (!contactName.trim() ||
                          !companyName.trim() ||
                          !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))) ||
                      (step === 2 && !paymentMethod)
                    }
                  >
                    Continue
                  </button>
                ) : (
                  <button
                    className="checkout-continue"
                    type="button"
                    onClick={submitPayment}
                    disabled={loading || !paymentMethod}
                  >
                    {loading ? "Processing..." : "Confirm and subscribe"}
                  </button>
                )}
              </div>
            </section>
          </>
        ) : (
          <section className={`checkout-result ${result?.outcome || "error"}`}>
            <div className="checkout-result-icon">
              {result?.outcome === "succeeded_demo" ? "✓" : "!"}
            </div>
            <h2>
              {result?.outcome === "succeeded_demo"
                ? "Subscription active"
                : result?.outcome === "declined_demo"
                  ? "Payment declined"
                  : result?.outcome === "timeout_demo"
                    ? "Payment timed out"
                    : "Checkout could not be completed"}
            </h2>
            <p>
              {result?.outcome === "succeeded_demo"
                ? "Your subscription and invoice are ready. Use the access token below to sign in to the SOC console."
                : result?.message || "No subscription or access token was created."}
            </p>
            {result?.activationKey && (
              <div className="checkout-issued-key">
                <span>YOUR SOC ACCESS TOKEN</span>
                <strong>{result.activationKey}</strong>
                <small>
                  Sign in to the SOC console with your username, your
                  password, and this token. Keep it private; you can also
                  find it under Activation Keys.
                </small>
              </div>
            )}
            <div className="checkout-result-actions">
              {result?.outcome !== "succeeded_demo" && (
                <button
                  type="button"
                  className="checkout-secondary"
                  onClick={() => setStep(2)}
                >
                  Try again
                </button>
              )}
              {result?.activationKey && (
                <>
                  <button
                    type="button"
                    className="checkout-secondary"
                    onClick={copyToken}
                  >
                    {copied ? "Token copied" : "Copy token"}
                  </button>
                  <a
                    className="checkout-secondary"
                    href={SOC_CONSOLE_URL}
                    target="_blank"
                    rel="noreferrer"
                  >
                    Open SOC console
                  </a>
                </>
              )}
              <button
                type="button"
                className="checkout-continue"
                onClick={onDone}
              >
                Go to customer dashboard
              </button>
            </div>
          </section>
        )}
      </div>
    </main>
  );
}

export default Checkout;
