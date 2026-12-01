import { useState } from "react";
import { formatMoney, getPlanPriceCents } from "./demoPlans";
import { getDemoErrorMessage } from "./demoService";
import "./Checkout.css";

const steps = ["Plan", "Billing details", "Payment test", "Review"];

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

  if (!plan) return null;

  const amountCents = getPlanPriceCents(plan, interval);

  async function submitDemoPayment() {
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
        <button className="checkout-back" type="button" onClick={onBack}>
          ← Back to plans
        </button>

        <div className="checkout-heading">
          <span className="checkout-label">DNSGUARD DEMO CHECKOUT</span>
          <h1>{step === 4 ? "Checkout result" : "Complete your demo setup"}</h1>
          <p>
            This local demo uses mock outcomes only. No real payment, billing
            entitlement, or external payment API is connected.
          </p>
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
                    Choose a monthly or yearly demo subscription.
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
                          {formatMoney(getPlanPriceCents(plan, option))} plan
                          value
                        </span>
                      </button>
                    ))}
                  </div>
                  <p className="checkout-note">
                    Any shown price is illustrative only and is not charged.
                  </p>
                </>
              )}

              {step === 1 && (
                <>
                  <h2>Billing contact</h2>
                  <p className="checkout-description">
                    These demo details appear on the watermarked invoice.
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
                  <p className="checkout-note">
                    No card, CVV, bank, or payment-account fields are used.
                  </p>
                </>
              )}

              {step === 2 && (
                <>
                  <h2>Choose a mock payment result</h2>
                  <p className="checkout-description">
                    Select a test scenario. These buttons do not contact a
                    payment service.
                  </p>
                  <div className="mock-payment-options">
                    {[
                      ["test-success", "Test success", "Creates demo access."],
                      ["test-declined", "Test declined", "Records a declined test."],
                      ["test-timeout", "Test timeout", "Records a timed-out test."],
                    ].map(([value, label, description]) => (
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
                    There is no real charge—even for the success test.
                  </p>
                </>
              )}

              {step === 3 && (
                <>
                  <h2>Review demo checkout</h2>
                  <div className="checkout-summary-list">
                    <div>
                      <span>Plan</span>
                      <strong>{plan.name}</strong>
                    </div>
                    <div>
                      <span>Term</span>
                      <strong>{interval}</strong>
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
                      <span>Mock outcome</span>
                      <strong>
                        {paymentMethod === "test-success"
                          ? "Test success"
                          : paymentMethod === "test-declined"
                            ? "Test declined"
                            : "Test timeout"}
                      </strong>
                    </div>
                    <div>
                      <span>Illustrative plan value</span>
                      <strong>{formatMoney(amountCents)}</strong>
                    </div>
                    <div className="checkout-due">
                      <span>Amount due</span>
                      <strong>$0.00</strong>
                    </div>
                  </div>
                  <p className="checkout-note">
                    Confirming records a demo result only. It creates no paid
                    subscription or production entitlement.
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
                    onClick={submitDemoPayment}
                    disabled={loading || !paymentMethod}
                  >
                    {loading ? "Running mock test..." : "Confirm demo result"}
                  </button>
                )}
              </div>
            </section>
          </>
        ) : (
          <section className={`checkout-result ${result?.outcome || "error"}`}>
            <div className="checkout-result-icon">
              {result?.outcome === "succeeded_demo"
                ? "✓"
                : result?.outcome === "declined_demo"
                  ? "!"
                  : "↻"}
            </div>
            <h2>
              {result?.outcome === "succeeded_demo"
                ? "Demo checkout successful"
                : result?.outcome === "declined_demo"
                  ? "Mock payment declined"
                  : result?.outcome === "timeout_demo"
                    ? "Mock payment timed out"
                    : "Checkout could not be completed"}
            </h2>
            <p>
              {result?.outcome === "succeeded_demo"
                ? "Demo subscription, watermarked invoice, audit entries, and demo activation key were created."
                : result?.message || "No subscription or activation key was created."}
            </p>
            {result?.activationKey && (
              <div className="checkout-issued-key">
                <span>DEMO ACTIVATION KEY · NOT A PRODUCTION LICENSE</span>
                <strong>{result.activationKey}</strong>
                <small>This key registers no installations.</small>
              </div>
            )}
            <div className="checkout-result-actions">
              {result?.outcome !== "succeeded_demo" && (
                <button
                  type="button"
                  className="checkout-secondary"
                  onClick={() => setStep(2)}
                >
                  Try another mock outcome
                </button>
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
