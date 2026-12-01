import Checkout from "./Checkout";
import { useState } from "react";
import { auth } from "./firebase";
import "./Auth.css"; 
import Auth from "./Auth";
import "./App.css";
import { DEMO_PLANS, formatMoney, getPlanPriceCents } from "./demoPlans";
import { runDemoCheckout } from "./demoService";
const features = [
  {
    number: "01",
    icon: "◉",
    title: "DNS Traffic Monitoring",
    description:
      "Monitor DNS queries across your network and gain visibility into DNS activity from connected devices.",
  },
  {
    number: "02",
    icon: "⌁",
    title: "DNS Anomaly Detection",
    description:
      "Identify unusual DNS patterns and suspicious query behavior using intelligent detection techniques.",
  },
  {
    number: "03",
    icon: "⌘",
    title: "DNS Tunneling Detection",
    description:
      "Analyze suspicious DNS characteristics to identify potential DNS tunneling and data exfiltration.",
  },
  {
    number: "04",
    icon: "▤",
    title: "Security Dashboard",
    description:
      "View DNS activity, detected anomalies, security events, and monitoring insights in one dashboard.",
  },
  {
    number: "05",
    icon: "◷",
    title: "Real-Time Alerts",
    description:
      "Stay informed about suspicious DNS activity through security alerts and event notifications.",
  },
  {
    number: "06",
    icon: "⌗",
    title: "Local Network Deployment",
    description:
      "Deploy DNSGuard within your organization's network and analyze DNS traffic through your DNS infrastructure.",
  },
];

function App() {
  const [billingInterval, setBillingInterval] = useState("monthly");
  const [showAuth, setShowAuth] = useState(false);
  const [showCheckout, setShowCheckout] = useState(false);
  const [selectedPlan, setSelectedPlan] = useState(null);
  const [resumeCheckoutAfterAuth, setResumeCheckoutAfterAuth] = useState(false);

  function openCheckoutAfterAuthentication() {
    setResumeCheckoutAfterAuth(false);
    setShowAuth(false);
    setShowCheckout(true);
  }

  function selectPlan(plan) {
    setSelectedPlan(plan);
    if (!auth.currentUser) {
      setResumeCheckoutAfterAuth(true);
      setShowAuth(true);
      return;
    }

    setShowCheckout(true);
  }

  if (showCheckout && selectedPlan) {
    return (
      <Checkout
        plan={selectedPlan}
        initialInterval={billingInterval}
        billingProfile={{
          fullName: auth.currentUser?.displayName || "",
          email: auth.currentUser?.email || "",
        }}
        onBack={() => setShowCheckout(false)}
        onDone={() => {
          setShowCheckout(false);
          setShowAuth(true);
        }}
        onContinue={async (checkout) => {
          const user = auth.currentUser;

          if (!user) {
            setResumeCheckoutAfterAuth(true);
            setShowCheckout(false);
            setShowAuth(true);
            throw new Error("Please sign in again before continuing.");
          }

          try {
            return await runDemoCheckout({
              ...checkout,
              planId: selectedPlan.id,
            });
          } catch (error) {
            console.error("Demo checkout error:", error);
            throw error;
          }
        }}
      />
    );
  }

  if (showAuth) {
    return (
      <Auth
        onClose={() => {
          setShowAuth(false);
          setResumeCheckoutAfterAuth(false);
        }}
        onPurchaseAuthenticated={
          resumeCheckoutAfterAuth ? openCheckoutAfterAuthentication : undefined
        }
        initialPlan={resumeCheckoutAfterAuth ? selectedPlan : null}
      />
    );
  }
  return (
    <div className="website">
      <div className="demo-environment-banner">
        <span>DEMO ENVIRONMENT</span>
        <p>
          Checkout activates simulated access only. No payment is collected,
          and no production license or installer is issued.
        </p>
      </div>
      {/* Navigation */}
      <header className="navbar">
        <a href="#home" className="brand">
          <span className="brand-icon">D</span>
          <span>
            DNS<span className="brand-green">Guard</span>
          </span>
        </a>

        <nav className="nav-links">
          <a href="#home">Home</a>
          <a href="#features">Features</a>
          <a href="#how-it-works">How It Works</a>
          <a href="#pricing">Pricing</a>
          <a
            href="#dns-test"
            onClick={(event) => {
              event.preventDefault();
              setShowAuth(true);
            }}
          >
            DNS Test Lab
          </a>
        </nav>

        <div className="nav-actions">
          <a
            href="#login"
            className="login-link"
            onClick={(e) => {
              e.preventDefault();
              setShowAuth(true);
            }}
          >
            Log in
          </a>

          <a
            href="#register"
            className="nav-button"
            onClick={(e) => {
              e.preventDefault();
              setShowAuth(true);
            }}
          >
            Start Demo <span>↗</span>
          </a>
        </div>
      </header>

      <main>
        {/* Hero */}
        <section className="hero section-container" id="home">
          <div className="hero-content">
            <div className="announcement">
              <span className="status-dot"></span>
              DNS SECURITY MONITORING PLATFORM
            </div>

            <h1>
              See Beyond
              <br />
              Your <span className="gradient-text">DNS Traffic.</span>
            </h1>

            <p className="hero-description">
              Gain visibility into your network's DNS activity. Detect
              suspicious behavior, identify potential DNS tunneling, and stay
              informed with intelligent security monitoring.
            </p>

            <div className="hero-buttons">
              <a href="#pricing" className="primary-button">
                Explore Plans <span>↗</span>
              </a>
              <a href="#features" className="secondary-button">
                Discover DNSGuard <span>↓</span>
              </a>
            </div>

            <div className="hero-trust">
              <span className="trust-line"></span>
              <span>MONITOR. DETECT. ANALYZE. STAY INFORMED.</span>
            </div>
          </div>

          {/* Dashboard visual */}
          <div className="hero-visual">
            <div className="visual-glow"></div>
            <div className="dashboard-window">
              <div className="window-header">
                <div className="window-dots">
                  <i></i>
                  <i></i>
                  <i></i>
                </div>
                <span>DNSGUARD / SECURITY OVERVIEW</span>
                <span className="preview-label">SAMPLE</span>
              </div>

              <div className="dashboard-body">
                <div className="dashboard-title">
                  <div>
                    <span className="mini-label">DNS ACTIVITY OVERVIEW</span>
                    <h3>Security Overview</h3>
                  </div>
                  <span className="period-label">Example view</span>
                </div>

                <div className="metric-grid">
                  <div className="metric-card">
                    <span>DNS QUERIES</span>
                    <strong>24,891</strong>
                    <small className="metric-positive">Network activity</small>
                  </div>
                  <div className="metric-card">
                    <span>ANOMALIES</span>
                    <strong>18</strong>
                    <small>Detected events</small>
                  </div>
                  <div className="metric-card">
                    <span>DNS SOURCES</span>
                    <strong>3</strong>
                    <small>Example log sources</small>
                  </div>
                </div>

                <div className="chart-card">
                  <div className="chart-heading">
                    <div>
                      <span className="mini-label">DNS ACTIVITY</span>
                      <h4>Query Activity</h4>
                    </div>
                    <span className="chart-legend">
                      <i></i> DNS Queries
                    </span>
                  </div>
                  <div className="chart">
                    <div className="chart-y-labels">
                      <span>4k</span>
                      <span>3k</span>
                      <span>2k</span>
                      <span>1k</span>
                      <span>0</span>
                    </div>
                    <div className="chart-area">
                      <div className="chart-grid-lines">
                        <i></i>
                        <i></i>
                        <i></i>
                        <i></i>
                        <i></i>
                      </div>
                      <svg
                        viewBox="0 0 500 150"
                        preserveAspectRatio="none"
                        aria-label="Illustrative DNS activity chart"
                      >
                        <defs>
                          <linearGradient
                            id="chartFill"
                            x1="0"
                            x2="0"
                            y1="0"
                            y2="1"
                          >
                            <stop
                              offset="0%"
                              stopColor="#20d98b"
                              stopOpacity=".3"
                            />
                            <stop
                              offset="100%"
                              stopColor="#20d98b"
                              stopOpacity="0"
                            />
                          </linearGradient>
                        </defs>
                        <path
                          d="M0 112 L35 98 L70 105 L105 72 L140 88 L175 54 L210 70 L245 42 L280 60 L315 30 L350 52 L385 22 L420 44 L455 18 L500 32 L500 150 L0 150 Z"
                          fill="url(#chartFill)"
                        />
                        <path
                          d="M0 112 L35 98 L70 105 L105 72 L140 88 L175 54 L210 70 L245 42 L280 60 L315 30 L350 52 L385 22 L420 44 L455 18 L500 32"
                          fill="none"
                          stroke="#20d98b"
                          strokeWidth="2.5"
                          vectorEffect="non-scaling-stroke"
                        />
                      </svg>
                      <div className="chart-x-labels">
                        <span>00:00</span>
                        <span>04:00</span>
                        <span>08:00</span>
                        <span>12:00</span>
                        <span>16:00</span>
                        <span>20:00</span>
                      </div>
                    </div>
                  </div>
                </div>

                <div className="event-card">
                  <div className="event-heading">
                    <h4>Recent Security Events</h4>
                    <span>VIEW ALL ↗</span>
                  </div>
                  <div className="event-row">
                    <span className="event-indicator warning"></span>
                    <span>Unusual DNS query pattern</span>
                    <small>Medium</small>
                  </div>
                  <div className="event-row">
                    <span className="event-indicator critical"></span>
                    <span>Potential tunneling behavior</span>
                    <small>High</small>
                  </div>
                </div>
              </div>
            </div>
            <div className="floating-status">
              <span className="status-icon">✓</span>
              <div>
                <strong>Product preview</strong>
                <small>Illustrative data only</small>
              </div>
            </div>
          </div>
        </section>

        {/* Intro strip */}
        <section className="intro-strip">
          <div className="section-container intro-inner">
            <span>BUILT FOR NETWORK VISIBILITY</span>
            <div className="intro-divider"></div>
            <p>
              Understand DNS activity. Discover unusual patterns. Strengthen
              security awareness.
            </p>
          </div>
        </section>

        {/* Features */}
        <section className="features-section section-container" id="features">
          <div className="section-heading">
            <span className="eyebrow">PRODUCT PREVIEW</span>
            <h2>
              Visibility That Makes
              <br />
              <span className="gradient-text">A Difference.</span>
            </h2>
            <p>
              These cards preview the intended service experience. The current
              prototype focuses on local DNS logs and detection; integrations,
              real-time delivery, and support tiers are not connected.
            </p>
          </div>

          <div className="features-grid">
            {features.map((feature) => (
              <article className="feature-card" key={feature.number}>
                <div className="feature-top">
                  <span className="feature-icon">{feature.icon}</span>
                  <span className="feature-number">{feature.number}</span>
                </div>
                <h3>{feature.title}</h3>
                <p>{feature.description}</p>
                <span className="feature-arrow">↗</span>
              </article>
            ))}
          </div>
        </section>

        {/* How it works */}
        <section className="workflow-section" id="how-it-works">
          <div className="section-container">
            <div className="section-heading">
              <span className="eyebrow">HOW IT WORKS</span>
              <h2>
                From DNS Queries
                <br />
                To <span className="gradient-text">Security Insights.</span>
              </h2>
              <p>
                DNSGuard is designed to collect DNS query logs from your
                configured DNS server, analyze activity, and present findings
                in its dashboard.
              </p>
            </div>

            <div className="workflow-grid">
              <div className="workflow-card">
                <span className="workflow-number">01</span>
                <div className="workflow-icon">⌘</div>
                <h3>Collect</h3>
                <p>
                  Collect DNS query information from the configured DNS server
                  in your local network.
                </p>
              </div>
              <div className="workflow-connector">→</div>
              <div className="workflow-card">
                <span className="workflow-number">02</span>
                <div className="workflow-icon">⌁</div>
                <h3>Analyze</h3>
                <p>
                  Analyze query characteristics and patterns to identify unusual
                  DNS behavior.
                </p>
              </div>
              <div className="workflow-connector">→</div>
              <div className="workflow-card">
                <span className="workflow-number">03</span>
                <div className="workflow-icon">◉</div>
                <h3>Alert</h3>
                <p>
                  Present detected events and security insights through the
                  DNSGuard dashboard.
                </p>
              </div>
            </div>

            <div className="workflow-note">
              <span>ⓘ</span>
              DNSGuard focuses on monitoring and detection. It does not
              automatically block DNS traffic.
            </div>
          </div>
        </section>

        {/* Pricing */}
        <section className="pricing-section section-container" id="pricing">
          <div className="section-heading">
            <span className="eyebrow">DEMO PLANS</span>
            <h2>
              Plans for Your
              <br />
              <span className="gradient-text">DNS Visibility.</span>
            </h2>
            <p>
              Review the prototype plans available for your organization's DNS
              monitoring needs.
            </p>
          </div>

          <div className="billing-selector">
            <span className="billing-title">BILLING PERIOD</span>

            <div className="billing-options">
              {["monthly", "yearly"].map((interval) => (
                <button
                  key={interval}
                  type="button"
                  className={`billing-option ${
                    billingInterval === interval ? "active" : ""
                  }`}
                  onClick={() => setBillingInterval(interval)}
                >
                  {interval === "monthly" ? "Monthly" : "Yearly"}
                </button>
              ))}
            </div>

            <p>
              Illustrative pricing only. Checkout uses mock outcomes and never
              collects a real payment.
            </p>
          </div>

          <div className="pricing-grid">
            {DEMO_PLANS.map((plan) => {
              const isPopular = plan.id === "pro";
              const priceCents = getPlanPriceCents(plan, billingInterval);
              return (
                <article
                  className={`pricing-card ${isPopular ? "popular" : ""}`}
                  key={plan.id}
                >
                  {isPopular && (
                    <div className="popular-label">MOST POPULAR</div>
                  )}
                  <h3>{plan.name}</h3>
                  <p className="plan-description">{plan.description}</p>

                  <div className="plan-price">
                    <span>{formatMoney(priceCents)}</span>
                    <small>/{billingInterval === "yearly" ? "year" : "month"}</small>
                  </div>

                  <div className="plan-total">
                    <span>Illustrative plan value</span>
                    <strong>{formatMoney(priceCents)}</strong>
                    <small>{billingInterval} · demo only</small>
                  </div>

                  <div className="plan-divider"></div>
                  <span className="included-label">PLANNED CAPABILITIES</span>
                  <ul>
                    {plan.features.map((feature) => (
                      <li key={feature}>
                        <span>✓</span>
                        {feature}
                      </li>
                    ))}
                  </ul>
                  <button
                    type="button"
                    className={
                      isPopular
                        ? "plan-button primary-button"
                        : "plan-button secondary-button"
                    }
                    onClick={() => selectPlan(plan)}
                  >
                    Start Demo <span>↗</span>
                  </button>
                </article>
              );
            })}
          </div>
          <p className="pricing-disclaimer">
            No real payment or billing entitlement is connected. Only the
            “Test success” mock outcome activates demo access.
          </p>
        </section>

        {/* CTA */}
        <section className="cta-section section-container">
          <div className="cta-box">
            <div className="cta-glow"></div>
            <span className="eyebrow">TAKE CONTROL OF DNS VISIBILITY</span>
            <h2>
              Make Your DNS
              <br />
              Activity <span className="gradient-text">Visible.</span>
            </h2>
            <p>
              Start understanding your DNS environment with DNSGuard's security
              monitoring and anomaly detection platform.
            </p>
            <a href="#pricing" className="primary-button">
              Explore Subscription Plans <span>↗</span>
            </a>
          </div>
        </section>
      </main>

      {/* Footer */}
      <footer className="footer">
        <div className="section-container footer-main">
          <div className="footer-brand">
            <a href="#home" className="brand">
              <span className="brand-icon">D</span>
              <span>
                DNS<span className="brand-green">Guard</span>
              </span>
            </a>
            <p>Monitor. Detect. Analyze. Stay Informed.</p>
          </div>
          <div className="footer-column">
            <h4>PLATFORM</h4>
            <a href="#features">Features</a>
            <a href="#how-it-works">How It Works</a>
            <a href="#pricing">Pricing</a>
          </div>
          <div className="footer-column">
            <h4>ACCOUNT</h4>
            <a
              href="#login"
              onClick={(e) => {
                e.preventDefault();
                setShowAuth(true);
              }}
            >
              Log In
            </a>
            <a
              href="#register"
              onClick={(e) => {
                e.preventDefault();
                setShowAuth(true);
              }}
            >
              Get Started
            </a>
          </div>
          <div className="footer-column">
            <h4>INFORMATION</h4>
            <a href="#features">About DNSGuard</a>
            <a href="#how-it-works">Our Technology</a>
          </div>
        </div>
        <div className="section-container footer-bottom">
          <span>© 2026 DNSGuard. All rights reserved.</span>
          <span>DNS SECURITY MONITORING PLATFORM</span>
        </div>
      </footer>
    </div>
  );
}

export default App;
