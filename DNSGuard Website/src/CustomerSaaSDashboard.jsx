import { useEffect, useMemo, useState } from "react";
import {
  collection,
  doc,
  onSnapshot,
  query,
  where,
} from "firebase/firestore";
import { db } from "./firebase";
import {
  DEMO_PLANS,
  formatMoney,
  getPlanPriceCents,
} from "./demoPlans";
import {
  getDemoErrorMessage,
  manageDemoSubscription,
  resetDemoData,
  revokeDemoActivationKey,
  runDemoCheckout,
  simulateDemoDomainVerification,
  updateDemoOrganization,
} from "./demoService";
import { createDemoInvoicePdf } from "./invoicePdf";
import Checkout from "./Checkout";
import "./CustomerSaaSDashboard.css";

const navigation = [
  ["overview", "Overview", "⌂"],
  ["dns-test", "DNS Test Lab", "⌁"],
  ["subscription", "Subscription", "◇"],
  ["billing", "Billing", "▤"],
  ["activation", "Activation Keys", "⌑"],
  ["downloads", "Downloads", "↓"],
  ["settings", "Settings", "⚙"],
];

const LOCAL_DASHBOARD_API =
  import.meta.env.VITE_DASHBOARD_API_URL || "http://127.0.0.1:9001";

async function requestDnsTest(path, options = {}) {
  const response = await fetch(`${LOCAL_DASHBOARD_API}${path}`, {
    cache: "no-store",
    ...options,
  });
  let data;
  try {
    data = await response.json();
  } catch {
    throw new Error("The local dashboard returned an invalid response.");
  }
  if (!response.ok) {
    throw new Error(data.error || data.detail || `Local dashboard returned ${response.status}.`);
  }
  return data;
}

const sampleData = {
  queries: 8152,
  alerts: 22,
  bySeverity: { Critical: 2, High: 7, Medium: 9, Low: 4 },
  feed: [
    {
      rule: "DNS tunneling pattern",
      severity: "High",
      domain: "sample-tunnel.example",
      time: Date.now() - 3_600_000,
    },
    {
      rule: "Unusually long DNS label",
      severity: "Medium",
      domain: "long-label.example",
      time: Date.now() - 7_200_000,
    },
    {
      rule: "High-entropy subdomain",
      severity: "Medium",
      domain: "randomized.example",
      time: Date.now() - 14_400_000,
    },
  ],
};

function timestampValue(value) {
  if (value?.toMillis) return value.toMillis();
  if (value instanceof Date) return value.getTime();
  if (typeof value === "number") return value < 10_000_000_000 ? value * 1000 : value;
  const parsed = Date.parse(value);
  return Number.isNaN(parsed) ? 0 : parsed;
}

function formatDate(value) {
  const time = timestampValue(value);
  return time ? new Date(time).toLocaleDateString() : "—";
}

function formatDateTime(value) {
  const time = timestampValue(value);
  return time ? new Date(time).toLocaleString() : "—";
}

function makeChartPoints(history, range) {
  const days = range === "30d" ? 30 : 7;
  const firstDay = new Date();
  firstDay.setUTCHours(0, 0, 0, 0);
  firstDay.setUTCDate(firstDay.getUTCDate() - days + 1);
  const firstDayKey = firstDay.toISOString().slice(0, 10);
  const byDay = new Map();
  for (const item of history || []) {
    const time = timestampValue(item.t);
    if (!time) continue;
    const key = new Date(time).toISOString().slice(0, 10);
    const previous = byDay.get(key);
    if (!previous || timestampValue(previous.t) < time) {
      byDay.set(key, { t: time, queries: Number(item.queries) || 0 });
    }
  }

  const realDays = [...byDay.entries()]
    .filter(([day]) => day >= firstDayKey)
    .sort(([a], [b]) => a.localeCompare(b));
  if (realDays.length >= days) {
    const values = realDays.slice(-days).map(([, item], index, list) => {
      const previous = list[index - 1]?.[1].queries || 0;
      return Math.max(item.queries - previous, 0);
    });
    if (values.some((value) => value > 0)) {
      return {
        sample: false,
        values,
      };
    }
  }

  const seed = [420, 510, 390, 680, 620, 810, 760, 930, 740, 1060];
  return {
    sample: true,
    values: Array.from({ length: days }, (_, index) =>
      seed[(index + (days === 30 ? 3 : 0)) % seed.length],
    ),
  };
}

function ActivityChart({ points }) {
  const width = 720;
  const height = 220;
  const max = Math.max(...points.values, 1);
  const coords = points.values.map((value, index) => ({
    x: (index / Math.max(points.values.length - 1, 1)) * width,
    y: height - (value / max) * (height - 24) - 8,
  }));
  const line = coords.map((point, index) =>
    `${index === 0 ? "M" : "L"} ${point.x} ${point.y}`,
  ).join(" ");
  const area = `${line} L ${width} ${height} L 0 ${height} Z`;

  return (
    <svg
      className="saas-chart"
      viewBox={`0 0 ${width} ${height}`}
      role="img"
      aria-label="DNS queries analyzed over time"
      preserveAspectRatio="none"
    >
      {[0.25, 0.5, 0.75, 1].map((fraction) => (
        <line
          key={fraction}
          x1="0"
          x2={width}
          y1={height * fraction}
          y2={height * fraction}
          className="chart-grid-line"
        />
      ))}
      <path d={area} className="chart-area-fill" />
      <path d={line} className="chart-line" />
      {coords.map((point, index) => (
        <circle key={index} cx={point.x} cy={point.y} r="3" className="chart-dot" />
      ))}
    </svg>
  );
}

export default function CustomerSaaSDashboard({
  user,
  profile,
  initialPlan,
  onLogout,
  successNotice = "",
}) {
  const [activePage, setActivePage] = useState(
    initialPlan ? "subscription" : "overview",
  );
  const [theme, setTheme] = useState(
    () => localStorage.getItem("dnsguard-demo-theme") || "light",
  );
  const [organization, setOrganization] = useState(null);
  const [domainStatus, setDomainStatus] = useState("not_added");
  const [members, setMembers] = useState([]);
  const [subscriptions, setSubscriptions] = useState([]);
  const [invoices, setInvoices] = useState([]);
  const [keys, setKeys] = useState([]);
  const [activity, setActivity] = useState([]);
  const [dataLoading, setDataLoading] = useState(true);
  const [dataError, setDataError] = useState("");
  const [role, setRole] = useState("Viewer");
  const [notice, setNotice] = useState(successNotice);
  const [actionError, setActionError] = useState("");
  const [dialog, setDialog] = useState(null);
  const [showNotifications, setShowNotifications] = useState(false);
  const [showUserMenu, setShowUserMenu] = useState(false);
  const [dnsData, setDnsData] = useState({
    ...sampleData,
    source: "sample",
    history: [],
  });
  const [dnsError, setDnsError] = useState("");
  const [dnsTestDomain, setDnsTestDomain] = useState("");
  const [dnsTestType, setDnsTestType] = useState("A");
  const [dnsTestLoading, setDnsTestLoading] = useState(false);
  const [dnsTestError, setDnsTestError] = useState("");
  const [dnsTestResult, setDnsTestResult] = useState(null);
  const [captureAccess, setCaptureAccess] = useState({
    linked: false,
    allowed: false,
    read_only: true,
    status: "checking",
    message: "Checking local capture access.",
  });
  const [captureLoadingKey, setCaptureLoadingKey] = useState("");
  const [domainVerificationLoading, setDomainVerificationLoading] = useState(false);
  const [dnsTestEvents, setDnsTestEvents] = useState([]);
  const [dnsTestEventsLoading, setDnsTestEventsLoading] = useState(false);
  const [chartRange, setChartRange] = useState("7d");
  const [billingInterval, setBillingInterval] = useState("monthly");
  const [checkoutPlan, setCheckoutPlan] = useState(initialPlan || null);
  const [checkoutAction, setCheckoutAction] = useState("checkout");
  const [searchText, setSearchText] = useState("");
  const [invoiceStatus, setInvoiceStatus] = useState("all");
  const [settingsName, setSettingsName] = useState(null);
  const [settingsDomain, setSettingsDomain] = useState(null);
  const [savingSettings, setSavingSettings] = useState(false);
  const [actionLoading, setActionLoading] = useState(false);
  const isAdmin = role === "Owner" || role === "Admin";
  const visibleKeys = isAdmin ? keys : [];
  const visibleActivity = isAdmin ? activity : [];
  const orgId = profile?.orgId;
  const userName =
    profile?.fullName || user?.displayName || user?.email || "Demo user";
  const userInitial = userName.charAt(0).toUpperCase();
  const organizationName =
    settingsName ?? organization?.name ?? profile?.companyName ?? "";
  const organizationDomain = settingsDomain ?? organization?.domain ?? "";
  const domainHasUnsavedChanges =
    settingsDomain !== null && settingsDomain !== (organization?.domain || "");
  const organizationDomainStatus = !organizationDomain
    ? "No domain added"
    : domainHasUnsavedChanges
      ? "Pending verification"
    : domainStatus === "verified_demo"
      ? "Verified (simulated)"
      : domainStatus === "verified"
        ? "Verified"
        : "Pending verification";

  useEffect(() => {
    localStorage.setItem("dnsguard-demo-theme", theme);
  }, [theme]);

  useEffect(() => {
    if (!orgId) {
      return undefined;
    }

    const cleanups = [];
    const orgRef = doc(db, "organizations", orgId);
    cleanups.push(
      onSnapshot(
        orgRef,
        (snapshot) => {
          const organizationData = snapshot.exists() ? snapshot.data() : null;
          setOrganization(organizationData);
          setDomainStatus(
            organizationData?.domainStatus ||
              (organizationData?.domain ? "pending_verification" : "not_added"),
          );
          setDataLoading(false);
        },
        (error) => {
          console.error("Organization load error:", error);
          setDataError("Unable to load your organization.");
          setDataLoading(false);
        },
      ),
    );

    cleanups.push(
      onSnapshot(
        doc(db, "organizations", orgId, "members", user.uid),
        (snapshot) => {
          const member = snapshot.data();
          if (member?.active) setRole(member.role || "Viewer");
        },
        (error) => {
          console.error("Organization role load error:", error);
          setDataError("Unable to verify your organization role.");
        },
      ),
    );

    cleanups.push(
      onSnapshot(
        query(collection(db, "organizations", orgId, "members")),
        (snapshot) => {
          setMembers(snapshot.docs.map((item) => ({ id: item.id, ...item.data() })));
        },
        (error) => {
          console.error("Team load error:", error);
          setDataError("Unable to load organization members.");
        },
      ),
    );

    for (const [collectionName, setter] of [
      ["subscriptions", setSubscriptions],
      ["invoices", setInvoices],
    ]) {
      cleanups.push(
        onSnapshot(
          query(
            collection(db, collectionName),
            where("orgId", "==", orgId),
          ),
          (snapshot) => {
            setter(snapshot.docs.map((item) => ({ id: item.id, ...item.data() })));
            setDataLoading(false);
          },
          (error) => {
            console.error(`${collectionName} load error:`, error);
            setDataError(`Unable to load ${collectionName.replace("_", " ")}.`);
            setDataLoading(false);
          },
        ),
      );
    }

    if (role === "Owner" || role === "Admin") {
      cleanups.push(
        onSnapshot(
          query(
            collection(db, "activation_keys"),
            where("orgId", "==", orgId),
          ),
          (snapshot) => {
            setKeys(snapshot.docs.map((item) => ({ id: item.id, ...item.data() })));
          },
          (error) => {
            console.error("Activation key load error:", error);
            setDataError("Unable to load activation keys.");
          },
        ),
      );
      cleanups.push(
        onSnapshot(
          query(collection(db, "audit_logs"), where("orgId", "==", orgId)),
          (snapshot) => {
            const records = snapshot.docs
              .map((item) => ({ id: item.id, ...item.data() }))
              .sort(
                (a, b) =>
                  timestampValue(b.createdAt) - timestampValue(a.createdAt),
              );
            setActivity(records.slice(0, 40));
          },
          (error) => {
            console.error("Audit log load error:", error);
            setDataError("Unable to load organization activity.");
          },
        ),
      );
    }

    return () => cleanups.forEach((cleanup) => cleanup());
  }, [orgId, role, user.uid]);

  useEffect(() => {
    if (!orgId) {
      return undefined;
    }
    const controller = new AbortController();
    let active = true;

    async function loadLocalDnsState() {
      try {
        const query = new URLSearchParams({ org_id: orgId });
        const response = await fetch(`${LOCAL_DASHBOARD_API}/api/customer-state?${query}`, {
          cache: "no-store",
          signal: controller.signal,
        });
        if (!response.ok) {
          throw new Error(`Local dashboard returned ${response.status}.`);
        }
        const result = await response.json();
        if (!active) return;
        const access = result.access || {};
        setCaptureAccess(access);
        const state = result.state;
        if (!state) {
          setDnsData({ ...sampleData, source: "sample", history: [] });
          setDnsError(
            access.message || "Link an active demo key to view this workspace's local detection results.",
          );
          return;
        }
        const totals = state.totals || {};
        const queryCount = Number(totals.queries);
        if (!Number.isFinite(queryCount) || queryCount <= 0) {
          setDnsData({ ...sampleData, source: "sample", history: [] });
          setDnsError("No local detection results exist yet. Sample data is shown for this workspace.");
          return;
        }
        setDnsData({
          queries: queryCount,
          alerts: Number(totals.alerts) || 0,
          bySeverity: totals.by_severity || {},
          feed: Array.isArray(state.feed) ? state.feed.slice(0, 8) : [],
          history: Array.isArray(state.history) ? state.history : [],
          source: state.mode === "demo" ? "demo" : "local",
        });
        setDnsError("");
      } catch (error) {
        if (error.name === "AbortError" || !active) return;
        console.warn("Local DNS overview unavailable; showing sample data:", error);
        setDnsData({ ...sampleData, source: "sample", history: [] });
        setCaptureAccess((previous) => ({
          ...previous,
          allowed: false,
          read_only: true,
          status: "unavailable",
        }));
        setDnsError(
          "The local dashboard or capture authorization is unavailable. Sample data is shown until it is ready.",
        );
      }
    }

    loadLocalDnsState();
    const timer = window.setInterval(loadLocalDnsState, 30_000);
    return () => {
      active = false;
      controller.abort();
      window.clearInterval(timer);
    };
  }, [orgId]);

  useEffect(() => {
    if (!orgId || activePage !== "dns-test") return undefined;
    const controller = new AbortController();
    let active = true;

    async function loadDnsTestEvents() {
      setDnsTestEventsLoading(true);
      setDnsTestError("");
      try {
        const query = new URLSearchParams({ org_id: orgId, limit: "20" });
        const data = await requestDnsTest(`/api/dns-test/events?${query}`, {
          signal: controller.signal,
        });
        if (active) {
          setDnsTestEvents(
            (data.records || []).filter((item) => item.organization_id === orgId),
          );
        }
      } catch (error) {
        if (error.name === "AbortError" || !active) return;
        setDnsTestError(error.message);
      } finally {
        if (active) setDnsTestEventsLoading(false);
      }
    }

    loadDnsTestEvents();
    return () => {
      active = false;
      controller.abort();
    };
  }, [activePage, orgId]);

  const currentSubscription = useMemo(() => {
    const activeStatuses = new Set(["Active", "Trialing", "Past due"]);
    return [...subscriptions]
      .filter((item) =>
        activeStatuses.has(item.status) ||
        item.status === "Cancelled" &&
          item.cancelAtPeriodEnd === true,
      )
      .sort(
        (a, b) =>
          timestampValue(b.createdAt) - timestampValue(a.createdAt),
      )[0] || null;
  }, [subscriptions]);
  const activeDemoKey =
    visibleKeys.find(
      (key) =>
        key.status === "active" &&
        key.subscriptionId === currentSubscription?.id,
    ) || visibleKeys.find((key) => key.status === "active");

  const chartPoints = useMemo(
    () => makeChartPoints(dnsData.history, chartRange),
    [dnsData.history, chartRange],
  );

  const filteredInvoices = useMemo(() => {
    const normalizedSearch = searchText.trim().toLowerCase();
    return [...invoices]
      .filter((invoice) => invoiceStatus === "all" || invoice.status === invoiceStatus)
      .filter((invoice) => {
        if (!normalizedSearch) return true;
        return [
          invoice.invoiceNumber,
          invoice.planName,
          invoice.status,
        ].some((value) => String(value || "").toLowerCase().includes(normalizedSearch));
      })
      .sort(
        (a, b) =>
          timestampValue(b.createdAt) - timestampValue(a.createdAt),
      );
  }, [invoices, searchText, invoiceStatus]);

  async function handleSettingsSave(event) {
    event.preventDefault();
    setActionError("");
    setSavingSettings(true);
    try {
      const saved = await updateDemoOrganization({
        name: organizationName,
        domain: organizationDomain,
      });
      setSettingsDomain(saved.domain);
      setDomainStatus(saved.domainStatus || (saved.domain ? "pending_verification" : "not_added"));
      setNotice("Organization settings saved.");
    } catch (error) {
      setActionError(getDemoErrorMessage(error));
    } finally {
      setSavingSettings(false);
    }
  }

  async function handleDnsTestRun(event) {
    event.preventDefault();
    setDnsTestError("");
    setDnsTestResult(null);
    setDnsTestLoading(true);
    try {
      const data = await requestDnsTest("/api/dns-test/run", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-SOC-Request": "1" },
        body: JSON.stringify({
          org_id: orgId,
          domain: dnsTestDomain || organizationDomain,
          record_type: dnsTestType,
        }),
      });
      setDnsTestResult(data);
      setDnsTestEvents((events) => [
        data.event,
        ...events.filter((item) => item.id !== data.event.id),
      ].slice(0, 20));
      setNotice("DNS check completed and saved as a synthetic local dashboard event.");
    } catch (error) {
      setDnsTestError(error.message);
    } finally {
      setDnsTestLoading(false);
    }
  }

  async function handleCaptureRegister(key) {
    setActionError("");
    setCaptureLoadingKey(key.id);
    try {
      const result = await requestDnsTest("/api/capture/register", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-SOC-Request": "1" },
        body: JSON.stringify({ org_id: orgId, key: key.key }),
      });
      setCaptureAccess(result.access);
      setNotice("This computer's existing local DNS capture is linked to your demo workspace.");
    } catch (error) {
      setActionError(error.message);
    } finally {
      setCaptureLoadingKey("");
    }
  }

  async function handleCaptureUnlink() {
    if (!window.confirm("Unlink this computer's capture from this workspace? Existing results will stay on this computer.")) {
      return;
    }
    setActionError("");
    setActionLoading(true);
    try {
      const result = await requestDnsTest("/api/capture/unlink", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-SOC-Request": "1" },
        body: JSON.stringify({ org_id: orgId }),
      });
      setCaptureAccess(result.access);
      setDnsData({ ...sampleData, source: "sample", history: [] });
      setDnsError(result.access.message);
      setNotice("Local capture unlinked. Existing detection results remain on this computer.");
    } catch (error) {
      setActionError(error.message);
    } finally {
      setActionLoading(false);
    }
  }

  async function handleDomainVerification() {
    setActionError("");
    setDomainVerificationLoading(true);
    try {
      const result = await simulateDemoDomainVerification();
      setDomainStatus(result.domainStatus || "verified_demo");
      setNotice("Demo domain verification marked complete. No DNS TXT lookup was performed.");
    } catch (error) {
      setActionError(getDemoErrorMessage(error));
    } finally {
      setDomainVerificationLoading(false);
    }
  }

  async function handleCancelSubscription() {
    setActionError("");
    setActionLoading(true);
    try {
      await manageDemoSubscription({
        action: "cancel",
        subscriptionId: currentSubscription.id,
      });
      setNotice("Demo subscription cancelled.");
    } catch (error) {
      setActionError(getDemoErrorMessage(error));
    } finally {
      setDialog(null);
      setActionLoading(false);
    }
  }

  async function handleRevokeKey(key) {
    setActionError("");
    setActionLoading(true);
    try {
      await revokeDemoActivationKey({ keyId: key.id });
      setNotice("Demo activation key revoked.");
    } catch (error) {
      setActionError(getDemoErrorMessage(error));
    } finally {
      setDialog(null);
      setActionLoading(false);
    }
  }

  async function handleReset() {
    setActionError("");
    setActionLoading(true);
    try {
      await resetDemoData({ confirmation: "RESET DEMO DATA" });
      setNotice("Demo subscription, billing, key, and DNS demo records were reset.");
    } catch (error) {
      setActionError(getDemoErrorMessage(error));
    } finally {
      setDialog(null);
      setActionLoading(false);
    }
  }

  function startPlanCheckout(plan, action = "checkout") {
    if (!isAdmin) {
      setActionError("Only an Owner or Admin can manage the demo subscription.");
      return;
    }
    setCheckoutPlan(plan);
    setCheckoutAction(action);
  }

  function downloadInvoice(invoice) {
    const blob = createDemoInvoicePdf(invoice);
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `${invoice.invoiceNumber || "dnsguard-demo-invoice"}.pdf`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  }

  async function copyKey(key) {
    try {
      await navigator.clipboard.writeText(key);
      setNotice("Demo key copied.");
    } catch (error) {
      console.error("Clipboard copy failed:", error);
      setActionError("Could not copy the key. Select and copy it manually.");
    }
  }

  if (checkoutPlan) {
    return (
      <Checkout
        plan={checkoutPlan}
        initialInterval={billingInterval}
        billingProfile={{
          fullName: profile?.fullName || user.displayName,
          companyName: organization?.name || profile?.companyName,
          email: user.email,
        }}
        onBack={() => setCheckoutPlan(null)}
        onDone={() => {
          setCheckoutPlan(null);
          setActivePage("overview");
          setNotice("Checkout result saved to this demo workspace.");
        }}
        onContinue={(checkout) =>
          runDemoCheckout({
            ...checkout,
            planId: checkoutPlan.id,
            action: checkoutAction,
          })
        }
      />
    );
  }

  if (dataLoading && !organization) {
    return (
      <div className="saas-loading" data-theme={theme}>
        <span className="saas-spinner" />
        <p>Loading your DNSGuard workspace...</p>
      </div>
    );
  }

  if (!orgId || dataError && !organization) {
    return (
      <main className="saas-loading saas-load-error" data-theme={theme}>
        <h1>Workspace unavailable</h1>
        <p>{dataError || "Sign out and sign in to initialize your demo organization."}</p>
        <button type="button" className="saas-button primary" onClick={onLogout}>
          Sign out
        </button>
      </main>
    );
  }

  const selectedTitle =
    navigation.find(([id]) => id === activePage)?.[1] || "Overview";
  const visibleDnsTestEvents = dnsTestEvents.filter(
    (item) => item.organization_id === orgId,
  );

  return (
    <div className="saas-app" data-theme={theme}>
      <aside className="saas-sidebar">
        <a className="saas-brand" href="/#home" aria-label="DNSGuard home">
          <span className="saas-brand-mark">D</span>
          <span>DNS<span>Guard</span></span>
        </a>
        <div className="saas-org-switcher">
          <span className="saas-org-avatar">
            {(organization?.name || "D").charAt(0).toUpperCase()}
          </span>
          <span className="saas-org-details">
            <strong>{organization?.name || "Demo organization"}</strong>
            <small>Customer workspace</small>
          </span>
          <span className="saas-chevron">⌄</span>
        </div>

        <span className="saas-nav-label">WORKSPACE</span>
        <nav className="saas-nav" aria-label="Customer dashboard">
          {navigation.map(([id, label, icon]) => (
            <button
              type="button"
              key={id}
              className={activePage === id ? "active" : ""}
              onClick={() => setActivePage(id)}
            >
              <span className="saas-nav-icon">{icon}</span>
              <span>{label}</span>
              {id === "billing" && invoices.length > 0 && (
                <small className="saas-nav-count">{invoices.length}</small>
              )}
            </button>
          ))}
        </nav>

        <div className="saas-sidebar-bottom">
          <div className="saas-support-card">
            <strong>Prototype workspace</strong>
            <span>Settings, payments, and keys are demo-only.</span>
          </div>
          <button type="button" className="saas-sidebar-user" onClick={() => setShowUserMenu(!showUserMenu)}>
            <span className="saas-avatar">{userInitial}</span>
            <span><strong>{userName}</strong><small>{role}</small></span>
            <span className="saas-chevron">···</span>
          </button>
          {showUserMenu && (
            <div className="saas-user-menu">
              <button type="button" onClick={() => setActivePage("settings")}>Account settings</button>
              <button type="button" onClick={onLogout}>Sign out</button>
            </div>
          )}
        </div>
      </aside>

      <main className="saas-main">
        <div className="saas-demo-banner" role="note">
          <span>DEMO ONLY</span>
          <strong>No payment or billing entitlement is connected.</strong>
          <span>Mock payments never contact external services.</span>
        </div>

        <header className="saas-topbar">
          <div>
            <span className="saas-breadcrumb">Customer workspace</span>
            <h1>{selectedTitle}</h1>
          </div>
          <div className="saas-top-actions">
            <span className="saas-org-name">{organization?.name || "Demo organization"}</span>
            <button
              type="button"
              className="saas-theme-toggle"
              onClick={() => setTheme(theme === "light" ? "dark" : "light")}
              aria-label={`Switch to ${theme === "light" ? "dark" : "light"} mode`}
              title="Toggle color theme"
            >
              {theme === "light" ? "☾" : "☀"}
            </button>
            <div className="saas-notifications-wrap">
              <button
                type="button"
                className="saas-icon-button"
                onClick={() => setShowNotifications(!showNotifications)}
                aria-label={`Notifications, ${visibleActivity.length} recent activities`}
              >
                ♧
                {visibleActivity.length > 0 && <i />}
              </button>
              {showNotifications && (
                <div className="saas-notification-panel">
                  <strong>Recent activity</strong>
                  {visibleActivity.length === 0 ? (
                    <p>No new activity yet.</p>
                  ) : visibleActivity.slice(0, 5).map((item) => (
                    <p key={item.id}>{item.action?.replaceAll(".", " ") || "Workspace updated"}</p>
                  ))}
                </div>
              )}
            </div>
            <button type="button" className="saas-avatar top-avatar" onClick={() => setShowUserMenu(!showUserMenu)} aria-label="Open user menu">
              {userInitial}
            </button>
          </div>
        </header>

        <div className="saas-content">
          {notice && (
            <div className="saas-notice" role="status">
              <span>{notice}</span>
              <button type="button" aria-label="Dismiss message" onClick={() => setNotice("")}>×</button>
            </div>
          )}
          {actionError && (
            <div className="saas-error" role="alert">
              <span>{actionError}</span>
              <button type="button" aria-label="Dismiss error" onClick={() => setActionError("")}>×</button>
            </div>
          )}
          {dataError && (
            <div className="saas-error" role="alert">
              <span>{dataError}</span>
              <button type="button" aria-label="Dismiss error" onClick={() => setDataError("")}>×</button>
            </div>
          )}

          {activePage === "overview" && (
            <section className="saas-page">
              <div className="saas-welcome">
                <div>
                  <span className="saas-eyebrow">OVERVIEW</span>
                  <h2>Welcome, {userName.split(" ")[0]}</h2>
                  <p>Here’s the latest view of DNS activity and your demo workspace.</p>
                </div>
                <span className="saas-welcome-icon">D</span>
              </div>

              {dnsError && <p className="saas-data-source sample">{dnsError}</p>}

              <div className="saas-metric-grid">
                <MetricCard
                  label="SUBSCRIPTION"
                  value={currentSubscription?.planName || "Not active"}
                  detail={currentSubscription?.status || "Choose a plan to start a demo"}
                  tone={currentSubscription ? "green" : ""}
                  icon="◇"
                />
                <MetricCard
                  label="DNS QUERIES ANALYZED"
                  value={Number(dnsData.queries).toLocaleString()}
                  detail={dnsData.source === "local" ? "From linked local capture" : dnsData.source === "demo" ? "Synthetic SOC demo mode" : "Sample data"}
                  tone="blue"
                  icon="⌁"
                />
                <MetricCard
                  label="ACTIVATION KEY"
                  value={activeDemoKey?.key || "Not issued"}
                  detail="Demo key only; no installations registered"
                  tone="purple"
                  icon="⌑"
                />
                <MetricCard
                  label="SOFTWARE DOWNLOADS"
                  value="Coming soon"
                  detail="No customer installer published"
                  tone="amber"
                  icon="↓"
                />
              </div>

              <div className="saas-panel saas-domain-summary">
                <div>
                  <span className="saas-eyebrow">CUSTOMER DOMAIN</span>
                  <h3>{organizationDomain || "Add your domain"}</h3>
                  <p>
                    Domain verification is explicitly simulated. Link an active
                    demo key to share this computer&apos;s existing local capture
                    with this workspace.
                  </p>
                </div>
                <div className="saas-domain-actions">
                  <span className={`saas-domain-status ${organizationDomain ? "pending" : "empty"}`}>
                    {organizationDomainStatus}
                  </span>
                  <button
                    className="saas-button secondary"
                    type="button"
                    onClick={() => setActivePage("settings")}
                  >
                    Manage domain
                  </button>
                  <button
                    className="saas-button secondary"
                    type="button"
                    onClick={() => setActivePage("dns-test")}
                  >
                    Test DNS
                  </button>
                </div>
              </div>

              <div className="saas-panel">
                <div className="saas-panel-header">
                  <div>
                    <h3>DNS query activity</h3>
                    <p>{dnsData.source === "local" ? "Local detection results" : "Sample data"} · query count snapshots</p>
                  </div>
                  <div className="saas-range-switch">
                    {["7d", "30d"].map((range) => (
                      <button
                        key={range}
                        type="button"
                        className={chartRange === range ? "active" : ""}
                        onClick={() => setChartRange(range)}
                      >
                        {range === "7d" ? "7 days" : "30 days"}
                      </button>
                    ))}
                  </div>
                </div>
                <ActivityChart points={chartPoints} />
                <div className="saas-chart-footer">
                  <span>{chartPoints.sample ? "Chart uses sample history" : "Chart uses local history"}</span>
                  <strong>{Number(dnsData.queries).toLocaleString()} total analyzed</strong>
                </div>
              </div>

              <div className="saas-two-column">
                <div className="saas-panel">
                  <div className="saas-panel-header">
                    <div><h3>Threat breakdown</h3><p>Detections grouped by severity</p></div>
                    <span className="saas-data-tag">{dnsData.source === "local" ? "LOCAL" : "SAMPLE"}</span>
                  </div>
                  <ThreatBreakdown values={dnsData.bySeverity} />
                </div>
                <div className="saas-panel">
                  <div className="saas-panel-header">
                    <div><h3>Recent activity</h3><p>Latest local detection events</p></div>
                    <button className="saas-text-button" type="button" onClick={() => setActivePage("billing")}>View billing →</button>
                  </div>
                  <ActivityList items={dnsData.feed} />
                </div>
              </div>
            </section>
          )}

          {activePage === "dns-test" && (
            <section className="saas-page">
              <div className="saas-page-intro">
                <div>
                  <span className="saas-eyebrow">LOCAL INTEGRATION TOOL</span>
                  <h2>DNS Test Lab</h2>
                  <p>Run a single A or AAAA lookup and verify the customer-site-to-dashboard flow.</p>
                </div>
                <a
                  className="saas-button secondary saas-dns-test-link"
                  href={`${LOCAL_DASHBOARD_API}/events`}
                  target="_blank"
                  rel="noreferrer"
                >
                  Open SOC Events
                </a>
              </div>

              <div className="saas-panel saas-dns-test-notice" role="note">
                <strong>Local demo only</strong>
                <p>
                  The lookup uses this computer&apos;s configured DNS resolver. Each run also creates a
                  clearly labeled synthetic event in the local SOC dashboard; it is separate from live
                  detections and is not scored by ML. The DNS Test Lab is disabled until an active demo
                  key links this capture to your workspace. If this computer uses Technitium as its resolver,
                  the real lookup may also appear in its resolver logs.
                </p>
              </div>

              <div className={`saas-panel saas-capture-status ${captureAccess.allowed ? "allowed" : "blocked"}`}>
                <div>
                  <span className="saas-eyebrow">LOCAL CAPTURE ACCESS</span>
                  <h3>{captureAccess.allowed ? "Monitoring enabled" : captureAccess.status === "suspended" ? "Monitoring suspended" : captureAccess.linked ? "Capture linked · read-only" : "Capture not linked"}</h3>
                  <p>{captureAccess.message}</p>
                </div>
                {!captureAccess.allowed && isAdmin && (
                  <button type="button" className="saas-button secondary" onClick={() => setActivePage("activation")}>
                    Link from Activation Keys
                  </button>
                )}
              </div>

              <div className="saas-panel saas-dns-test-layout">
                <form className="saas-dns-test-form" onSubmit={handleDnsTestRun}>
                  <label>
                    Domain
                    <input
                      value={dnsTestDomain}
                      onChange={(event) => {
                        setDnsTestDomain(event.target.value);
                        setDnsTestResult(null);
                      }}
                      maxLength={253}
                      placeholder={organizationDomain || "example.com"}
                      autoCapitalize="none"
                      spellCheck={false}
                      required={!organizationDomain}
                    />
                  </label>
                  <label>
                    Record type
                    <select
                      value={dnsTestType}
                      onChange={(event) => {
                        setDnsTestType(event.target.value);
                        setDnsTestResult(null);
                      }}
                    >
                      <option value="A">A — IPv4 address</option>
                      <option value="AAAA">AAAA — IPv6 address</option>
                    </select>
                  </label>
                  <button
                    className="saas-button primary"
                    type="submit"
                    disabled={!captureAccess.allowed || dnsTestLoading || (!dnsTestDomain.trim() && !organizationDomain)}
                  >
                    {dnsTestLoading ? "Checking DNS..." : captureAccess.allowed ? "Run DNS test" : "Capture link required"}
                  </button>
                </form>

                {dnsTestError && <div className="saas-error" role="alert">{dnsTestError}</div>}

                {dnsTestResult && (
                  <div className={`saas-dns-test-result ${dnsTestResult.lookup.status}`} aria-live="polite">
                    <div className="saas-dns-test-result-head">
                      <div>
                        <span className="saas-eyebrow">LOOKUP RESULT</span>
                        <h3>{dnsTestResult.lookup.domain} · {dnsTestResult.lookup.record_type}</h3>
                      </div>
                      <span className={`saas-dns-test-status ${dnsTestResult.lookup.status}`}>
                        {dnsTestResult.lookup.status.replaceAll("_", " ")}
                      </span>
                    </div>
                    {dnsTestResult.lookup.records.length > 0 ? (
                      <ul className="saas-dns-test-records">
                        {dnsTestResult.lookup.records.map((record) => <li key={record}><code>{record}</code></li>)}
                      </ul>
                    ) : (
                      <p>{dnsTestResult.lookup.message}</p>
                    )}
                    <div className="saas-dns-test-result-foot">
                      <span>Resolver time: {dnsTestResult.lookup.latency_ms} ms</span>
                      <span>Test event: {dnsTestResult.event.id}</span>
                    </div>
                    <small>{dnsTestResult.disclaimer}</small>
                  </div>
                )}
              </div>

              <div className="saas-panel">
                <div className="saas-panel-header">
                  <div>
                    <h3>Recent DNS test events</h3>
                    <p>Stored locally and shown separately from real pipeline detections.</p>
                  </div>
                  <span className="saas-data-tag">SYNTHETIC</span>
                </div>
                {dnsTestEventsLoading ? (
                  <p className="saas-dns-test-empty">Loading local test events...</p>
                ) : visibleDnsTestEvents.length === 0 ? (
                  <p className="saas-dns-test-empty">No DNS Test Lab events yet. Run a DNS test to create one.</p>
                ) : (
                  <div className="saas-dns-test-table-wrap">
                    <table className="saas-dns-test-table">
                      <thead><tr><th>Time</th><th>Domain</th><th>Type</th><th>Result</th><th>Records</th><th>Time</th></tr></thead>
                      <tbody>
                        {visibleDnsTestEvents.map((item) => (
                          <tr key={item.id}>
                            <td>{formatDateTime(item.timestamp)}</td>
                            <td>{item.domain}</td>
                            <td>{item.record_type}</td>
                            <td><span className={`saas-dns-test-status ${item.status}`}>{item.status.replaceAll("_", " ")}</span></td>
                            <td>{item.records?.join(", ") || item.message || "—"}</td>
                            <td>{item.latency_ms} ms</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            </section>
          )}

          {activePage === "subscription" && (
            <section className="saas-page">
              <div className="saas-page-intro">
                <div><span className="saas-eyebrow">PLANS & ACCESS</span><h2>Subscription</h2><p>Compare demo plans and manage your simulated access.</p></div>
                <div className="saas-range-switch">
                  <button type="button" className={billingInterval === "monthly" ? "active" : ""} onClick={() => setBillingInterval("monthly")}>Monthly</button>
                  <button type="button" className={billingInterval === "yearly" ? "active" : ""} onClick={() => setBillingInterval("yearly")}>Yearly</button>
                </div>
              </div>

              <div className="saas-current-subscription">
                <div>
                  <span className="saas-eyebrow">CURRENT STATUS</span>
                  <h3>{currentSubscription?.planName || "No active subscription"}</h3>
                  <p>{currentSubscription ? `${currentSubscription.status} · ${currentSubscription.interval} · ${currentSubscription.status === "Trialing" ? "trial ends" : currentSubscription.status === "Cancelled" ? "access through" : "renews"} ${formatDate(currentSubscription.expiryDate)}` : "Choose a plan and run a mock success to activate demo access."}</p>
                </div>
                <span className={`saas-status ${currentSubscription?.status?.toLowerCase().replace(" ", "-") || "not-active"}`}>
                  {currentSubscription?.status || "Not active"}
                </span>
                {currentSubscription && isAdmin && (
                  <div className="saas-inline-actions">
                    <button type="button" className="saas-button secondary" onClick={() => setDialog({ type: "renew", subscription: currentSubscription })}>Renew</button>
                    {["Active", "Trialing", "Past due"].includes(currentSubscription.status) && (
                      <button type="button" className="saas-button danger-outline" onClick={() => setDialog({ type: "cancel", subscription: currentSubscription })}>Cancel</button>
                    )}
                  </div>
                )}
              </div>

              <div className="saas-plan-grid">
                {DEMO_PLANS.map((plan) => (
                  <article key={plan.id} className={`saas-plan-card ${plan.id === "pro" ? "featured" : ""}`}>
                    {plan.id === "pro" && <span className="saas-plan-badge">POPULAR</span>}
                    <h3>{plan.name}</h3>
                    <p>{plan.description}</p>
                    <strong className="saas-plan-price">{formatMoney(getPlanPriceCents(plan, billingInterval))}<small>/{billingInterval === "monthly" ? "mo" : "yr"}</small></strong>
                    <ul>{plan.features.map((feature) => <li key={feature}><span>✓</span>{feature}</li>)}</ul>
                    <button
                      type="button"
                      className={`saas-button ${plan.id === "pro" ? "primary" : "secondary"}`}
                      disabled={!isAdmin || currentSubscription?.planId === plan.id}
                      onClick={() => setDialog({ type: "plan", plan })}
                    >
                      {currentSubscription?.planId === plan.id ? "Current plan" : currentSubscription ? "Change plan" : "Choose plan"}
                    </button>
                  </article>
                ))}
              </div>

              <div className="saas-panel saas-comparison-panel">
                <h3>Plan comparison</h3>
                <div className="saas-table-wrap">
                  <table className="saas-table">
                    <thead><tr><th>Capability</th>{DEMO_PLANS.map((plan) => <th key={plan.id}>{plan.name}</th>)}</tr></thead>
                    <tbody>
                      {[
                        ["DNS query overview", true, true, true],
                        ["Threat breakdown", false, true, true],
                        ["Demo activation key", false, true, true],
                        ["Team roles", false, false, true],
                      ].map(([label, ...values]) => (
                        <tr key={label}><td>{label}</td>{values.map((available, index) => <td key={index}>{available ? "Included in prototype" : "—"}</td>)}</tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                <p className="saas-footnote">These are illustrative plans. They do not grant paid billing or production access.</p>
              </div>

              {subscriptions.length > 0 && (
                <div className="saas-panel">
                  <div className="saas-panel-header"><div><h3>Subscription history</h3><p>Demo-only status changes</p></div></div>
                  <div className="saas-table-wrap">
                    <table className="saas-table">
                      <thead><tr><th>Plan</th><th>Status</th><th>Term</th><th>Start</th><th>Expiry</th></tr></thead>
                      <tbody>{subscriptions.map((item) => <tr key={item.id}><td>{item.planName}</td><td><span className={`saas-status ${item.status?.toLowerCase().replace(" ", "-")}`}>{item.status}</span></td><td>{item.interval}</td><td>{formatDate(item.startDate)}</td><td>{formatDate(item.expiryDate)}</td></tr>)}</tbody>
                    </table>
                  </div>
                </div>
              )}
            </section>
          )}

          {activePage === "billing" && (
            <section className="saas-page">
              <div className="saas-page-intro"><div><span className="saas-eyebrow">DEMO FINANCIAL RECORDS</span><h2>Billing</h2><p>Search mock invoices. Downloads are watermarked and not valid for payment or tax use.</p></div></div>
              <div className="saas-filter-bar">
                <label className="saas-search">Search invoices<input value={searchText} onChange={(event) => setSearchText(event.target.value)} placeholder="Invoice number or plan" /></label>
                <label className="saas-select-label">Status<select value={invoiceStatus} onChange={(event) => setInvoiceStatus(event.target.value)}><option value="all">All statuses</option><option value="demo_paid">Demo paid</option></select></label>
              </div>
              <div className="saas-panel">
                {filteredInvoices.length === 0 ? <EmptyState title="No invoices yet" detail="Invoices appear here after a successful mock checkout." /> : (
                  <div className="saas-table-wrap">
                    <table className="saas-table">
                      <thead><tr><th>Invoice</th><th>Date</th><th>Plan</th><th>Amount</th><th>Status</th><th></th></tr></thead>
                      <tbody>{filteredInvoices.map((invoice) => <tr key={invoice.id}>
                        <td>{invoice.invoiceNumber}</td>
                        <td>{formatDate(invoice.createdAt)}</td>
                        <td>{invoice.planName}</td>
                        <td>{formatMoney(invoice.amountCents, invoice.currency)}</td>
                        <td><span className="saas-status active">DEMO PAID</span></td>
                        <td><button className="saas-text-button" type="button" onClick={() => downloadInvoice(invoice)}>Download PDF</button></td>
                      </tr>)}</tbody>
                    </table>
                  </div>
                )}
              </div>
              <p className="saas-footnote">Every downloaded invoice contains the watermark “DEMO - NOT A REAL INVOICE”.</p>
            </section>
          )}

          {activePage === "activation" && (
            <section className="saas-page">
              <div className="saas-page-intro"><div><span className="saas-eyebrow">DEMO ENTITLEMENTS</span><h2>Activation keys</h2><p>DEMO keys are not production licenses. An active key can link this computer&apos;s existing local DNS capture to this workspace; no installer is registered.</p></div></div>
              {!isAdmin ? <EmptyState title="Owner or Admin access required" detail="Your Viewer role cannot see or manage activation keys." /> : (
                <>
                  <div className={`saas-panel saas-capture-status ${captureAccess.allowed ? "allowed" : "blocked"}`}>
                    <div>
                      <span className="saas-eyebrow">THIS COMPUTER&apos;S LOCAL CAPTURE</span>
                      <h3>{captureAccess.allowed ? "Linked to this workspace" : captureAccess.status === "suspended" ? "Suspended by administrator" : captureAccess.linked ? "Linked · read-only" : "Not linked"}</h3>
                      <p>{captureAccess.message}</p>
                      {!captureAccess.linked && (
                        <p>Add a primary domain and complete simulated verification in Settings before linking.</p>
                      )}
                    </div>
                    {activeDemoKey && captureAccess.status !== "suspended" && organizationDomain && domainStatus === "verified_demo" && !domainHasUnsavedChanges && (
                      <button
                        type="button"
                        className={`saas-button ${captureAccess.allowed ? "secondary" : "primary"}`}
                        disabled={Boolean(captureLoadingKey)}
                        onClick={() => handleCaptureRegister(activeDemoKey)}
                      >
                        {captureLoadingKey ? "Linking capture..." : captureAccess.allowed ? "Refresh capture link" : "Link local DNS capture"}
                      </button>
                    )}
                    {!captureAccess.linked && activeDemoKey && (!organizationDomain || domainStatus !== "verified_demo" || domainHasUnsavedChanges) && (
                      <button
                        type="button"
                        className="saas-button secondary"
                        onClick={() => setActivePage("settings")}
                      >
                        Set up domain first
                      </button>
                    )}
                    {captureAccess.linked && (
                      <button
                        type="button"
                        className="saas-button secondary"
                        disabled={!isAdmin || actionLoading}
                        onClick={handleCaptureUnlink}
                      >
                        Unlink capture
                      </button>
                    )}
                  </div>
                  {visibleKeys.length === 0 ? (
                    <EmptyState title="No activation keys issued" detail="A successful mock checkout issues a DEMO-prefixed key." />
                  ) : <div className="saas-panel">
                    <div className="saas-table-wrap">
                      <table className="saas-table">
                        <thead><tr><th>Key</th><th>Status</th><th>Created</th><th>Note</th><th>Actions</th></tr></thead>
                        <tbody>{visibleKeys.map((key) => <tr key={key.id}>
                          <td className="saas-key-value">{key.key}</td>
                          <td><span className={`saas-status ${key.status === "active" ? "active" : "cancelled"}`}>{key.status}</span></td>
                          <td>{formatDate(key.createdAt)}</td>
                          <td>Not a production key</td>
                          <td className="saas-row-actions">
                            <button type="button" className="saas-text-button" onClick={() => copyKey(key.key)}>Copy</button>
                            {key.status === "active" && <button type="button" className="saas-text-button danger" onClick={() => setDialog({ type: "revoke", key })}>Revoke</button>}
                          </td>
                        </tr>)}</tbody>
                      </table>
                    </div>
                  </div>}
                </>
              )}
            </section>
          )}

          {activePage === "downloads" && (
            <section className="saas-page">
              <div className="saas-page-intro"><div><span className="saas-eyebrow">SOFTWARE</span><h2>Downloads</h2><p>Only published and verified releases appear here.</p></div></div>
              <article className="saas-download-card">
                <span className="saas-download-icon">↓</span>
                <div><span className="saas-eyebrow">WINDOWS</span><h3>DNSGuard customer installer</h3><p>No customer installer has been published for this demo. The local dashboard runs from the project environment.</p></div>
                <button className="saas-button secondary" type="button" disabled>Coming soon</button>
              </article>
            </section>
          )}

          {activePage === "settings" && (
            <section className="saas-page">
              <div className="saas-page-intro"><div><span className="saas-eyebrow">WORKSPACE PREFERENCES</span><h2>Settings</h2><p>Manage your demo profile and organization.</p></div></div>
              <div className="saas-settings-grid">
                <form className="saas-panel saas-settings-form" onSubmit={handleSettingsSave}>
                  <h3>Organization</h3>
                  <label>Organization name<input value={organizationName} onChange={(event) => setSettingsName(event.target.value)} maxLength={120} required /></label>
                  <label>
                    Primary domain (optional)
                    <input
                      value={organizationDomain}
                      onChange={(event) => setSettingsDomain(event.target.value)}
                      maxLength={253}
                      placeholder="example.com"
                      inputMode="url"
                      autoCapitalize="none"
                      spellCheck={false}
                      disabled={!isAdmin}
                    />
                  </label>
                  <small className="saas-domain-help">
                    Enter a domain only, without https://. The demo can mark
                    verification simulated; it does not query public DNS.
                  </small>
                  {organizationDomain && (
                    <div className="saas-domain-verification">
                      <p>Status: <strong>{organizationDomainStatus}</strong></p>
                      <code>TXT _dnsguard-verification.{organizationDomain} = dnsguard-demo={orgId}</code>
                      <small>This is an example challenge only. No TXT record is checked by this demo.</small>
                      {domainStatus !== "verified_demo" && (
                        <button
                          className="saas-button secondary"
                          type="button"
                          onClick={handleDomainVerification}
                          disabled={!isAdmin || domainVerificationLoading || domainHasUnsavedChanges}
                        >
                          {domainVerificationLoading ? "Updating..." : "Simulate domain verification"}
                        </button>
                      )}
                    </div>
                  )}
                  <label>Account email<input value={user.email || ""} readOnly /></label>
                  <label>Role<input value={role} readOnly /></label>
                  <button className="saas-button primary" type="submit" disabled={!isAdmin || savingSettings}>{savingSettings ? "Saving..." : "Save settings"}</button>
                  {!isAdmin && <small>Only an Owner or Admin can update the organization.</small>}
                </form>
                <div className="saas-panel">
                  <div className="saas-panel-header"><div><h3>Team members</h3><p>Demo accounts and organization roles</p></div><span>{members.length} members</span></div>
                  <div className="saas-team-list">
                    {members.map((member) => <div className="saas-team-row" key={member.id}>
                      <span className="saas-avatar">{(member.fullName || member.email || "?").charAt(0).toUpperCase()}</span>
                      <span><strong>{member.fullName || "Team member"}</strong><small>{member.email}</small></span>
                      <span className="saas-role-pill">{member.role}</span>
                    </div>)}
                    {members.length === 0 && <EmptyState title="No team members" detail="Seeded demo roles appear here." />}
                  </div>
                </div>
              </div>
              <div className="saas-panel saas-reset-panel">
                <div><h3>Reset demo data</h3><p>Removes demo subscriptions, invoices, payment outcomes, activation keys, and DNS demo records. Accounts, team roles, plans, and the audit history remain.</p></div>
                <button type="button" className="saas-button danger-outline" disabled={role !== "Owner"} onClick={() => setDialog({ type: "reset" })}>Reset demo data</button>
              </div>
            </section>
          )}

          <footer className="saas-footer">
            <span>DNSGuard customer workspace · local demo</span>
            <button type="button" className="saas-text-button" onClick={onLogout}>Sign out</button>
          </footer>
        </div>
      </main>

      {dialog && (
        <ConfirmationDialog
          dialog={dialog}
          busy={actionLoading}
          onClose={() => setDialog(null)}
          onConfirm={() => {
            if (dialog.type === "cancel") handleCancelSubscription();
            if (dialog.type === "revoke") handleRevokeKey(dialog.key);
            if (dialog.type === "reset") handleReset();
            if (dialog.type === "plan") {
              const nextPlan = dialog.plan;
              const action = currentSubscription
                ? nextPlan.sortOrder > (DEMO_PLANS.find((plan) => plan.id === currentSubscription.planId)?.sortOrder || 0)
                  ? "upgrade"
                  : "downgrade"
                : "checkout";
              setDialog(null);
              startPlanCheckout(nextPlan, action);
            }
            if (dialog.type === "renew") {
              setDialog(null);
              const currentPlan = DEMO_PLANS.find((plan) => plan.id === dialog.subscription.planId);
              if (currentPlan) startPlanCheckout(currentPlan, "renew");
            }
          }}
        />
      )}
    </div>
  );
}

function MetricCard({ label, value, detail, tone, icon }) {
  return (
    <article className="saas-metric-card">
      <div className="saas-metric-head"><span>{label}</span><i className={tone}>{icon}</i></div>
      <strong className="saas-metric-value">{value}</strong>
      <small>{detail}</small>
    </article>
  );
}

function ThreatBreakdown({ values }) {
  const entries = ["Critical", "High", "Medium", "Low"].map((severity) => [
    severity,
    Number(values?.[severity] || 0),
  ]);
  const max = Math.max(...entries.map(([, count]) => count), 1);
  return (
    <div className="saas-threat-list">
      {entries.map(([severity, count]) => (
        <div className="saas-threat-row" key={severity}>
          <div><span className={`severity-dot ${severity.toLowerCase()}`} /><span>{severity}</span><strong>{count}</strong></div>
          <div className="saas-threat-track"><i className={severity.toLowerCase()} style={{ width: `${(count / max) * 100}%` }} /></div>
        </div>
      ))}
    </div>
  );
}

function ActivityList({ items }) {
  if (!items?.length) {
    return <EmptyState title="No recent events" detail="New DNS detections will appear here." />;
  }
  return (
    <div className="saas-activity-list">
      {items.slice(0, 5).map((item, index) => (
        <div className="saas-activity-item" key={item.id || `${item.rule}-${index}`}>
          <span className={`severity-dot ${String(item.severity || "low").toLowerCase()}`} />
          <span><strong>{item.rule || item.rule_name || "DNS event"}</strong><small>{item.domain || "Domain not recorded"}</small></span>
          <time>{formatDateTime(item.time || item.timestamp || item.query_time)}</time>
        </div>
      ))}
    </div>
  );
}

function EmptyState({ title, detail }) {
  return <div className="saas-empty-state"><span>◇</span><strong>{title}</strong><p>{detail}</p></div>;
}

function ConfirmationDialog({ dialog, busy, onClose, onConfirm }) {
  const content = {
    cancel: {
      title: "Cancel demo subscription?",
      body: "The demo subscription status will change to Cancelled. This does not cancel a real service.",
      confirm: "Confirm cancellation",
    },
    revoke: {
      title: "Revoke demo activation key?",
      body: "The key will be marked revoked in this demo. No installed software is affected.",
      confirm: "Revoke key",
    },
    reset: {
      title: "Reset demo data?",
      body: "This clears subscriptions, invoices, payments, activation keys, and DNS demo records for this organization. This cannot be undone.",
      confirm: "Reset demo data",
    },
    plan: {
      title: `${dialog.plan?.name || "Selected"} demo plan`,
      body: "Continue to the checkout steps to choose a billing term and mock payment result. No charge will be made.",
      confirm: "Continue to checkout",
    },
    renew: {
      title: "Renew demo subscription?",
      body: "Continue to checkout to run a mock renewal. No real payment or billing entitlement is created.",
      confirm: "Continue to renewal",
    },
  }[dialog.type];

  return (
    <div className="saas-modal-backdrop" role="presentation">
      <section className="saas-modal" role="dialog" aria-modal="true" aria-labelledby="saas-modal-title">
        <button type="button" className="saas-modal-close" onClick={onClose} aria-label="Close dialog">×</button>
        <span className="saas-eyebrow">DEMO CONFIRMATION</span>
        <h2 id="saas-modal-title">{content.title}</h2>
        <p>{content.body}</p>
        <div className="saas-modal-actions">
          <button type="button" className="saas-button secondary" onClick={onClose} disabled={busy}>Keep current state</button>
          <button type="button" className={`saas-button ${dialog.type === "reset" || dialog.type === "revoke" || dialog.type === "cancel" ? "danger" : "primary"}`} onClick={onConfirm} disabled={busy}>{content.confirm}</button>
        </div>
      </section>
    </div>
  );
}
