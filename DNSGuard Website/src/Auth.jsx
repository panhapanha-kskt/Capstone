import { useEffect, useState } from "react";
import {
  onAuthStateChanged,
  signInWithEmailAndPassword,
  signOut,
} from "firebase/auth";
import { doc, getDoc } from "firebase/firestore";
import { auth, db } from "./firebase";
import CustomerSaaSDashboard from "./CustomerSaaSDashboard";
import { registerDemoAccount, warmUpFunction } from "./demoService";
import { bootstrapOrganization, getProductErrorMessage } from "./productService";

const GMAIL_PATTERN = /^[a-z0-9](?:[a-z0-9.+_-]{0,62}[a-z0-9])?@gmail\.com$/i;
const USERNAME_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{2,29}$/;
const PASSWORD_RULE =
  "Password must be at least 12 characters and include a letter, a number, and a symbol.";

const BACKEND_NOT_READY =
  "DNSGuard is temporarily unavailable. Please try again in a moment.";

// Same rule the backend enforces (functions/demoLogic.js).
function isStrongPassword(value) {
  const length = Array.from(value).length;
  return (
    length >= 12 &&
    length <= 128 &&
    /\p{L}/u.test(value) &&
    /\p{N}/u.test(value) &&
    /[^\p{L}\p{N}\s]/u.test(value)
  );
}

export default function Auth({
  onClose,
  onPurchaseAuthenticated,
  initialPlan = null,
  successNotice = "",
}) {
  const [mode, setMode] = useState("login");

  useEffect(() => {
    if (mode === "register") warmUpFunction("registerDemoAccount");
  }, [mode]);
  const [user, setUser] = useState(null);
  const [profile, setProfile] = useState(null);
  const [loading, setLoading] = useState(false);
  const [profileLoading, setProfileLoading] = useState(true);
  const [error, setError] = useState("");
  const [profileError, setProfileError] = useState("");
  const [username, setUsername] = useState("");
  const [companyName, setCompanyName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");

  useEffect(() => {
    let active = true;
    const unsubscribe = onAuthStateChanged(auth, async (currentUser) => {
      if (!active) return;
      setUser(currentUser);
      setProfileError("");

      if (!currentUser) {
        setProfile(null);
        setProfileLoading(false);
        return;
      }

      setProfileLoading(true);
      try {
        const savedProfile = await ensureDemoProfile(currentUser);
        if (active) setProfile(savedProfile);
      } catch (loadError) {
        console.error("Customer workspace initialization failed:", loadError);
        if (active) {
          setProfile(null);
          setProfileError(getFriendlyError(loadError));
        }
      } finally {
        if (active) setProfileLoading(false);
      }
    });

    return () => {
      active = false;
      unsubscribe();
    };
  }, []);

  async function ensureDemoProfile(currentUser) {
    const profileRef = doc(db, "users", currentUser.uid);
    let profileSnapshot = await getDoc(profileRef);
    if (!profileSnapshot.exists()) {
      throw new Error("Your account profile was not found. Please register again.");
    }

    let savedProfile = profileSnapshot.data();
    if (!savedProfile.orgId) {
      await bootstrapOrganization({
        organizationName: savedProfile.companyName,
      });
      profileSnapshot = await getDoc(profileRef);
      savedProfile = profileSnapshot.data();
    }
    return savedProfile;
  }

  function getFriendlyError(error) {
    const code = error?.code || "";
    const messages = {
      "auth/email-already-in-use":
        "This email is already registered. Please log in.",
      "auth/invalid-email": "Please enter a valid email address.",
      "auth/weak-password": PASSWORD_RULE,
      "auth/invalid-credential": "Incorrect email or password.",
      "auth/user-not-found":
        "No account uses this email. Check it, or create an account.",
      "auth/wrong-password": "Incorrect email or password.",
      "auth/user-disabled": "This account has been disabled.",
      "auth/too-many-requests":
        "Too many attempts. Please wait and try again.",
      "functions/failed-precondition": getProductErrorMessage(error),
      "functions/invalid-argument": error?.message,
      "functions/already-exists": error?.message,
      "functions/internal": BACKEND_NOT_READY,
      "functions/not-found": BACKEND_NOT_READY,
      "functions/unavailable": BACKEND_NOT_READY,
      "functions/permission-denied":
        "Your account does not have permission to complete this action.",
      "permission-denied":
        "Your account profile could not be loaded. Please try again.",
      "firestore/permission-denied":
        "Your account profile could not be loaded. Please try again.",
    };

    return messages[code] || error?.message || "Something went wrong. Please try again.";
  }

  function switchMode(nextMode) {
    setMode(nextMode);
    setError("");
  }

  async function handleRegister(event) {
    event.preventDefault();
    setError("");

    const gmailAddress = email.trim().toLowerCase();
    if (!USERNAME_PATTERN.test(username.trim())) {
      setError("Username must be 3-30 characters: letters, numbers, dot, underscore, or hyphen.");
      return;
    }
    if (!GMAIL_PATTERN.test(gmailAddress)) {
      setError("Please register with a Gmail address (name@gmail.com).");
      return;
    }
    if (!isStrongPassword(password)) {
      setError(PASSWORD_RULE);
      return;
    }
    if (password !== confirmPassword) {
      setError("Your passwords do not match.");
      return;
    }

    setLoading(true);
    try {
      // The local backend checks the Gmail address and username again, then
      // creates the sign-in, profile, and Owner workspace together.
      await registerDemoAccount({
        email: gmailAddress,
        username: username.trim(),
        password,
        organizationName: companyName.trim(),
      });
      const credential = await signInWithEmailAndPassword(
        auth,
        gmailAddress,
        password,
      );
      const savedProfile = await ensureDemoProfile(credential.user);
      setProfile(savedProfile);
      onPurchaseAuthenticated?.();
    } catch (registrationError) {
      console.error("Registration failed:", registrationError);
      setError(getFriendlyError(registrationError));
    } finally {
      setLoading(false);
    }
  }

  async function handleLogin(event) {
    event.preventDefault();
    setError("");
    setLoading(true);
    try {
      const credential = await signInWithEmailAndPassword(
        auth,
        email.trim(),
        password,
      );
      await ensureDemoProfile(credential.user);
      onPurchaseAuthenticated?.();
    } catch (loginError) {
      console.error("Sign-in failed:", loginError);
      setError(getFriendlyError(loginError));
    } finally {
      setLoading(false);
    }
  }

  async function handleLogout() {
    try {
      await signOut(auth);
      setPassword("");
      setEmail("");
      setMode("login");
    } catch (logoutError) {
      console.error("Sign-out failed:", logoutError);
      setProfileError("Unable to sign out. Please try again.");
    }
  }

  if (user) {
    if (profileLoading) {
      return (
        <div className="auth-page">
          <div className="dashboard-loading">
            <div className="loading-spinner" />
            <p>Loading your DNSGuard workspace...</p>
          </div>
        </div>
      );
    }

    if (profileError || !profile?.orgId) {
      return (
        <main className="auth-page">
          <section className="auth-card" role="alert">
            <div className="auth-brand">
              <span className="auth-brand-icon">D</span>
              <span>DNS<span>Guard</span></span>
            </div>
            <h1>Workspace unavailable</h1>
            <p className="auth-description">
              {profileError || "Your workspace is not linked to this account."}
            </p>
            <button className="auth-submit" type="button" onClick={handleLogout}>
              Sign out
            </button>
          </section>
        </main>
      );
    }

    return (
      <CustomerSaaSDashboard
        user={user}
        profile={profile}
        initialPlan={initialPlan}
        onLogout={handleLogout}
        successNotice={successNotice}
      />
    );
  }

  return (
    <div className="auth-page">
      <div className="auth-card">
        <div className="auth-brand">
          <span className="auth-brand-icon">D</span>
          <span>
            DNS<span>Guard</span>
          </span>
        </div>

        <p className="auth-eyebrow">DNS SECURITY MONITORING PLATFORM</p>
        <h1>{mode === "register" ? "Create your account" : "Welcome back"}</h1>
        <p className="auth-description">
          {mode === "register"
            ? "Create your DNSGuard workspace to monitor your organization's DNS."
            : "Sign in to access your DNSGuard customer workspace."}
        </p>
        {mode === "register" && (
          <p className="auth-demo-note">
            Register with your Gmail address, a username, and a password. You will use the same username and password to sign in to the SOC console.
          </p>
        )}

        <div className="auth-tabs" role="tablist" aria-label="Account access">
          <button
            className={mode === "login" ? "selected" : ""}
            onClick={() => switchMode("login")}
            type="button"
            role="tab"
            aria-selected={mode === "login"}
          >
            Log In
          </button>
          <button
            className={mode === "register" ? "selected" : ""}
            onClick={() => switchMode("register")}
            type="button"
            role="tab"
            aria-selected={mode === "register"}
          >
            Register
          </button>
        </div>

        {error && <div className="auth-message error" role="alert">{error}</div>}

        <form onSubmit={mode === "register" ? handleRegister : handleLogin}>
          {mode === "register" && (
            <>
              <label htmlFor="auth-username">Username</label>
              <input
                id="auth-username"
                type="text"
                placeholder="Choose a username"
                value={username}
                onChange={(event) => setUsername(event.target.value)}
                autoComplete="username"
                minLength={3}
                maxLength={30}
                pattern="[A-Za-z0-9][A-Za-z0-9._\-]{2,29}"
                title="3-30 characters: letters, numbers, dot, underscore, or hyphen"
                required
              />
              <label htmlFor="auth-company-name">Organization (optional)</label>
              <input
                id="auth-company-name"
                type="text"
                placeholder="Your organization or team name"
                value={companyName}
                onChange={(event) => setCompanyName(event.target.value)}
                autoComplete="organization"
                maxLength={100}
              />
            </>
          )}

          <label htmlFor="auth-email">
            {mode === "register" ? "Gmail address" : "Email address"}
          </label>
          <input
            id="auth-email"
            type="email"
            placeholder="name@gmail.com"
            value={email}
            onChange={(event) => setEmail(event.target.value)}
            autoComplete="email"
            required
          />

          <label htmlFor="auth-password">Password</label>
          <input
            id="auth-password"
            type="password"
            placeholder="Enter your password"
            value={password}
            onChange={(event) => setPassword(event.target.value)}
            autoComplete={mode === "register" ? "new-password" : "current-password"}
            minLength={mode === "register" ? 12 : undefined}
            maxLength={128}
            aria-describedby={mode === "register" ? "auth-password-hint" : undefined}
            required
          />
          {mode === "register" && (
            <p id="auth-password-hint" className="auth-field-hint">
              At least 12 characters, with a letter, a number, and a symbol.
            </p>
          )}

          {mode === "register" && (
            <>
              <label htmlFor="auth-confirm-password">Confirm password</label>
              <input
                id="auth-confirm-password"
                type="password"
                placeholder="Confirm your password"
                value={confirmPassword}
                onChange={(event) => setConfirmPassword(event.target.value)}
                autoComplete="new-password"
                minLength={12}
                required
              />
            </>
          )}

          <button type="submit" className="auth-submit" disabled={loading}>
            {loading
              ? "Please wait..."
              : mode === "register"
                ? "Create account"
                : "Log in"}
          </button>
        </form>

        <p className="auth-switch">
          {mode === "register"
            ? "Already have an account?"
            : "Don't have an account?"}
          <button
            type="button"
            onClick={() => switchMode(mode === "register" ? "login" : "register")}
          >
            {mode === "register" ? "Log in" : "Create account"}
          </button>
        </p>

        {onClose && (
          <button className="auth-back" type="button" onClick={onClose}>
            ← Back to homepage
          </button>
        )}

        <p className="auth-legal">
          By continuing you agree to use DNSGuard for authorized security
          monitoring only.
        </p>
      </div>
    </div>
  );
}
