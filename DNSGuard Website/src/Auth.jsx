import { useEffect, useState } from "react";
import {
  createUserWithEmailAndPassword,
  onAuthStateChanged,
  signInWithEmailAndPassword,
  signOut,
  updateProfile,
} from "firebase/auth";
import {
  doc,
  getDoc,
  serverTimestamp,
  setDoc,
} from "firebase/firestore";
import { auth, db } from "./firebase";
import CustomerSaaSDashboard from "./CustomerSaaSDashboard";
import { bootstrapOrganization, getProductErrorMessage } from "./productService";

export default function Auth({
  onClose,
  onPurchaseAuthenticated,
  initialPlan = null,
  successNotice = "",
}) {
  const [mode, setMode] = useState("login");
  const [user, setUser] = useState(null);
  const [profile, setProfile] = useState(null);
  const [loading, setLoading] = useState(false);
  const [profileLoading, setProfileLoading] = useState(true);
  const [error, setError] = useState("");
  const [profileError, setProfileError] = useState("");
  const [fullName, setFullName] = useState("");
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
      "auth/weak-password": "Your password must contain at least 8 characters.",
      "auth/invalid-credential": "Incorrect email or password.",
      "auth/user-disabled": "This account has been disabled.",
      "auth/too-many-requests":
        "Too many attempts. Please wait and try again.",
      "functions/failed-precondition": getProductErrorMessage(error),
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

    if (!fullName.trim() || !companyName.trim()) {
      setError("Please enter your name and organization name.");
      return;
    }
    if (password.length < 8) {
      setError("Your password must contain at least 8 characters.");
      return;
    }
    if (password !== confirmPassword) {
      setError("Your passwords do not match.");
      return;
    }

    setLoading(true);
    try {
      const credential = await createUserWithEmailAndPassword(
        auth,
        email.trim(),
        password,
      );
      await updateProfile(credential.user, { displayName: fullName.trim() });
      await setDoc(doc(db, "users", credential.user.uid), {
        uid: credential.user.uid,
        fullName: fullName.trim(),
        companyName: companyName.trim(),
        email: credential.user.email,
        createdAt: serverTimestamp(),
        accountType: "customer",
      });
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
              {profileError || "Your demo workspace is not linked to this account."}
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
            ? "Create a local demo workspace for your organization."
            : "Sign in to access your DNSGuard customer workspace."}
        </p>
        {mode === "register" && (
          <p className="auth-demo-note">
            Local accounts are stored in the Firebase emulator. Email verification and password reset are not configured.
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
              <label htmlFor="auth-full-name">Full name</label>
              <input
                id="auth-full-name"
                type="text"
                placeholder="Enter your full name"
                value={fullName}
                onChange={(event) => setFullName(event.target.value)}
                autoComplete="name"
                maxLength={120}
                required
              />
              <label htmlFor="auth-company-name">Organization</label>
              <input
                id="auth-company-name"
                type="text"
                placeholder="Enter your organization"
                value={companyName}
                onChange={(event) => setCompanyName(event.target.value)}
                autoComplete="organization"
                maxLength={120}
                required
              />
            </>
          )}

          <label htmlFor="auth-email">Email address</label>
          <input
            id="auth-email"
            type="email"
            placeholder="name@company.com"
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
            minLength={mode === "register" ? 8 : undefined}
            required
          />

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
                minLength={8}
                required
              />
            </>
          )}

          <button type="submit" className="auth-submit" disabled={loading}>
            {loading
              ? "Please wait..."
              : mode === "register"
                ? "Create demo account"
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
          Local prototype only. No payment is collected and no production
          subscription, license, or installer is issued.
        </p>
      </div>
    </div>
  );
}
