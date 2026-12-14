package main

import (
	"bytes"
	"context"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

const maxJSONBody = 64 << 10
const cookieName = "soc_session"
const minPasswordIterations = 600000

type credential struct {
	Username    string `json:"username"`
	Analyst     string `json:"analyst"`
	SaltHex     string `json:"salt_hex"`
	HashHex     string `json:"hash_hex"`
	TokenSHA256 string `json:"token_sha256"`
	Iterations  int    `json:"iterations"`
}
type loginAttempt struct {
	count int
	until time.Time
}
type session struct {
	analyst string
	expires time.Time
	// Set for a DNSGuard website customer: the workspace, token, and subscription the
	// session depends on, and when the backend last confirmed they are still valid.
	customer *customerSession
}
type customerSession struct {
	OrganizationID string `json:"organization_id"`
	KeyDocumentID  string `json:"key_document_id"`
	SubscriptionID string `json:"subscription_id"`
	checked        time.Time
}

// How long a customer session is trusted before the token and subscription are checked again.
const customerRecheckInterval = time.Minute

type actorContextKey struct{}
type gateway struct {
	backend       *url.URL
	proxy         *httputil.ReverseProxy
	// slowProxy serves the few calls that legitimately take minutes (model
	// promote/rollback run the promotion gate first); see slowRoute.
	slowProxy     *httputil.ReverseProxy
	internalToken string
	credentials   []credential
	secureCookie  bool
	publicHost    string
	// customerPortal lets the local DNSGuard customer website reach its few
	// workspace routes without an analyst session (see portalRoute).
	customerPortal bool
	// customerLogin lets a DNSGuard website customer sign in to the SOC with their
	// website username, password, and access token (checked by the Python backend).
	customerLogin bool
	backendClient *http.Client

	mu            sync.Mutex
	sessions      map[string]session
	loginAttempts map[string]loginAttempt
}

func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func loadCredentials(path string) ([]credential, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var records []credential
	if err := json.Unmarshal(b, &records); err != nil {
		return nil, err
	}
	if len(records) == 0 {
		return nil, errors.New("at least one credential is required")
	}
	seen := map[string]bool{}
	for _, c := range records {
		if c.Username == "" || len(c.Username) > 80 || c.Analyst == "" || seen[c.Username] || c.Iterations < minPasswordIterations || c.Iterations > 2000000 {
			return nil, errors.New("invalid or duplicate credential")
		}
		salt, saltErr := hex.DecodeString(c.SaltHex)
		hash, hashErr := hex.DecodeString(c.HashHex)
		tokenHash, tokenErr := hex.DecodeString(c.TokenSHA256)
		if saltErr != nil || hashErr != nil || tokenErr != nil || len(salt) < 16 || len(hash) != 32 || len(tokenHash) != 32 {
			return nil, errors.New("invalid password hash record")
		}
		seen[c.Username] = true
	}
	return records, nil
}

// slowRouteTimeout bounds model promote/rollback, which run the promotion gate
// (minutes) before answering; every other route keeps the 30 s header timeout.
const slowRouteTimeout = 15 * time.Minute

var slowRoutePattern = regexp.MustCompile(`/api/models/(rollback|[A-Za-z0-9._-]+/promote)$`)

// slowRoute reports whether a request is a model promote or rollback POST.
func slowRoute(r *http.Request) bool {
	return r.Method == http.MethodPost && slowRoutePattern.MatchString(r.URL.Path)
}

// forward sends the request to the backend, giving slow routes the long timeout.
func (g *gateway) forward(w http.ResponseWriter, r *http.Request) {
	if g.slowProxy != nil && slowRoute(r) {
		g.slowProxy.ServeHTTP(w, r)
		return
	}
	g.proxy.ServeHTTP(w, r)
}

func newGateway(backend, secret string, credentials []credential, secure bool) (*gateway, error) {
	u, err := url.Parse(backend)
	if err != nil || u.Scheme != "http" || u.Hostname() == "" {
		return nil, errors.New("backend must be a loopback HTTP URL")
	}
	if ip := net.ParseIP(u.Hostname()); ip == nil || !ip.IsLoopback() {
		return nil, errors.New("backend must use a loopback IP address")
	}
	if len(secret) < 32 {
		return nil, errors.New("SOC_INTERNAL_TOKEN must be at least 32 characters")
	}
	g := &gateway{backend: u, internalToken: secret, credentials: credentials, secureCookie: secure, sessions: map[string]session{}, loginAttempts: map[string]loginAttempt{}}
	g.backendClient = &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{Proxy: nil}}
	g.proxy = httputil.NewSingleHostReverseProxy(u)
	g.proxy.Transport = &http.Transport{Proxy: nil, MaxIdleConnsPerHost: 16, ResponseHeaderTimeout: 30 * time.Second}
	g.proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		jsonError(w, http.StatusBadGateway, "Python backend unavailable")
	}
	g.slowProxy = httputil.NewSingleHostReverseProxy(u)
	g.slowProxy.Transport = &http.Transport{Proxy: nil, MaxIdleConnsPerHost: 2, ResponseHeaderTimeout: slowRouteTimeout}
	g.slowProxy.ErrorHandler = g.proxy.ErrorHandler
	g.proxy.ModifyResponse = func(resp *http.Response) error {
		if resp.Request.URL.Path != "/api/analysts" || resp.StatusCode != 200 {
			return nil
		}
		actor, _ := resp.Request.Context().Value(actorContextKey{}).(string)
		defer resp.Body.Close()
		var payload struct {
			Records []map[string]any `json:"records"`
			Scope   any              `json:"scope"`
		}
		if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&payload); err != nil {
			return err
		}
		filtered := make([]map[string]any, 0, 1)
		for _, record := range payload.Records {
			if record["id"] == actor {
				filtered = append(filtered, record)
			}
		}
		b, err := json.Marshal(map[string]any{"records": filtered, "authenticated": true, "scope": payload.Scope})
		if err != nil {
			return err
		}
		resp.Body = io.NopCloser(bytes.NewReader(b))
		resp.ContentLength = int64(len(b))
		resp.Header.Set("Content-Length", fmt.Sprint(len(b)))
		resp.Header.Del("ETag")
		return nil
	}
	return g, nil
}

func securityHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "no-store")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
}
func jsonError(w http.ResponseWriter, code int, message string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": message})
}
func sameOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	site := r.Header.Get("Sec-Fetch-Site")
	if origin != "" {
		// An exact Origin is stronger evidence than Sec-Fetch-Site. Some browser
		// contexts report "same-site" even for a request to this exact host.
		// An opaque Origin is acceptable only when the browser's protected
		// Fetch Metadata header says the request came from this exact origin.
		if origin == "null" {
			return site == "same-origin"
		}
		return origin == "http://"+r.Host || origin == "https://"+r.Host
	}
	return site == "" || site == "same-origin" || site == "none"
}
func loginOriginAllowed(r *http.Request) bool {
	// A direct browser navigation may submit a form from an opaque origin.
	// Browsers mark this as Origin: null plus Sec-Fetch-Site: none. This
	// exception applies only to credential sign-in, never to SOC write routes.
	return sameOrigin(r) || (r.Header.Get("Origin") == "null" && r.Header.Get("Sec-Fetch-Site") == "none")
}
func validPassword(password string) bool {
	if len(password) > 256 || !utf8.ValidString(password) || utf8.RuneCountInString(password) < 12 {
		return false
	}
	letter, number, symbol := false, false, false
	for _, char := range password {
		letter = letter || unicode.IsLetter(char)
		number = number || unicode.IsDigit(char)
		symbol = symbol || unicode.IsPunct(char) || unicode.IsSymbol(char)
	}
	return letter && number && symbol
}
func (g *gateway) verifyCredentials(username, password, token string) string {
	if len(username) == 0 || len(username) > 80 || !validPassword(password) || len(token) < 32 || len(token) > 256 {
		return ""
	}
	tokenSum := sha256.Sum256([]byte(token))
	for _, c := range g.credentials {
		if c.Username != username {
			continue
		}
		salt, _ := hex.DecodeString(c.SaltHex)
		want, _ := hex.DecodeString(c.HashHex)
		wantToken, _ := hex.DecodeString(c.TokenSHA256)
		got, err := pbkdf2.Key(sha256.New, password, salt, c.Iterations, len(want))
		if err == nil && subtle.ConstantTimeCompare(got, want) == 1 && subtle.ConstantTimeCompare(tokenSum[:], wantToken) == 1 {
			return c.Analyst
		}
	}
	return ""
}
func (g *gateway) loginLimited(remote string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	a := g.loginAttempts[remote]
	if time.Now().After(a.until) {
		delete(g.loginAttempts, remote)
		return false
	}
	return a.count >= 5
}
func remoteIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err == nil {
		return host
	}
	return remoteAddr
}
func (g *gateway) loginFailed(remote string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	a := g.loginAttempts[remote]
	if time.Now().After(a.until) {
		a = loginAttempt{until: time.Now().Add(5 * time.Minute)}
	}
	a.count++
	g.loginAttempts[remote] = a
}
func (g *gateway) hostAllowed(hostport string) bool {
	host := hostport
	if parsed, _, err := net.SplitHostPort(hostport); err == nil {
		host = parsed
	}
	host = strings.Trim(host, "[]")
	if g.publicHost != "" {
		return strings.EqualFold(host, g.publicHost)
	}
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

// backendJSON posts a JSON body to a private backend route and decodes the JSON reply.
func (g *gateway) backendJSON(path string, body any, out any) (int, error) {
	encoded, err := json.Marshal(body)
	if err != nil {
		return 0, err
	}
	req, err := http.NewRequest(http.MethodPost, g.backend.String()+path, bytes.NewReader(encoded))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-SOC-Request", "1")
	req.Header.Set("X-SOC-Internal-Token", g.internalToken)
	resp, err := g.backendClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(out); err != nil {
		return resp.StatusCode, err
	}
	return resp.StatusCode, nil
}

// verifyCustomer asks the backend to check a website customer's username, password, and
// access token. It returns the SOC identity and session details, or a message for the
// sign-in page when the customer is refused.
func (g *gateway) verifyCustomer(username, password, token string) (string, *customerSession, string) {
	if len(username) == 0 || len(username) > 80 || !validPassword(password) || len(token) < 19 || len(token) > 256 {
		return "", nil, ""
	}
	var reply struct {
		customerSession
		OK    bool   `json:"ok"`
		Actor string `json:"actor"`
		Error string `json:"error"`
	}
	status, err := g.backendJSON("/api/customer-login", map[string]string{"username": username, "password": password, "access_token": token}, &reply)
	if err != nil || status == http.StatusServiceUnavailable {
		log.Printf("customer sign-in unavailable: status=%d err=%v detail=%q", status, err, reply.Error)
		return "", nil, "Customer sign-in is unavailable right now. Check that the DNSGuard website services are running."
	}
	if status != http.StatusOK || !reply.OK || reply.Actor == "" || reply.OrganizationID == "" {
		return "", nil, reply.Error
	}
	details := reply.customerSession
	details.checked = time.Now()
	return reply.Actor, &details, ""
}

// customerStillEntitled re-checks a customer session's token and subscription. A backend
// that cannot be reached is not treated as a refusal: the proxied request fails anyway.
func (g *gateway) customerStillEntitled(c customerSession) bool {
	var reply struct {
		OK bool `json:"ok"`
	}
	status, err := g.backendJSON("/api/customer-login/check", c, &reply)
	if err != nil || status != http.StatusOK {
		return true
	}
	return reply.OK
}

func (g *gateway) identity(r *http.Request) string {
	c, err := r.Cookie(cookieName)
	if err != nil || len(c.Value) != 64 {
		return ""
	}
	g.mu.Lock()
	s, ok := g.sessions[c.Value]
	if ok && time.Now().After(s.expires) {
		delete(g.sessions, c.Value)
		ok = false
	}
	recheck := ok && s.customer != nil && time.Since(s.customer.checked) > customerRecheckInterval
	var snapshot customerSession
	if recheck {
		// Mark it checked now so concurrent requests do not all ask the backend.
		s.customer.checked = time.Now()
		snapshot = *s.customer
	}
	g.mu.Unlock()
	if !ok {
		return ""
	}
	if recheck && !g.customerStillEntitled(snapshot) {
		g.mu.Lock()
		delete(g.sessions, c.Value)
		g.mu.Unlock()
		log.Printf("customer session ended: token or subscription no longer active (%s)", s.analyst)
		return ""
	}
	return s.analyst
}

// customerOrg returns the workspace of a signed-in DNSGuard website customer, or "".
func (g *gateway) customerOrg(r *http.Request) string {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return ""
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if s, ok := g.sessions[c.Value]; ok && s.customer != nil {
		return s.customer.OrganizationID
	}
	return ""
}

// Analyst-only areas a customer never sees: analyst lists and audit, other workspaces,
// integrations, exports and shift handovers. (Model training is allowed — see customerTrainingPrefixes.)
var customerBlockedPrefixes = []string{
	"/api/audit", "/api/customers", "/api/customer-workspaces", "/api/integrations",
	"/api/feedback", "/api/reports", "/api/triage/handover", "/api/suppressions",
	"/api/run", "/api/mode",
}

// Model training is open to customers (view and use), so these bypass the read-only rule.
var customerTrainingPrefixes = []string{"/training"}

// Triage case actions (claim / escalate / close / declare / checklist / release / reopen) are
// open to customers so they can work the alerts on their own domain. These are the only write
// routes customers may POST to; the backend still enforces Tier guardrails and scopes every
// case to the customer's own domain. Tier-2 approvals (/api/triage/requests) and shift
// handovers (/api/triage/handover) stay analyst-only via the read-only rule below.
var customerWritePrefixes = []string{"/api/triage/case/"}

// customerMayUse: customers get a read-only view (GET/HEAD) outside the analyst-only areas,
// plus full access to the model-training console and triage case actions on their own domain.
func customerMayUse(r *http.Request) bool {
	for _, prefix := range customerTrainingPrefixes {
		if r.URL.Path == prefix || strings.HasPrefix(r.URL.Path, prefix+"/") {
			return true
		}
	}
	for _, prefix := range customerWritePrefixes {
		if strings.HasPrefix(r.URL.Path, prefix) {
			return true
		}
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	for _, prefix := range customerBlockedPrefixes {
		if r.URL.Path == prefix || strings.HasPrefix(r.URL.Path, prefix+"/") {
			return false
		}
	}
	return true
}

//go:embed login-background.css
var loginBackgroundCSS string

//go:embed login-background.js
var loginBackgroundJS string

const loginPage = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="color-scheme" content="dark">
<title>Sign in · DNSGuard SOC</title>
<style>
:root{--accent:#22D3EE;--accent-hi:#67E8F9;--text:#E8EEF5;--muted:#8E9BAB;--line:#3E4B5A;--line-hover:#566577;--field:rgba(255,255,255,.03);--err:#F87171;--warn:#FBBF24;--ok:#34D399;--ease:cubic-bezier(.22,1,.36,1);--sans:Inter,"Segoe UI Variable","Segoe UI",system-ui,-apple-system,BlinkMacSystemFont,Roboto,sans-serif}
*,*::before,*::after{box-sizing:border-box}
[hidden]{display:none !important}
body{margin:0;color:var(--text);font:15px/1.5 var(--sans);-webkit-font-smoothing:antialiased;-moz-osx-font-smoothing:grayscale}
%s
body.soc-login-page{display:block}
.login-shell{position:relative;z-index:1;min-height:100vh;min-height:100dvh;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:22px;padding:32px 16px}
.soc-login-page .login-shell .login-card{position:relative;z-index:1;width:min(384px,calc(100vw - 32px));margin:0;padding:40px 32px 32px;border:1px solid rgba(255,255,255,.08);border-radius:18px;background:rgba(9,14,22,.72);-webkit-backdrop-filter:blur(20px) saturate(140%%);backdrop-filter:blur(20px) saturate(140%%);box-shadow:inset 0 1px 0 rgba(255,255,255,.05),0 24px 60px -12px rgba(0,0,0,.6);animation:login-card-in 500ms var(--ease) both}
.soc-login-page .login-shell .login-card::before{inset:-1px 48px auto;height:1px;border-radius:0;background:linear-gradient(90deg,transparent,rgba(103,232,249,.5),transparent)}
.soc-login-page .login-shell .login-card.has-error{animation:login-card-in 500ms var(--ease) both,login-shake 360ms ease-in-out 520ms}
.login-head{text-align:center;margin:0 0 28px}
.brand-tile{width:48px;height:48px;margin:0 auto 18px;display:grid;place-items:center;border-radius:14px;background:linear-gradient(180deg,rgba(34,211,238,.14),rgba(34,211,238,.03));border:1px solid rgba(34,211,238,.22);box-shadow:0 8px 24px -8px rgba(34,211,238,.35)}
.brand-tile svg{width:26px;height:26px}
.soc-login-page .login-card h1{margin:0 0 6px;font-size:22px;line-height:1.25;font-weight:600;letter-spacing:-.02em;color:#F5F8FB}
.soc-login-page .login-card .login-sub{margin:0;font-size:14px;color:var(--muted)}
.login-alert{display:flex;gap:9px;align-items:flex-start;margin:0 0 18px;padding:10px 12px;border-radius:10px;border:1px solid rgba(248,113,113,.3);background:rgba(248,113,113,.07);color:#FCA5A5;font-size:13px;line-height:1.45;animation:login-fade 260ms ease-out both}
.login-alert svg{flex:none;width:16px;height:16px;margin-top:1px;color:var(--err)}
.login-alert:focus{outline:none}
.field{margin:0 0 16px}
.field>label{display:block;margin:0 0 7px;font-size:13px;font-weight:500;color:#B8C3CF}
.soc-login-page .login-card input:not([type=checkbox]){display:block;width:100%%;height:44px;margin:0;padding:0 14px;border:1px solid var(--line);border-radius:10px;background:var(--field);color:var(--text);caret-color:var(--accent-hi);font:15px/1.2 var(--sans);transition:border-color 160ms ease-out,box-shadow 160ms ease-out,background-color 160ms ease-out}
.soc-login-page .login-card input:not([type=checkbox]):hover{border-color:var(--line-hover)}
.soc-login-page .login-card input:not([type=checkbox]):focus,.soc-login-page .login-card input:not([type=checkbox]):focus-visible{outline:none;border-color:rgba(34,211,238,.8);background:rgba(255,255,255,.045);box-shadow:0 0 0 3px rgba(34,211,238,.18)}
.soc-login-page .login-card input:-webkit-autofill{-webkit-text-fill-color:var(--text);box-shadow:0 0 0 1000px #0C131C inset;caret-color:var(--accent-hi)}
.soc-login-page .login-card input:-webkit-autofill:focus{box-shadow:0 0 0 1000px #0C131C inset,0 0 0 3px rgba(34,211,238,.18)}
.soc-login-page .login-card .input-wrap{position:relative}
.soc-login-page .login-card .input-wrap input{padding-right:46px}
.reveal-toggle{position:absolute;top:4px;right:4px;width:36px;height:36px;display:grid;place-items:center;padding:0;border:0;border-radius:8px;background:transparent;color:#6F7D8D;cursor:pointer;transition:color 150ms ease-out,background-color 150ms ease-out}
.reveal-toggle:hover{color:var(--text);background:rgba(255,255,255,.06)}
.reveal-toggle svg{width:17px;height:17px}
.reveal-toggle .icon-hide,.reveal-toggle[aria-pressed=true] .icon-show{display:none}
.reveal-toggle[aria-pressed=true] .icon-hide{display:block}
.caps-warning{display:flex;align-items:center;gap:6px;margin:0;max-height:0;overflow:hidden;opacity:0;font-size:12px;font-weight:500;color:var(--warn);transition:opacity 160ms ease-out,max-height 160ms ease-out,margin 160ms ease-out}
.caps-warning.is-on{max-height:22px;margin-top:7px;opacity:1}
.caps-warning svg{width:13px;height:13px;flex:none}
.remember-block{margin:2px 0 22px}
.soc-login-page .login-card .remember{position:relative;display:inline-flex;align-items:center;gap:9px;min-height:28px;margin:0;color:#B8C3CF;font-size:13px;cursor:pointer;user-select:none}
.soc-login-page .login-card .remember input{position:absolute;left:0;top:50%%;width:18px;height:18px;margin:-9px 0 0;opacity:0;cursor:pointer}
.check{width:18px;height:18px;flex:none;display:grid;place-items:center;border:1px solid var(--line-hover);border-radius:5px;background:var(--field);transition:background-color 150ms ease-out,border-color 150ms ease-out}
.check svg{width:11px;height:11px;color:#04121A;opacity:0;transform:scale(.6);transition:opacity 150ms ease-out,transform 150ms var(--ease)}
.remember:hover .check{border-color:#71808F}
.remember input:checked+.check{background:var(--accent);border-color:var(--accent)}
.remember input:checked+.check svg{opacity:1;transform:none}
.remember input:focus-visible+.check{outline:2px solid var(--accent-hi);outline-offset:2px}
.warn{display:none;margin:6px 0 0 27px;font-size:12px;line-height:1.45;color:#D9B867}
.remember-block:has(#remember:checked) .warn{display:block}
.soc-login-page .login-card .submit{position:relative;display:flex;align-items:center;justify-content:center;gap:9px;width:100%%;height:44px;margin:0;padding:0 16px;border:0;border-radius:10px;background:linear-gradient(180deg,#4FE0F5,#1CC4DE);color:#03141B;font:600 14.5px/1 var(--sans);cursor:pointer;box-shadow:inset 0 1px 0 rgba(255,255,255,.35),0 6px 18px -8px rgba(34,211,238,.55);transition:filter 150ms ease-out,transform 90ms ease-out}
.soc-login-page .login-card .submit:hover{filter:brightness(1.07)}
.soc-login-page .login-card .submit:active{transform:scale(.985)}
.soc-login-page .login-card .submit:disabled{cursor:progress;filter:saturate(.8) brightness(.92);transform:none}
.soc-login-page .login-card button:focus-visible{outline:2px solid var(--accent-hi);outline-offset:2px}
.submit-spinner{display:none;width:17px;height:17px}
.submit.is-loading .submit-spinner{display:block;animation:login-spin 800ms linear infinite}
.card-foot{display:flex;justify-content:center;margin-top:16px}
.secure-note{display:inline-flex;align-items:center;gap:6px;margin:0;font-size:12px;color:var(--ok)}
.secure-note svg{width:12px;height:12px}
.login-legal{margin:0;text-align:center;font-size:12px;color:#6F7D8D;text-shadow:0 1px 2px rgba(0,0,0,.6)}
@keyframes login-card-in{from{opacity:0;translate:0 10px}to{opacity:1;translate:0 0}}
@keyframes login-shake{0%%,100%%{transform:translateX(0)}20%%{transform:translateX(-6px)}40%%{transform:translateX(6px)}60%%{transform:translateX(-4px)}80%%{transform:translateX(3px)}}
@keyframes login-spin{to{transform:rotate(360deg)}}
@keyframes login-fade{from{opacity:0}to{opacity:1}}
@supports not ((backdrop-filter:blur(1px)) or (-webkit-backdrop-filter:blur(1px))){.soc-login-page .login-shell .login-card{background:rgba(9,14,22,.95)}}
@media (prefers-reduced-transparency:reduce){.soc-login-page .login-shell .login-card{background:#0A1018;-webkit-backdrop-filter:none;backdrop-filter:none}}
@media (max-width:520px){
.login-shell{padding:max(16px,env(safe-area-inset-top)) 16px max(16px,env(safe-area-inset-bottom))}
.soc-login-page .login-shell .login-card{width:100%%;padding:32px 22px 24px;-webkit-backdrop-filter:blur(12px);backdrop-filter:blur(12px)}
.soc-login-page .login-card input:not([type=checkbox]){font-size:16px}
}
@media (prefers-reduced-motion:reduce){
.soc-login-page .login-shell .login-card,.soc-login-page .login-shell .login-card.has-error{animation:login-fade 200ms ease-out both}
.soc-login-page .login-card .submit:active{transform:none}
.caps-warning,.check svg{transition:none}
.submit.is-loading .submit-spinner{animation-duration:1600ms}
}
</style>
</head>
<body class="soc-login-page">
<div class="soc-ambient-background" aria-hidden="true"><canvas data-soc-ambient-canvas></canvas></div>
<div class="login-shell">
<main id="login-card" class="login-card%s">
  <div class="login-head">
    <div class="brand-tile" aria-hidden="true"><svg viewBox="0 0 32 32" focusable="false"><path d="M16 3 5 7.3v7.9c0 6.6 4.6 11.6 11 13.5 6.4-1.9 11-6.9 11-13.5V7.3z" fill="none" stroke="#22D3EE" stroke-width="1.6" stroke-linejoin="round"/><path d="M16 11.5 12 18.5m4-7 4 7m-8 0h8" stroke="#67E8F9" stroke-width="1.3" stroke-linecap="round" opacity=".7"/><circle cx="16" cy="11.5" r="2" fill="#67E8F9"/><circle cx="12" cy="18.5" r="1.8" fill="#22D3EE"/><circle cx="20" cy="18.5" r="1.8" fill="#22D3EE"/></svg></div>
    <h1 data-login-reveal>Welcome back</h1>
    <p class="login-sub">Sign in to DNSGuard SOC</p>
  </div>
  %s
  <form method="post" action="/login">
    <div class="field">
      <label for="username">Username</label>
      <div class="username-fx"><input id="username" name="username" type="text" value="%s" autocomplete="username" autocapitalize="none" spellcheck="false" maxlength="80" required autofocus><div class="username-echo-layer" aria-hidden="true"></div></div>
    </div>
    <div class="field">
      <label for="password">Password</label>
      <div class="input-wrap">
        <input id="password" name="password" type="password" autocomplete="current-password" minlength="12" maxlength="256" pattern="(?=.*[A-Za-z])(?=.*[0-9])(?=.*[^A-Za-z0-9]).{12,}" title="At least 12 characters with a letter, number, and symbol." aria-describedby="password-hint password-caps" required>
        <button type="button" class="reveal-toggle" data-reveal-for="password" data-reveal-name="password" aria-controls="password" aria-pressed="false" aria-label="Show password"><svg class="icon-show" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/></svg><svg class="icon-hide" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path d="M9.9 4.24A9.1 9.1 0 0 1 12 4c6.4 0 10 8 10 8a18 18 0 0 1-2.2 3.2M14.1 14.1a3 3 0 1 1-4.2-4.2M17.9 17.9A9.8 9.8 0 0 1 12 20c-6.4 0-10-8-10-8a18.4 18.4 0 0 1 5.1-5.9M2 2l20 20"/></svg></button>
      </div>
      <p class="login-sr-only" id="password-hint">At least 12 characters with a letter, number, and symbol.</p>
      <p class="caps-warning" id="password-caps" aria-live="polite"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path d="M12 3 4 11h4v5h8v-5h4z"/><path d="M8 20h8"/></svg><span class="caps-text"></span></p>
    </div>
    <div class="field">
      <label for="access_token">Access token</label>
      <div class="input-wrap">
        <input id="access_token" name="access_token" type="password" autocomplete="off" data-lpignore="true" data-1p-ignore="true" spellcheck="false" minlength="19" maxlength="256" aria-describedby="token-caps" required>
        <button type="button" class="reveal-toggle" data-reveal-for="access_token" data-reveal-name="access token" aria-controls="access_token" aria-pressed="false" aria-label="Show access token"><svg class="icon-show" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/></svg><svg class="icon-hide" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path d="M9.9 4.24A9.1 9.1 0 0 1 12 4c6.4 0 10 8 10 8a18 18 0 0 1-2.2 3.2M14.1 14.1a3 3 0 1 1-4.2-4.2M17.9 17.9A9.8 9.8 0 0 1 12 20c-6.4 0-10-8-10-8a18.4 18.4 0 0 1 5.1-5.9M2 2l20 20"/></svg></button>
      </div>
      <p class="caps-warning" id="token-caps" aria-live="polite"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path d="M12 3 4 11h4v5h8v-5h4z"/><path d="M8 20h8"/></svg><span class="caps-text"></span></p>
    </div>
    <div class="remember-block">
      <label class="remember"><input id="remember" type="checkbox" aria-describedby="remember-warn"><span class="check" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3.2" stroke-linecap="round" stroke-linejoin="round" focusable="false"><path d="m5 12.5 4.5 4.5L19 7.5"/></svg></span><span>Remember on this device</span></label>
      <p class="warn" id="remember-warn">Stores all three values in this browser as plaintext. Only use on a private, locked machine.</p>
    </div>
    <button type="submit" class="submit" id="login-submit"><svg class="submit-spinner" viewBox="0 0 24 24" fill="none" aria-hidden="true" focusable="false"><circle cx="12" cy="12" r="9" stroke="currentColor" stroke-opacity=".25" stroke-width="2.5"/><path d="M21 12a9 9 0 0 0-9-9" stroke="currentColor" stroke-width="2.5" stroke-linecap="round"/></svg><span class="submit-label">Sign in</span></button>
  </form>
  <div class="card-foot" id="secure-note" hidden>
    <p class="secure-note"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg>Encrypted connection</p>
  </div>
</main>
<p class="login-legal">Authorized use only · Activity is monitored</p>
</div>
<script nonce="%s">(function(){var K='soc_login_remember_v1';var u=document.getElementById('username'),p=document.getElementById('password'),t=document.getElementById('access_token'),r=document.getElementById('remember'),f=document.querySelector('form');try{var s=JSON.parse(localStorage.getItem(K)||'null');if(s){if(s.username)u.value=s.username;if(s.password)p.value=s.password;if(s.access_token)t.value=s.access_token;r.checked=true;}}catch(e){}f.addEventListener('submit',function(){try{if(r.checked){localStorage.setItem(K,JSON.stringify({username:u.value,password:p.value,access_token:t.value}));}else{localStorage.removeItem(K);}}catch(e){}});
var toggles=Array.prototype.slice.call(document.querySelectorAll('[data-reveal-for]'));
function setReveal(b,show){var i=document.getElementById(b.getAttribute('data-reveal-for'));i.type=show?'text':'password';b.setAttribute('aria-pressed',show?'true':'false');b.setAttribute('aria-label',(show?'Hide ':'Show ')+b.getAttribute('data-reveal-name'));}
toggles.forEach(function(b){b.addEventListener('click',function(){setReveal(b,b.getAttribute('aria-pressed')!=='true');});});
[[p,'password-caps'],[t,'token-caps']].forEach(function(pair){var input=pair[0],box=document.getElementById(pair[1]),text=box.querySelector('.caps-text');function set(on){box.classList.toggle('is-on',on);text.textContent=on?'Caps Lock is on':'';}function check(e){if(e.getModifierState)set(e.getModifierState('CapsLock'));}input.addEventListener('keydown',check);input.addEventListener('keyup',check);input.addEventListener('blur',function(){set(false);});});
var btn=document.getElementById('login-submit'),label=btn.querySelector('.submit-label'),busy=false;
function reset(){busy=false;btn.disabled=false;btn.removeAttribute('aria-busy');btn.classList.remove('is-loading');label.textContent='Sign in';}
f.addEventListener('submit',function(e){if(busy){e.preventDefault();return;}busy=true;toggles.forEach(function(b){setReveal(b,false);});btn.disabled=true;btn.setAttribute('aria-busy','true');btn.classList.add('is-loading');label.textContent='Signing in…';});
window.addEventListener('pageshow',function(e){if(e.persisted)reset();});
if(location.protocol==='https:')document.getElementById('secure-note').hidden=false;
if(document.getElementById('login-alert')&&u.value&&!p.value)p.focus();
})();%s</script>
</body>
</html>`

const loginInvalidMessage = "Invalid credentials. Check your username, password, and access token."
const loginRateLimitedMessage = "Too many sign-in attempts. Try again in 5 minutes."
const loginAlertIcon = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><circle cx="12" cy="12" r="9"/><path d="M12 7.5v5.5M12 16.5h.01"/></svg>`

// wantsHTML reports whether a sign-in POST came from a browser form rather than an API client.
func wantsHTML(r *http.Request) bool {
	return strings.Contains(r.Header.Get("Accept"), "text/html")
}

// renderLoginPage writes the sign-in page; message, when set, is shown as a generic error banner.
func renderLoginPage(w http.ResponseWriter, status int, message, username string) {
	nonce, err := randomToken()
	if err != nil {
		jsonError(w, 500, "nonce unavailable")
		return
	}
	cardClass, banner := "", ""
	if message != "" {
		cardClass = " has-error"
		banner = `<div class="login-alert" id="login-alert" role="alert" tabindex="-1">` + loginAlertIcon + `<span>` + html.EscapeString(message) + `</span></div>`
	}
	if runes := []rune(username); len(runes) > 80 {
		username = string(runes[:80])
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-"+nonce+"'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, loginPage, loginBackgroundCSS, cardClass, banner, html.EscapeString(username), nonce, loginBackgroundJS)
}
func (g *gateway) login(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		renderLoginPage(w, http.StatusOK, "", "")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		jsonError(w, 405, "method not allowed")
		return
	}
	if !loginOriginAllowed(r) {
		log.Printf("rejected login origin: host=%q origin=%q site=%q", r.Host, r.Header.Get("Origin"), r.Header.Get("Sec-Fetch-Site"))
		jsonError(w, 403, "cross-origin request rejected")
		return
	}
	client := remoteIP(r.RemoteAddr)
	if g.loginLimited(client) {
		w.Header().Set("Retry-After", "300")
		if wantsHTML(r) {
			renderLoginPage(w, http.StatusTooManyRequests, loginRateLimitedMessage, "")
			return
		}
		jsonError(w, 429, "too many sign-in attempts; try again later")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		jsonError(w, 400, "invalid form")
		return
	}
	analyst := g.verifyCredentials(r.PostForm.Get("username"), r.PostForm.Get("password"), r.PostForm.Get("access_token"))
	var customer *customerSession
	failure := loginInvalidMessage
	if analyst == "" && g.customerLogin {
		var message string
		analyst, customer, message = g.verifyCustomer(strings.TrimSpace(r.PostForm.Get("username")), r.PostForm.Get("password"), strings.TrimSpace(r.PostForm.Get("access_token")))
		if message != "" {
			failure = message
		}
	}
	if analyst == "" {
		g.loginFailed(client)
		if wantsHTML(r) {
			renderLoginPage(w, http.StatusUnauthorized, failure, r.PostForm.Get("username"))
			return
		}
		jsonError(w, 401, "invalid credentials")
		return
	}
	g.mu.Lock()
	delete(g.loginAttempts, client)
	g.mu.Unlock()
	sid, err := randomToken()
	if err != nil {
		jsonError(w, 500, "session unavailable")
		return
	}
	g.mu.Lock()
	g.sessions[sid] = session{analyst: analyst, expires: time.Now().Add(8 * time.Hour), customer: customer}
	g.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: sid, Path: "/", HttpOnly: true, Secure: g.secureCookie, SameSite: http.SameSiteStrictMode, MaxAge: 8 * 3600})
	http.Redirect(w, r, "/soc", http.StatusSeeOther)
}
func (g *gateway) logout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || !sameOrigin(r) {
		jsonError(w, 403, "request rejected")
		return
	}
	if c, err := r.Cookie(cookieName); err == nil {
		g.mu.Lock()
		delete(g.sessions, c.Value)
		g.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Path: "/", HttpOnly: true, Secure: g.secureCookie, SameSite: http.SameSiteStrictMode, MaxAge: -1})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// Customer-portal routes. The DNSGuard customer website (Vite, another local
// port) calls these without an analyst session. The Python backend still checks
// the workspace's access token, subscription, and suspension state in the
// Firebase emulator before it returns or changes anything.
var portalGetPaths = map[string]bool{
	"/api/customer-state":  true,
	"/api/dns-test/events": true,
	"/api/dns-zone":        true,
}
var portalPostPaths = map[string]bool{
	"/api/dns-test/run":      true,
	"/api/capture/register":  true,
	"/api/capture/unlink":    true,
	"/api/dns-zone/create":   true,
	"/api/dns-zone/record":   true,
	"/api/dns-zone/delete":   true,
	"/api/dns-zone/simulate": true,
}

// portalOriginAllowed accepts only the local website dev/preview origins, the
// same set dashboard/server.py allows (_allowed_local_origin).
func portalOriginAllowed(origin string) bool {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "http" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return false
	}
	if host := u.Hostname(); host != "127.0.0.1" && host != "localhost" {
		return false
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		return false
	}
	return (port >= 5173 && port <= 5190) || port == 4173
}

// portalRoute reports whether r is a customer-website request that may skip the
// analyst login. All of these must hold: the feature is switched on, the gateway
// is a loopback HTTP listener (never the TLS/public deployment), the caller is
// on this machine, the browser Origin is the local website, and the path and
// method are on the short allowlist above.
func (g *gateway) portalRoute(r *http.Request) bool {
	if !g.customerPortal || g.secureCookie || g.publicHost != "" {
		return false
	}
	if ip := net.ParseIP(remoteIP(r.RemoteAddr)); ip == nil || !ip.IsLoopback() {
		return false
	}
	if !portalOriginAllowed(r.Header.Get("Origin")) {
		return false
	}
	switch r.Method {
	case http.MethodGet:
		return portalGetPaths[r.URL.Path]
	case http.MethodPost, http.MethodOptions:
		return portalPostPaths[r.URL.Path]
	}
	return false
}

func portalError(w http.ResponseWriter, r *http.Request, code int, message string) {
	w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
	w.Header().Add("Vary", "Origin")
	jsonError(w, code, message)
}

// servePortal forwards a customer-website request to the Python backend. The
// browser's Origin is kept so the backend applies its own local-website checks
// and CORS headers; identity headers and cookies are never forwarded.
func (g *gateway) servePortal(w http.ResponseWriter, r *http.Request) {
	// The website reads these responses cross-origin (CORS decides who may).
	w.Header().Del("Cross-Origin-Resource-Policy")
	if r.Method == http.MethodPost {
		if strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("Content-Type"), ";")[0])) != "application/json" {
			portalError(w, r, 415, "JSON required")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxJSONBody)
		var body map[string]json.RawMessage
		dec := json.NewDecoder(r.Body)
		if err := dec.Decode(&body); err != nil || body == nil {
			portalError(w, r, 400, "invalid JSON object")
			return
		}
		var extra any
		if err := dec.Decode(&extra); err != io.EOF {
			portalError(w, r, 400, "trailing JSON data")
			return
		}
		// A customer is never an analyst: drop any claimed actor.
		for key := range body {
			if key == "actor" || strings.HasPrefix(key, "_") {
				delete(body, key)
			}
		}
		encoded, _ := json.Marshal(body)
		r.Body = io.NopCloser(bytes.NewReader(encoded))
		r.ContentLength = int64(len(encoded))
		r.Header.Set("X-SOC-Request", "1")
	}
	if r.Method == http.MethodGet {
		q := r.URL.Query()
		if q.Has("actor") {
			q.Del("actor")
			r.URL.RawQuery = q.Encode()
		}
	}
	r.Header.Del("X-SOC-Internal-Token")
	r.Header.Del("X-Authenticated-User")
	r.Header.Del("X-Admin-Token")
	r.Header.Del("Cookie")
	r.Header.Set("X-SOC-Internal-Token", g.internalToken)
	r.Host = g.backend.Host
	g.forward(w, r)
}

func (g *gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	securityHeaders(w)
	if !g.hostAllowed(r.Host) {
		jsonError(w, 403, "Host header not allowed")
		return
	}
	if r.URL.Path == "/healthz" {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"status":"ok"}`)
		return
	}
	if g.portalRoute(r) {
		g.servePortal(w, r)
		return
	}
	// The customer sign-in check is a private gateway-to-backend call, never a browser route.
	if strings.HasPrefix(r.URL.Path, "/api/customer-login") {
		jsonError(w, 404, "not found")
		return
	}
	if r.URL.Path == "/login" {
		g.login(w, r)
		return
	}
	if r.URL.Path == "/logout" {
		g.logout(w, r)
		return
	}
	actor := g.identity(r)
	if actor == "" {
		if r.Method == http.MethodGet && !strings.HasPrefix(r.URL.Path, "/api/") {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
		} else {
			jsonError(w, 401, "authentication required")
		}
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost && r.Method != http.MethodHead {
		jsonError(w, 405, "method not allowed")
		return
	}
	customerOrg := g.customerOrg(r)
	if customerOrg != "" && !customerMayUse(r) {
		jsonError(w, 403, "Customer accounts can view the monitoring of their own domain only.")
		return
	}
	if r.Method == http.MethodPost && !sameOrigin(r) {
		log.Printf("rejected POST origin: path=%q host=%q origin=%q site=%q", r.URL.Path, r.Host, r.Header.Get("Origin"), r.Header.Get("Sec-Fetch-Site"))
		jsonError(w, 403, "cross-origin request rejected")
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/") && r.Method == http.MethodPost && !strings.HasPrefix(r.URL.Path, "/training/") {
		if strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("Content-Type"), ";")[0])) != "application/json" {
			jsonError(w, 415, "JSON required")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxJSONBody)
		var body map[string]json.RawMessage
		dec := json.NewDecoder(r.Body)
		if err := dec.Decode(&body); err != nil || body == nil {
			jsonError(w, 400, "invalid JSON object")
			return
		}
		var extra any
		if err := dec.Decode(&extra); err != io.EOF {
			jsonError(w, 400, "trailing JSON data")
			return
		}
		for key := range body {
			if strings.HasPrefix(key, "_") {
				delete(body, key)
			}
		}
		value, _ := json.Marshal(actor)
		body["actor"] = value
		encoded, _ := json.Marshal(body)
		r.Body = io.NopCloser(bytes.NewReader(encoded))
		r.ContentLength = int64(len(encoded))
	}
	if strings.HasPrefix(r.URL.Path, "/api/") && r.Method == http.MethodGet {
		q := r.URL.Query()
		if q.Has("actor") {
			q.Set("actor", actor)
			r.URL.RawQuery = q.Encode()
		}
	}
	// Never forward client-supplied internal or identity headers.
	r.Header.Del("X-SOC-Internal-Token")
	r.Header.Del("X-Authenticated-User")
	r.Header.Del("X-SOC-Customer-Org")
	if customerOrg != "" {
		// The backend shows a customer only the alerts and events of their own domain.
		r.Header.Set("X-SOC-Customer-Org", customerOrg)
	}
	r.Header.Del("Cookie")
	r.Header.Del("Origin") // same-origin was checked against the public gateway host above.
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	r.Header.Set("X-SOC-Internal-Token", g.internalToken)
	if r.Method == http.MethodPost && !strings.HasPrefix(r.URL.Path, "/training/") {
		r.Header.Set("X-SOC-Request", "1")
	}
	r.Host = g.backend.Host
	r = r.WithContext(context.WithValue(r.Context(), actorContextKey{}, actor))
	g.forward(w, r)
}

func main() {
	listen := flag.String("listen", "127.0.0.1:9001", "gateway listen address")
	backend := flag.String("backend", "http://127.0.0.1:9000", "Python dashboard loopback URL")
	credentialsPath := flag.String("credentials", "", "JSON file of analyst usernames and salted PBKDF2 password hashes")
	cert := flag.String("tls-cert", "", "TLS certificate")
	key := flag.String("tls-key", "", "TLS private key")
	publicHost := flag.String("public-host", "", "expected public DNS hostname when TLS is enabled")
	customerLogin := flag.Bool("customer-login", false, "let DNSGuard website customers sign in with their website username, password, and access token")
	customerPortal := flag.Bool("customer-portal", false, "let the local DNSGuard customer website call its workspace routes without an analyst login (loopback HTTP only)")
	flag.Parse()
	if *credentialsPath == "" {
		log.Fatal("--credentials is required")
	}
	secret := os.Getenv("SOC_INTERNAL_TOKEN")
	credentials, err := loadCredentials(*credentialsPath)
	if err != nil {
		log.Fatal(err)
	}
	secure := *cert != "" && *key != ""
	if !secure {
		host, _, err := net.SplitHostPort(*listen)
		if err != nil {
			log.Fatal(err)
		}
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			log.Fatal("TLS is required for non-loopback listeners")
		}
	}
	if (*cert == "") != (*key == "") {
		log.Fatal("both TLS certificate and key are required")
	}
	if secure && *publicHost == "" {
		log.Fatal("--public-host is required with TLS")
	}
	g, err := newGateway(*backend, secret, credentials, secure)
	if err != nil {
		log.Fatal(err)
	}
	g.publicHost = *publicHost
	if *customerPortal && (secure || *publicHost != "") {
		log.Fatal("--customer-portal is only for the local loopback demo; it cannot be combined with TLS or --public-host")
	}
	g.customerPortal = *customerPortal
	g.customerLogin = *customerLogin
	srv := &http.Server{Addr: *listen, Handler: g, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10}
	log.Printf("SOC gateway listening on %s, Python backend %s", *listen, *backend)
	if secure {
		err = srv.ListenAndServeTLS(*cert, *key)
	} else {
		err = srv.ListenAndServe()
	}
	if err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}
