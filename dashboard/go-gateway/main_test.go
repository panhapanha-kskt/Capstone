package main

import (
	"bytes"
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func testGateway(t *testing.T) (*gateway, *httptest.Server) {
	t.Helper()
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-SOC-Internal-Token") != "internal-secret-01234567890123456789" {
			t.Error("missing internal token")
		}
		if r.Header.Get("Cookie") != "" {
			t.Error("browser cookie forwarded")
		}
		if r.Header.Get("Sec-Fetch-Site") != "same-origin" {
			t.Error("untrusted browser site hint forwarded")
		}
		if r.URL.Path == "/api/analysts" {
			_ = json.NewEncoder(w).Encode(map[string]any{"records": []map[string]string{{"id": "analyst-1"}, {"id": "analyst-2"}}, "authenticated": false})
			return
		}
		if r.Method == http.MethodPost {
			b, _ := io.ReadAll(r.Body)
			_, _ = w.Write(b)
			return
		}
		_, _ = w.Write([]byte(r.URL.RawQuery))
	}))
	t.Cleanup(backend.Close)
	u, _ := url.Parse(backend.URL)
	salt := []byte("0123456789abcdef")
	hash, _ := pbkdf2.Key(sha256.New, "TestPassword!123", salt, 1, 32)
	tokenHash := sha256.Sum256([]byte("0123456789abcdef0123456789abcdef"))
	g, err := newGateway(backend.URL, "internal-secret-01234567890123456789", []credential{{Username: "analyst-1", Analyst: "analyst-1", SaltHex: hex.EncodeToString(salt), HashHex: hex.EncodeToString(hash), TokenSHA256: hex.EncodeToString(tokenHash[:]), Iterations: 1}}, false)
	if err != nil {
		t.Fatal(err)
	}
	g.backend = u
	return g, backend
}
func loginRequest(t *testing.T, g *gateway) *http.Cookie {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "http://localhost/login", strings.NewReader(url.Values{"username": {"analyst-1"}, "password": {"TestPassword!123"}, "access_token": {"0123456789abcdef0123456789abcdef"}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	g.ServeHTTP(w, r)
	if w.Code != 303 {
		t.Fatalf("login status %d: %s", w.Code, w.Body.String())
	}
	for _, c := range w.Result().Cookies() {
		if c.Name == cookieName {
			if !c.HttpOnly || c.SameSite != http.SameSiteStrictMode {
				t.Fatal("session cookie flags missing")
			}
			return c
		}
	}
	t.Fatal("missing session cookie")
	return nil
}
func TestAuthenticationAndActorBinding(t *testing.T) {
	g, _ := testGateway(t)
	w := httptest.NewRecorder()
	g.ServeHTTP(w, httptest.NewRequest("GET", "http://localhost/api/alerts", nil))
	if w.Code != 401 {
		t.Fatalf("anonymous read got %d", w.Code)
	}
	c := loginRequest(t, g)
	r := httptest.NewRequest("POST", "http://localhost/api/alerts/bulk", bytes.NewBufferString(`{"actor":"analyst-2","note":"ok"}`))
	r.AddCookie(c)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", "http://localhost")
	r.Header.Set("Sec-Fetch-Site", "same-site")
	r.Header.Set("X-SOC-Internal-Token", "attacker-value")
	w = httptest.NewRecorder()
	g.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatalf("write got %d: %s", w.Code, w.Body.String())
	}
	var body map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &body)
	if body["actor"] != "analyst-1" {
		t.Fatalf("spoofed actor accepted: %v", body)
	}
}
func TestReadActorAndAnalystIsolation(t *testing.T) {
	g, _ := testGateway(t)
	c := loginRequest(t, g)
	r := httptest.NewRequest("GET", "http://localhost/api/triage/me?actor=analyst-2", nil)
	r.AddCookie(c)
	w := httptest.NewRecorder()
	g.ServeHTTP(w, r)
	if !strings.Contains(w.Body.String(), "actor=analyst-1") {
		t.Fatalf("actor query not bound: %s", w.Body.String())
	}
	r = httptest.NewRequest("GET", "http://localhost/api/analysts", nil)
	r.AddCookie(c)
	w = httptest.NewRecorder()
	g.ServeHTTP(w, r)
	if strings.Contains(w.Body.String(), "analyst-2") || !strings.Contains(w.Body.String(), `"authenticated":true`) {
		t.Fatalf("analyst list exposed: %s", w.Body.String())
	}
}
func TestRejectCrossOriginAndOversize(t *testing.T) {
	g, _ := testGateway(t)
	c := loginRequest(t, g)
	r := httptest.NewRequest("POST", "http://localhost/api/alerts/bulk", strings.NewReader(`{}`))
	r.AddCookie(c)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", "https://evil.example")
	w := httptest.NewRecorder()
	g.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatalf("cross origin got %d", w.Code)
	}
	r = httptest.NewRequest("POST", "http://localhost/api/alerts/bulk", strings.NewReader(`{"note":"`+strings.Repeat("a", maxJSONBody)+`"}`))
	r.AddCookie(c)
	r.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	g.ServeHTTP(w, r)
	if w.Code != 400 {
		t.Fatalf("oversize body got %d", w.Code)
	}
}
func TestRejectDNSRebindingHost(t *testing.T) {
	g, _ := testGateway(t)
	r := httptest.NewRequest("GET", "http://attacker.example/login", nil)
	w := httptest.NewRecorder()
	g.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatalf("unexpected Host accepted: %d", w.Code)
	}
}

func TestExactOriginWinsOverSameSiteHint(t *testing.T) {
	r := httptest.NewRequest("POST", "http://127.0.0.1:9000/login", nil)
	r.Header.Set("Origin", "http://127.0.0.1:9000")
	r.Header.Set("Sec-Fetch-Site", "same-site")
	if !sameOrigin(r) {
		t.Fatal("exact matching Origin rejected")
	}
	r.Header.Set("Origin", "http://attacker.example")
	if sameOrigin(r) {
		t.Fatal("foreign Origin accepted")
	}
}

func TestOpaqueOriginAllowedOnlyForLogin(t *testing.T) {
	g, _ := testGateway(t)
	r := httptest.NewRequest("POST", "http://localhost/login", strings.NewReader(url.Values{"username": {"analyst-1"}, "password": {"TestPassword!123"}, "access_token": {"0123456789abcdef0123456789abcdef"}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", "null")
	r.Header.Set("Sec-Fetch-Site", "none")
	w := httptest.NewRecorder()
	g.ServeHTTP(w, r)
	if w.Code != 303 {
		t.Fatalf("opaque login got %d: %s", w.Code, w.Body.String())
	}
	var sessionCookie *http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.Name == cookieName {
			sessionCookie = c
		}
	}
	if sessionCookie == nil {
		t.Fatal("missing session cookie")
	}
	r = httptest.NewRequest("POST", "http://localhost/api/alerts/00000000/acknowledge", strings.NewReader(`{}`))
	r.AddCookie(sessionCookie)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", "null")
	r.Header.Set("Sec-Fetch-Site", "none")
	w = httptest.NewRecorder()
	g.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatalf("opaque SOC write got %d", w.Code)
	}
}

func TestOpaqueOriginWithSameOriginMetadata(t *testing.T) {
	g, _ := testGateway(t)
	r := httptest.NewRequest("POST", "http://localhost/login", strings.NewReader(url.Values{"username": {"analyst-1"}, "password": {"TestPassword!123"}, "access_token": {"0123456789abcdef0123456789abcdef"}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", "null")
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	w := httptest.NewRecorder()
	g.ServeHTTP(w, r)
	if w.Code != 303 {
		t.Fatalf("browser form login got %d: %s", w.Code, w.Body.String())
	}
	var cookie *http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.Name == cookieName {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatal("missing session cookie")
	}
	r = httptest.NewRequest("POST", "http://localhost/api/alerts/00000000/acknowledge", strings.NewReader(`{}`))
	r.AddCookie(cookie)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", "null")
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	w = httptest.NewRecorder()
	g.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatalf("same-origin browser POST got %d: %s", w.Code, w.Body.String())
	}
	r.Header.Set("Sec-Fetch-Site", "cross-site")
	if sameOrigin(r) {
		t.Fatal("cross-site opaque origin accepted")
	}
}

func TestPasswordPolicyAndLoginRateLimit(t *testing.T) {
	if remoteIP("127.0.0.1:1234") != remoteIP("127.0.0.1:5678") {
		t.Fatal("login rate limit must ignore ephemeral source ports")
	}
	for _, password := range []string{"Short!1", "NoNumbersHere!", "NoSymbols1234", "1234567890!@"} {
		if validPassword(password) {
			t.Fatalf("accepted weak password %q", password)
		}
	}
	if !validPassword("TestPassword!123") {
		t.Fatal("rejected valid password")
	}
	g, _ := testGateway(t)
	for i := 0; i < 5; i++ {
		r := httptest.NewRequest("POST", "http://localhost/login", strings.NewReader(url.Values{"username": {"analyst-1"}, "password": {"WrongPassword!123"}, "access_token": {"0123456789abcdef0123456789abcdef"}}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		if w.Code != 401 {
			t.Fatalf("failed attempt %d got %d", i, w.Code)
		}
	}
	r := httptest.NewRequest("POST", "http://localhost/login", strings.NewReader(url.Values{"username": {"analyst-1"}, "password": {"TestPassword!123"}, "access_token": {"0123456789abcdef0123456789abcdef"}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	g.ServeHTTP(w, r)
	if w.Code != 429 {
		t.Fatalf("rate limit got %d", w.Code)
	}
}

func TestLoginRequiresMatchingToken(t *testing.T) {
	g, _ := testGateway(t)
	for _, form := range []url.Values{
		{"username": {"analyst-1"}, "password": {"TestPassword!123"}, "access_token": {"fedcba9876543210fedcba9876543210"}},
		{"username": {"analyst-1"}, "password": {"TestPassword!123"}},
		{"access_token": {"0123456789abcdef0123456789abcdef"}},
	} {
		r := httptest.NewRequest("POST", "http://localhost/login", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		if w.Code != 401 {
			t.Fatalf("incomplete or mismatched credentials got %d", w.Code)
		}
	}
}

func browserLoginPost(t *testing.T, g *gateway, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest("POST", "http://localhost/login", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")
	w := httptest.NewRecorder()
	g.ServeHTTP(w, r)
	return w
}

func TestLoginPageRendersWithoutFormatErrors(t *testing.T) {
	g, _ := testGateway(t)
	r := httptest.NewRequest("GET", "http://localhost/login", nil)
	w := httptest.NewRecorder()
	g.ServeHTTP(w, r)
	body := w.Body.String()
	if w.Code != 200 || !strings.Contains(w.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("login page got %d %q", w.Code, w.Header().Get("Content-Type"))
	}
	if strings.Contains(body, "%!") || strings.Contains(body, `id="login-alert"`) {
		t.Fatal("login page has fmt artifacts or an unexpected error banner")
	}
	for _, hook := range []string{"data-soc-ambient-canvas", "data-login-reveal", "username-echo-layer", `name="access_token"`, `id="remember"`, "soc_login_remember_v1"} {
		if !strings.Contains(body, hook) {
			t.Fatalf("login page lost hook %q", hook)
		}
	}
	csp := w.Header().Get("Content-Security-Policy")
	nonce := strings.SplitN(strings.SplitN(csp, "'nonce-", 2)[1], "'", 2)[0]
	if strings.Count(body, `<script nonce="`+nonce+`">`) != strings.Count(body, "<script") {
		t.Fatal("every script must carry the CSP nonce")
	}
}

func TestBrowserLoginFailureRendersBanner(t *testing.T) {
	g, _ := testGateway(t)
	w := browserLoginPost(t, g, url.Values{"username": {`analyst-1"><script>x</script>`}, "password": {"WrongPassword!123"}, "access_token": {"0123456789abcdef0123456789abcdef"}})
	body := w.Body.String()
	if w.Code != 401 || !strings.Contains(w.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("browser failure got %d %q", w.Code, w.Header().Get("Content-Type"))
	}
	if !strings.Contains(body, `role="alert"`) || !strings.Contains(body, "Invalid credentials. Check your username, password, and access token.") {
		t.Fatal("missing generic error banner")
	}
	if strings.Contains(body, "<script>x</script>") || !strings.Contains(body, `value="analyst-1&#34;&gt;&lt;script&gt;x&lt;/script&gt;"`) {
		t.Fatal("username must be HTML-escaped when echoed")
	}
	if strings.Contains(body, "WrongPassword!123") || strings.Contains(body, "0123456789abcdef0123456789abcdef") {
		t.Fatal("secrets must never be echoed")
	}
	if strings.Contains(body, "%!") {
		t.Fatal("fmt artifacts in error page")
	}
	for i := 0; i < 4; i++ {
		browserLoginPost(t, g, url.Values{"username": {"analyst-1"}, "password": {"WrongPassword!123"}, "access_token": {"0123456789abcdef0123456789abcdef"}})
	}
	w = browserLoginPost(t, g, url.Values{"username": {"analyst-1"}, "password": {"TestPassword!123"}, "access_token": {"0123456789abcdef0123456789abcdef"}})
	if w.Code != 429 || w.Header().Get("Retry-After") != "300" || !strings.Contains(w.Body.String(), "Too many sign-in attempts. Try again in 5 minutes.") {
		t.Fatalf("browser rate limit got %d retry=%q", w.Code, w.Header().Get("Retry-After"))
	}
}

// portalGateway returns a gateway plus a request that is overwritten with
// whatever the gateway last forwarded to the backend.
func portalGateway(t *testing.T, enabled bool) (*gateway, *http.Request) {
	t.Helper()
	var seen *http.Request
	var seenBody []byte
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.Clone(r.Context())
		seenBody, _ = io.ReadAll(r.Body)
		w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
		_, _ = w.Write(seenBody)
	}))
	t.Cleanup(backend.Close)
	g, err := newGateway(backend.URL, "internal-secret-01234567890123456789", []credential{}, false)
	if err != nil {
		t.Fatal(err)
	}
	g.customerPortal = enabled
	holder := httptest.NewRequest(http.MethodGet, "http://localhost/", nil)
	g.proxy.ModifyResponse = func(resp *http.Response) error {
		*holder = *seen
		return nil
	}
	return g, holder
}

func portalRequest(method, path, origin, body string) *http.Request {
	r := httptest.NewRequest(method, "http://127.0.0.1:9000"+path, strings.NewReader(body))
	r.RemoteAddr = "127.0.0.1:50000"
	if origin != "" {
		r.Header.Set("Origin", origin)
	}
	if method == http.MethodPost {
		r.Header.Set("Content-Type", "application/json")
	}
	return r
}

func TestCustomerPortalForwardsWebsiteRoutesWithoutLogin(t *testing.T) {
	g, forwarded := portalGateway(t, true)
	const origin = "http://127.0.0.1:5173"

	r := portalRequest(http.MethodGet, "/api/customer-state?org_id=org1&actor=senior-1", origin, "")
	r.Header.Set("Cookie", "soc_session=abc")
	r.Header.Set("X-SOC-Internal-Token", "forged")
	w := httptest.NewRecorder()
	g.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatalf("portal GET status %d: %s", w.Code, w.Body.String())
	}
	if forwarded.Header.Get("X-SOC-Internal-Token") != "internal-secret-01234567890123456789" {
		t.Error("gateway token not set on portal request")
	}
	if forwarded.Header.Get("Cookie") != "" || forwarded.Header.Get("Origin") != origin {
		t.Errorf("portal headers: cookie=%q origin=%q", forwarded.Header.Get("Cookie"), forwarded.Header.Get("Origin"))
	}
	if forwarded.URL.Query().Has("actor") || forwarded.URL.Query().Get("org_id") != "org1" {
		t.Errorf("portal query not cleaned: %s", forwarded.URL.RawQuery)
	}
	if w.Header().Get("Access-Control-Allow-Origin") != origin || w.Header().Get("Cross-Origin-Resource-Policy") != "" {
		t.Errorf("portal CORS headers: %v", w.Header())
	}

	r = portalRequest(http.MethodPost, "/api/capture/register", origin, `{"org_id":"org1","key":"DEMO-AAAA-BBBB-CCCC","actor":"senior-1","_x":1}`)
	w = httptest.NewRecorder()
	g.ServeHTTP(w, r)
	var body map[string]any
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &body) != nil {
		t.Fatalf("portal POST status %d: %s", w.Code, w.Body.String())
	}
	if _, ok := body["actor"]; ok || body["_x"] != nil || body["key"] != "DEMO-AAAA-BBBB-CCCC" {
		t.Errorf("portal POST body not cleaned: %v", body)
	}
	if forwarded.Header.Get("X-SOC-Request") != "1" {
		t.Error("X-SOC-Request not set on portal POST")
	}

	r = portalRequest(http.MethodOptions, "/api/dns-test/run", origin, "")
	w = httptest.NewRecorder()
	g.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatalf("portal preflight status %d", w.Code)
	}

	for _, route := range [][2]string{
		{http.MethodGet, "/api/dns-zone?org_id=org1"},
		{http.MethodPost, "/api/dns-zone/create"},
		{http.MethodPost, "/api/dns-zone/record"},
		{http.MethodPost, "/api/dns-zone/delete"},
		{http.MethodPost, "/api/dns-zone/simulate"},
	} {
		w = httptest.NewRecorder()
		g.ServeHTTP(w, portalRequest(route[0], route[1], origin, `{"org_id":"org1"}`))
		if w.Code != 200 {
			t.Errorf("portal %s %s status %d", route[0], route[1], w.Code)
		}
	}

	r = portalRequest(http.MethodPost, "/api/dns-test/run", origin, `not json`)
	w = httptest.NewRecorder()
	g.ServeHTTP(w, r)
	if w.Code != 400 || w.Header().Get("Access-Control-Allow-Origin") != origin {
		t.Fatalf("portal bad JSON: %d %v", w.Code, w.Header())
	}
}

func TestCustomerPortalStaysClosedOtherwise(t *testing.T) {
	const origin = "http://127.0.0.1:5173"
	expect401 := func(name string, g *gateway, r *http.Request) {
		t.Helper()
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		if w.Code != 401 && w.Code != 403 && w.Code != 303 {
			t.Errorf("%s: status %d, want login required", name, w.Code)
		}
	}

	off, _ := portalGateway(t, false)
	expect401("portal disabled", off, portalRequest(http.MethodGet, "/api/customer-state?org_id=o", origin, ""))

	g, _ := portalGateway(t, true)
	expect401("no origin", g, portalRequest(http.MethodGet, "/api/customer-state?org_id=o", "", ""))
	for _, bad := range []string{
		"http://evil.test:5173", "https://127.0.0.1:5173", "http://127.0.0.1:9000", "http://127.0.0.1",
		"http://127.0.0.1:5173/path", "http://user@127.0.0.1:5173", "null", "http://127.0.0.1.evil.test:5173",
	} {
		expect401("origin "+bad, g, portalRequest(http.MethodGet, "/api/customer-state?org_id=o", bad, ""))
	}
	for _, path := range []string{"/api/state", "/api/alerts", "/api/customer-workspaces", "/api/customer-state/x", "/admin", "/training/api/x"} {
		expect401("GET "+path, g, portalRequest(http.MethodGet, path, origin, ""))
	}
	expect401("POST other route", g, portalRequest(http.MethodPost, "/api/alerts/1/verdict", origin, `{}`))
	expect401("POST on GET route", g, portalRequest(http.MethodPost, "/api/customer-state", origin, `{}`))
	expect401("GET on POST route", g, portalRequest(http.MethodGet, "/api/capture/register", origin, ""))
	expect401("GET on zone POST route", g, portalRequest(http.MethodGet, "/api/dns-zone/create", origin, ""))
	expect401("zone route no origin", g, portalRequest(http.MethodPost, "/api/dns-zone/delete", "", `{}`))

	remote := portalRequest(http.MethodGet, "/api/customer-state?org_id=o", origin, "")
	remote.RemoteAddr = "192.168.1.20:50000"
	expect401("remote client", g, remote)

	public, _ := portalGateway(t, true)
	public.publicHost = "soc.example.test"
	pr := portalRequest(http.MethodGet, "/api/customer-state?org_id=o", origin, "")
	pr.Host = "soc.example.test"
	expect401("public host", public, pr)

	tls, _ := portalGateway(t, true)
	tls.secureCookie = true
	expect401("tls gateway", tls, portalRequest(http.MethodGet, "/api/customer-state?org_id=o", origin, ""))
}

// customerGateway has a backend that accepts one customer and can later revoke them.
func customerGateway(t *testing.T) (*gateway, *bool) {
	t.Helper()
	entitled := true
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-SOC-Internal-Token") != "internal-secret-01234567890123456789" {
			t.Error("missing internal token")
		}
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		switch r.URL.Path {
		case "/api/customer-login":
			if body["username"] == "Ounnha" && body["password"] == "CustomerPass!123" && body["access_token"] == "DNSG-AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-0000-1111" {
				_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "actor": "customer-ounnha", "organization_id": "org1", "key_document_id": "key1", "subscription_id": "sub1"})
				return
			}
			w.WriteHeader(401)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "That access token does not belong to your workspace."})
		case "/api/customer-login/check":
			if body["organization_id"] != "org1" || body["key_document_id"] != "key1" || body["subscription_id"] != "sub1" {
				t.Errorf("recheck body: %v", body)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": entitled})
		default:
			_, _ = io.Copy(w, r.Body)
			_, _ = w.Write([]byte(r.URL.RawQuery + " org=" + r.Header.Get("X-SOC-Customer-Org")))
		}
	}))
	t.Cleanup(backend.Close)
	g, err := newGateway(backend.URL, "internal-secret-01234567890123456789", []credential{}, false)
	if err != nil {
		t.Fatal(err)
	}
	g.customerLogin = true
	return g, &entitled
}

func customerLoginPost(g *gateway, username, password, token string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "http://localhost/login", strings.NewReader(url.Values{"username": {username}, "password": {password}, "access_token": {token}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Accept", "text/html")
	w := httptest.NewRecorder()
	g.ServeHTTP(w, r)
	return w
}

func TestCustomerSignInAndRevocation(t *testing.T) {
	g, entitled := customerGateway(t)
	const token = "DNSG-AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-0000-1111"

	bad := customerLoginPost(g, "Ounnha", "CustomerPass!123", "DNSG-0000-0000-0000-0000-0000-0000-0000-0000")
	if bad.Code != 401 || !strings.Contains(bad.Body.String(), "does not belong to your workspace") {
		t.Fatalf("wrong token: %d", bad.Code)
	}
	if weak := customerLoginPost(g, "Ounnha", "short", token); weak.Code != 401 {
		t.Fatalf("weak password: %d", weak.Code)
	}

	w := customerLoginPost(g, " Ounnha ", "CustomerPass!123", token)
	if w.Code != 303 || len(w.Result().Cookies()) != 1 {
		t.Fatalf("customer login status %d: %s", w.Code, w.Body.String())
	}
	cookie := w.Result().Cookies()[0]

	get := func(path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "http://localhost"+path, nil)
		r.AddCookie(cookie)
		rec := httptest.NewRecorder()
		g.ServeHTTP(rec, r)
		return rec
	}
	if rec := get("/api/alerts?actor=ir-lead"); rec.Code != 200 || !strings.Contains(rec.Body.String(), "actor=customer-ounnha") {
		t.Fatalf("customer request: %d %s", rec.Code, rec.Body.String())
	}
	// The backend is told which workspace this is, so it shows only that workspace's domain;
	// a browser can't pick another workspace.
	r := httptest.NewRequest(http.MethodGet, "http://localhost/api/events", nil)
	r.AddCookie(cookie)
	r.Header.Set("X-SOC-Customer-Org", "someone-else")
	if rec := httptest.NewRecorder(); func() bool { g.ServeHTTP(rec, r); return !strings.HasSuffix(rec.Body.String(), " org=org1") }() {
		t.Fatal("customer workspace header not set by the gateway")
	}
	// Analyst-only areas are closed to customers.
	for _, path := range []string{"/api/audit", "/api/customer-workspaces", "/api/feedback/export"} {
		if rec := get(path); rec.Code != 403 {
			t.Errorf("customer reached %s: %d", path, rec.Code)
		}
	}
	// Model training stays open to customers (view and use).
	if rec := get("/training"); rec.Code != 200 {
		t.Errorf("customer blocked from /training: %d", rec.Code)
	}
	trainPost := httptest.NewRequest(http.MethodPost, "http://localhost/training/api/train", strings.NewReader(`{}`))
	trainPost.Host = "localhost"
	trainPost.Header.Set("Origin", "http://localhost")
	trainPost.Header.Set("Content-Type", "application/json")
	trainPost.Header.Set("X-Admin-Token", "x")
	trainPost.AddCookie(cookie)
	if rec := httptest.NewRecorder(); func() int { g.ServeHTTP(rec, trainPost); return rec.Code }() == 403 {
		t.Error("customer blocked from training POST")
	}
	post := httptest.NewRequest(http.MethodPost, "http://localhost/api/alerts/abc/status", strings.NewReader(`{"status":"Closed"}`))
	post.Host = "localhost"
	post.Header.Set("Origin", "http://localhost")
	post.Header.Set("Content-Type", "application/json")
	post.AddCookie(cookie)
	if rec := httptest.NewRecorder(); func() int { g.ServeHTTP(rec, post); return rec.Code }() != 403 {
		t.Error("customer could change an alert")
	}
	// Triage case actions on the customer's own domain are open (claim/escalate/close/...).
	// The backend still enforces Tier guardrails and domain scope; the gateway must not 403.
	triagePost := httptest.NewRequest(http.MethodPost, "http://localhost/api/triage/case/c-000000000000/escalate", strings.NewReader(`{"actor":"customer-ounnha"}`))
	triagePost.Host = "localhost"
	triagePost.Header.Set("Origin", "http://localhost")
	triagePost.Header.Set("Content-Type", "application/json")
	triagePost.AddCookie(cookie)
	if rec := httptest.NewRecorder(); func() int { g.ServeHTTP(rec, triagePost); return rec.Code }() == 403 {
		t.Error("customer blocked from triage case action on their own domain")
	}
	// But Tier-2 approvals and shift handovers stay analyst-only for customers.
	for _, path := range []string{"/api/triage/requests/r1/approve", "/api/triage/handover/ack"} {
		req := httptest.NewRequest(http.MethodPost, "http://localhost"+path, strings.NewReader(`{"actor":"customer-ounnha"}`))
		req.Host = "localhost"
		req.Header.Set("Origin", "http://localhost")
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(cookie)
		if rec := httptest.NewRecorder(); func() int { g.ServeHTTP(rec, req); return rec.Code }() != 403 {
			t.Errorf("customer reached analyst-only triage route %s", path)
		}
	}
	// The private verification routes are never reachable from a browser, signed in or not.
	if rec := get("/api/customer-login/check"); rec.Code != 404 {
		t.Fatalf("customer-login route exposed: %d", rec.Code)
	}

	// Token revoked or subscription ended: the next re-check ends the session.
	*entitled = false
	if rec := get("/api/alerts"); rec.Code != 200 {
		t.Fatalf("session should hold until the re-check interval: %d", rec.Code)
	}
	g.mu.Lock()
	for _, s := range g.sessions {
		s.customer.checked = time.Now().Add(-2 * customerRecheckInterval)
	}
	g.mu.Unlock()
	if rec := get("/api/alerts"); rec.Code != 401 {
		t.Fatalf("revoked customer still signed in: %d", rec.Code)
	}
}

func TestCustomerSignInIsOffByDefault(t *testing.T) {
	g, _ := customerGateway(t)
	g.customerLogin = false
	if w := customerLoginPost(g, "Ounnha", "CustomerPass!123", "DNSG-AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-0000-1111"); w.Code != 401 {
		t.Fatalf("customer login while disabled: %d", w.Code)
	}
}

func TestSlowRouteOnlyMatchesModelPromoteAndRollback(t *testing.T) {
	cases := map[string]bool{
		"POST /training/api/models/v10/promote": true,
		"POST /api/models/rollback":             true,
		"GET /training/api/models/v10/promote":  false,
		"POST /training/api/models/v10":         false,
		"POST /api/alerts/promote":              false,
		"POST /api/models/v10/promote/extra":    false,
	}
	for spec, want := range cases {
		parts := strings.SplitN(spec, " ", 2)
		r := httptest.NewRequest(parts[0], parts[1], nil)
		if got := slowRoute(r); got != want {
			t.Errorf("slowRoute(%s) = %v, want %v", spec, got, want)
		}
	}
}
