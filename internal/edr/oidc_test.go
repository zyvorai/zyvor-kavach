// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// fakeIdP is a small OpenID provider: discovery, JWKS and a token endpoint that checks PKCE.
type fakeIdP struct {
	srv    *httptest.Server
	ec     *ecdsa.PrivateKey
	rsa    *rsa.PrivateKey
	alg    string
	claims map[string]any // overrides
	nonce  string
	chal   string
}

func newFakeIdP(t *testing.T) *fakeIdP {
	t.Helper()
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeIdP{ec: ec, rsa: rk, alg: "ES256"}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{"issuer": f.srv.URL, "authorization_endpoint": f.srv.URL + "/auth", "token_endpoint": f.srv.URL + "/token", "jwks_uri": f.srv.URL + "/jwks"})
		case "/jwks":
			pt, _ := ec.PublicKey.Bytes()
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []jwk{
				{Kty: "EC", Kid: "e1", Crv: "P-256", X: b64url.EncodeToString(pt[1:33]), Y: b64url.EncodeToString(pt[33:])},
				{Kty: "RSA", Kid: "r1", N: b64url.EncodeToString(rk.N.Bytes()), E: b64url.EncodeToString(big.NewInt(int64(rk.E)).Bytes())},
			}})
		case "/token":
			sum := sha256.Sum256([]byte(r.PostFormValue("code_verifier")))
			id, secret, _ := r.BasicAuth()
			if b64url.EncodeToString(sum[:]) != f.chal || id != "kavach" || secret != "shh" || r.PostFormValue("code") != "good" {
				http.Error(w, "invalid_grant", 400)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"id_token": f.idToken()})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeIdP) idToken() string {
	c := map[string]any{"iss": f.srv.URL, "aud": "kavach", "sub": "s-1", "preferred_username": "Ana", "kavach_role": "analyst",
		"nonce": f.nonce, "iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix()}
	for k, v := range f.claims {
		c[k] = v
	}
	kid := map[string]string{"ES256": "e1", "RS256": "r1", "PS256": "r1", "none": "e1", "HS256": "r1"}[f.alg]
	h, _ := json.Marshal(map[string]string{"alg": f.alg, "kid": kid})
	b, _ := json.Marshal(c)
	signed := b64url.EncodeToString(h) + "." + b64url.EncodeToString(b)
	sum := sha256.Sum256([]byte(signed))
	var sig []byte
	switch f.alg {
	case "ES256":
		r, s, _ := ecdsa.Sign(rand.Reader, f.ec, sum[:])
		sig = append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	case "RS256":
		sig, _ = rsa.SignPKCS1v15(rand.Reader, f.rsa, crypto.SHA256, sum[:])
	case "PS256":
		sig, _ = rsa.SignPSS(rand.Reader, f.rsa, crypto.SHA256, sum[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	case "HS256":
		sig = sum[:]
	}
	return signed + "." + b64url.EncodeToString(sig)
}

func oidcHarness(t *testing.T, issuer string, env map[string]string) *rbacHarness {
	t.Helper()
	t.Setenv("KAVACH_OIDC_ISSUER", issuer)
	t.Setenv("KAVACH_OIDC_CLIENT_ID", "kavach")
	t.Setenv("KAVACH_OIDC_CLIENT_SECRET", "shh")
	t.Setenv("KAVACH_OIDC_REDIRECT_URL", "http://127.0.0.1:8099/v1/oidc/callback")
	for k, v := range env {
		t.Setenv(k, v)
	}
	return newRBACHarness(t)
}

// signIn runs the whole flow and returns the callback's response.
func (f *fakeIdP) signIn(t *testing.T, h *rbacHarness, tamperState bool) *httptest.ResponseRecorder {
	t.Helper()
	w := h.do(nil, "GET", "/v1/oidc/login", "")
	if w.Code != 303 {
		t.Fatalf("login: %d %s", w.Code, w.Body)
	}
	to, _ := url.Parse(w.Header().Get("Location"))
	q := to.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("response_type") != "code" {
		t.Fatalf("authorization request: %v", q)
	}
	f.nonce, f.chal = q.Get("nonce"), q.Get("code_challenge")
	state := q.Get("state")
	if tamperState {
		state += "x"
	}
	ck := w.Result().Cookies()[0]
	return h.do(func(r *http.Request) { r.AddCookie(ck) }, "GET", "/v1/oidc/callback?code=good&state="+url.QueryEscape(state), "")
}

func sessionCookieOf(w *httptest.ResponseRecorder) *http.Cookie {
	for _, c := range w.Result().Cookies() {
		if c.Name == "zyvor_session" {
			return c
		}
	}
	return nil
}

func TestOIDCSignInAndRole(t *testing.T) {
	f := newFakeIdP(t)
	h := oidcHarness(t, f.srv.URL, nil)
	for _, alg := range []string{"ES256", "RS256", "PS256"} {
		f.alg = alg
		w := f.signIn(t, h, false)
		if w.Code != 303 || sessionCookieOf(w) == nil {
			t.Fatalf("%s: %d %s", alg, w.Code, w.Body)
		}
	}
	ck := sessionCookieOf(f.signIn(t, h, false))
	as := func(r *http.Request) { r.AddCookie(ck) }
	if w := h.do(as, "GET", "/v1/whoami", ""); w.Code != 200 {
		t.Fatalf("whoami: %d %s", w.Code, w.Body)
	}
	if w := h.do(as, "POST", "/v1/users", `{}`); w.Code != 403 {
		t.Fatalf("an SSO analyst managing users: %d", w.Code)
	}
	if w := h.do(as, "POST", "/v1/account/password", `{"current_password":"x","new_password":"yyyyyyyyyyyyyyyy"}`); w.Code != 403 {
		t.Fatalf("an SSO user changing a password here: %d", w.Code)
	}
	h.do(as, "POST", "/v1/exceptions", `{}`)
	w := h.do(h.master, "GET", "/v1/audit/actions?actor=user:oidc:ana", "")
	if !strings.Contains(w.Body.String(), "/v1/exceptions") {
		t.Fatalf("SSO user's change is not under their name: %s", w.Body)
	}
	if w := h.do(h.master, "DELETE", "/v1/users/sessions?user=oidc:ana", ""); w.Code != 200 {
		t.Fatalf("ending an SSO user's sessions: %d %s", w.Code, w.Body)
	}
	if w := h.do(as, "GET", "/v1/summary", ""); w.Code != 401 {
		t.Fatalf("an ended SSO session still reads: %d", w.Code)
	}
}

func TestOIDCRefusals(t *testing.T) {
	f := newFakeIdP(t)
	h := oidcHarness(t, f.srv.URL, nil)
	for name, set := range map[string]func(){
		"wrong audience":    func() { f.claims = map[string]any{"aud": "other"} },
		"second audience":   func() { f.claims = map[string]any{"aud": []string{"kavach", "other"}} },
		"wrong issuer":      func() { f.claims = map[string]any{"iss": "https://evil.example"} },
		"expired":           func() { f.claims = map[string]any{"exp": time.Now().Add(-time.Hour).Unix()} },
		"wrong nonce":       func() { f.claims = map[string]any{"nonce": "other"} },
		"no role":           func() { f.claims = map[string]any{"kavach_role": "owner"} },
		"alg none":          func() { f.alg = "none" },
		"alg HS256":         func() { f.alg = "HS256" },
		"future issue time": func() { f.claims = map[string]any{"iat": time.Now().Add(time.Hour).Unix()} },
	} {
		f.alg, f.claims = "ES256", nil
		set()
		if w := f.signIn(t, h, false); w.Code < 400 || sessionCookieOf(w) != nil {
			t.Errorf("%s: %d, signed in", name, w.Code)
		}
	}
	f.alg, f.claims = "ES256", nil
	if w := f.signIn(t, h, true); w.Code != 400 || sessionCookieOf(w) != nil {
		t.Errorf("wrong state: %d", w.Code)
	}
	if w := h.do(nil, "GET", "/v1/oidc/callback?code=good&state=x", ""); w.Code != 400 {
		t.Errorf("callback without the state cookie: %d", w.Code)
	}
}

func TestOIDCRoleMapAndDefault(t *testing.T) {
	f := newFakeIdP(t)
	h := oidcHarness(t, f.srv.URL, map[string]string{
		"KAVACH_OIDC_ROLE_CLAIM": "groups", "KAVACH_OIDC_ROLE_MAP": "sec-admins=admin,soc=analyst",
	})
	f.claims = map[string]any{"groups": []string{"/soc", "/sec-admins"}}
	ck := sessionCookieOf(f.signIn(t, h, false))
	if ck == nil {
		t.Fatal("not signed in")
	}
	if w := h.do(func(r *http.Request) { r.AddCookie(ck) }, "GET", "/v1/users", ""); w.Code != 200 {
		t.Fatalf("mapped admin: %d %s", w.Code, w.Body)
	}
	f.claims = map[string]any{"groups": []string{"admin"}} // not in the map, so it names no role
	if w := f.signIn(t, h, false); w.Code != 403 {
		t.Fatalf("an unmapped group: %d", w.Code)
	}
}

// With the provider down, the token and local users work as before; only SSO says it cannot.
func TestOIDCProviderDown(t *testing.T) {
	gone := httptest.NewServer(http.NotFoundHandler())
	gone.Close()
	h := oidcHarness(t, gone.URL, nil) // newRBACHarness signs local users in, with the provider already unreachable
	if w := h.do(nil, "GET", "/v1/oidc/login", ""); w.Code != 503 {
		t.Fatalf("login: %d", w.Code)
	}
	for _, auth := range []func(*http.Request){h.master, h.cred["analyst/console"], h.cred["viewer/token"]} {
		if w := h.do(auth, "GET", "/v1/summary", ""); w.Code != 200 {
			t.Fatalf("without the provider: %d", w.Code)
		}
	}
}

func TestOIDCConfig(t *testing.T) {
	t.Setenv("KAVACH_OIDC_ISSUER", "http://idp.example")
	t.Setenv("KAVACH_OIDC_CLIENT_ID", "kavach")
	t.Setenv("KAVACH_OIDC_REDIRECT_URL", "https://kavach.example/v1/oidc/callback")
	if _, err := oidcFromEnv(); err == nil {
		t.Fatal("a plain-http issuer on another host was accepted")
	}
	t.Setenv("KAVACH_OIDC_ISSUER", "")
	if p, err := oidcFromEnv(); p != nil || err != nil {
		t.Fatal("not configured should be off")
	}
}
