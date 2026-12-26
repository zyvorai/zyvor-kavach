// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Optional single sign-on: OpenID Connect authorization code flow with PKCE, standard library only. Nothing here
// runs at start-up or on ordinary requests. The provider is contacted only while somebody is signing in through it,
// and the session that results is Kavach's own, so the shared token, console users and personal tokens keep working
// when the provider is unreachable.

const (
	oidcUserPrefix    = "oidc:" // ':' cannot appear in a console user name, so the two can never collide
	maxSessionUserLen = maxConsoleUserLen + len(oidcUserPrefix)
	oidcStateCookie   = "kavach_oidc"
	oidcStateLifetime = 10 * time.Minute
	oidcSkew          = time.Minute
	oidcMaxBody       = 1 << 20
)

func isOIDCUser(user string) bool { return strings.HasPrefix(user, oidcUserPrefix) }

type oidcConfig struct {
	Issuer, ClientID, ClientSecret, RedirectURL, Name string
	Scopes, RoleClaim, UserClaim, DefaultRole         string
	RoleMap                                           map[string]string
}

type oidcDiscovery struct {
	Issuer   string `json:"issuer"`
	AuthURL  string `json:"authorization_endpoint"`
	TokenURL string `json:"token_endpoint"`
	JWKSURL  string `json:"jwks_uri"`
}

type oidcProvider struct {
	cfg    oidcConfig
	client *http.Client

	mu     sync.Mutex
	disc   *oidcDiscovery
	discAt time.Time
	keys   []jwk
	keysAt time.Time
}

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	Crv string `json:"crv"`
	N   string `json:"n"`
	E   string `json:"e"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// secureURL accepts https, and http only to this machine.
func secureURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	if u.Scheme != "http" {
		return false
	}
	h := u.Hostname()
	ip := net.ParseIP(h)
	return h == "localhost" || (ip != nil && ip.IsLoopback())
}

// oidcFromEnv returns nil, nil when single sign-on is not configured.
func oidcFromEnv() (*oidcProvider, error) {
	env := func(k, def string) string {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
		return def
	}
	cfg := oidcConfig{
		Issuer:       env("KAVACH_OIDC_ISSUER", ""),
		ClientID:     env("KAVACH_OIDC_CLIENT_ID", ""),
		ClientSecret: env("KAVACH_OIDC_CLIENT_SECRET", ""),
		RedirectURL:  env("KAVACH_OIDC_REDIRECT_URL", ""),
		Name:         env("KAVACH_OIDC_NAME", "single sign-on"),
		Scopes:       env("KAVACH_OIDC_SCOPES", "openid profile email"),
		RoleClaim:    env("KAVACH_OIDC_ROLE_CLAIM", "kavach_role"),
		UserClaim:    env("KAVACH_OIDC_USERNAME_CLAIM", "preferred_username"),
		DefaultRole:  strings.ToLower(env("KAVACH_OIDC_DEFAULT_ROLE", "")),
		RoleMap:      map[string]string{},
	}
	if cfg.Issuer == "" {
		return nil, nil
	}
	if cfg.ClientID == "" || cfg.RedirectURL == "" {
		return nil, errors.New("KAVACH_OIDC_CLIENT_ID and KAVACH_OIDC_REDIRECT_URL are required with KAVACH_OIDC_ISSUER")
	}
	if !secureURL(cfg.Issuer) || !secureURL(cfg.RedirectURL) {
		return nil, errors.New("the issuer and redirect URL must be https (http only for localhost)")
	}
	known := map[string]bool{"admin": true, "analyst": true, "mssp": true, "viewer": true}
	if cfg.DefaultRole != "" && !known[cfg.DefaultRole] {
		return nil, fmt.Errorf("KAVACH_OIDC_DEFAULT_ROLE %q is not a role", cfg.DefaultRole)
	}
	for _, pair := range strings.Split(env("KAVACH_OIDC_ROLE_MAP", ""), ",") {
		if pair = strings.TrimSpace(pair); pair == "" {
			continue
		}
		from, to, ok := strings.Cut(pair, "=")
		to = strings.ToLower(strings.TrimSpace(to))
		if !ok || !known[to] {
			return nil, fmt.Errorf("KAVACH_OIDC_ROLE_MAP entry %q is not value=role", pair)
		}
		cfg.RoleMap[strings.TrimPrefix(strings.TrimSpace(from), "/")] = to
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if ca := env("KAVACH_OIDC_CA_FILE", ""); ca != "" {
		b, err := os.ReadFile(ca)
		if err != nil {
			return nil, err
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(b) {
			return nil, errors.New("invalid KAVACH_OIDC_CA_FILE")
		}
		transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}
	}
	return &oidcProvider{cfg: cfg, client: &http.Client{
		Timeout: 10 * time.Second, Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

func (p *oidcProvider) getJSON(req *http.Request, v any) error {
	resp, err := p.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("%s answered %s", req.URL.Path, resp.Status)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, oidcMaxBody)).Decode(v)
}

func (p *oidcProvider) discovery(ctx context.Context) (oidcDiscovery, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.disc != nil && time.Since(p.discAt) < time.Hour {
		return *p.disc, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(p.cfg.Issuer, "/")+"/.well-known/openid-configuration", nil)
	if err != nil {
		return oidcDiscovery{}, err
	}
	var d oidcDiscovery
	if err := p.getJSON(req, &d); err != nil {
		return oidcDiscovery{}, err
	}
	if d.Issuer != p.cfg.Issuer {
		return oidcDiscovery{}, fmt.Errorf("discovery issuer %q does not match the configured issuer", d.Issuer)
	}
	if !secureURL(d.AuthURL) || !secureURL(d.TokenURL) || !secureURL(d.JWKSURL) {
		return oidcDiscovery{}, errors.New("discovery names an endpoint that is not https")
	}
	p.disc, p.discAt = &d, time.Now()
	return d, nil
}

// signingKeys returns the provider's keys for kid, fetching them again when kid is new (at most once a minute).
func (p *oidcProvider) signingKeys(ctx context.Context, jwksURL, kid string) ([]jwk, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	match := func() []jwk {
		var out []jwk
		for _, k := range p.keys {
			if (kid == "" || k.Kid == kid) && (k.Use == "" || k.Use == "sig") {
				out = append(out, k)
			}
		}
		return out
	}
	if m := match(); len(m) > 0 && time.Since(p.keysAt) < time.Hour {
		return m, nil
	}
	if time.Since(p.keysAt) < time.Minute {
		return match(), nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURL, nil)
	if err != nil {
		return nil, err
	}
	var set struct {
		Keys []jwk `json:"keys"`
	}
	if err := p.getJSON(req, &set); err != nil {
		return nil, err
	}
	p.keys, p.keysAt = set.Keys, time.Now()
	return match(), nil
}

var b64url = base64.RawURLEncoding

func b64Int(s string) *big.Int {
	b, err := b64url.DecodeString(s)
	if err != nil || len(b) == 0 {
		return nil
	}
	return new(big.Int).SetBytes(b)
}

// verifyJWS checks one signature. The algorithm must suit the key; "none" and HMAC have no case here.
func verifyJWS(k jwk, alg string, signed, sig []byte) bool {
	if k.Alg != "" && k.Alg != alg {
		return false
	}
	switch alg {
	case "RS256", "PS256":
		n, e := b64Int(k.N), b64Int(k.E)
		if k.Kty != "RSA" || n == nil || e == nil || n.BitLen() < 2048 || !e.IsInt64() || e.Int64() < 3 || e.Int64() > 1<<31-1 {
			return false
		}
		pub := &rsa.PublicKey{N: n, E: int(e.Int64())}
		sum := sha256.Sum256(signed)
		if alg == "PS256" {
			return rsa.VerifyPSS(pub, crypto.SHA256, sum[:], sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) == nil
		}
		return rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig) == nil
	case "ES256", "ES384":
		curve, name, size := elliptic.P256(), "P-256", 32
		var digest []byte
		if alg == "ES384" {
			curve, name, size = elliptic.P384(), "P-384", 48
			sum := sha512.Sum384(signed)
			digest = sum[:]
		} else {
			sum := sha256.Sum256(signed)
			digest = sum[:]
		}
		x, errX := b64url.DecodeString(k.X)
		y, errY := b64url.DecodeString(k.Y)
		if k.Kty != "EC" || k.Crv != name || errX != nil || errY != nil || len(x) != size || len(y) != size || len(sig) != 2*size {
			return false
		}
		pub, err := ecdsa.ParseUncompressedPublicKey(curve, append(append([]byte{4}, x...), y...))
		if err != nil {
			return false
		}
		return ecdsa.Verify(pub, digest, new(big.Int).SetBytes(sig[:size]), new(big.Int).SetBytes(sig[size:]))
	case "EdDSA":
		x, err := b64url.DecodeString(k.X)
		return k.Kty == "OKP" && k.Crv == "Ed25519" && err == nil && len(x) == ed25519.PublicKeySize && ed25519.Verify(x, signed, sig)
	}
	return false
}

// verifyIDToken checks signature, issuer, audience, times and nonce, and returns the claims.
func (p *oidcProvider) verifyIDToken(ctx context.Context, jwksURL, raw, nonce string) (map[string]any, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 || len(raw) > 64<<10 {
		return nil, errors.New("not a signed token")
	}
	hb, err1 := b64url.DecodeString(parts[0])
	cb, err2 := b64url.DecodeString(parts[1])
	sig, err3 := b64url.DecodeString(parts[2])
	var head struct{ Alg, Kid string }
	var claims map[string]any
	if err1 != nil || err2 != nil || err3 != nil || json.Unmarshal(hb, &head) != nil || json.Unmarshal(cb, &claims) != nil {
		return nil, errors.New("malformed token")
	}
	keys, err := p.signingKeys(ctx, jwksURL, head.Kid)
	if err != nil {
		return nil, err
	}
	signed := []byte(parts[0] + "." + parts[1])
	good := false
	for _, k := range keys {
		if verifyJWS(k, head.Alg, signed, sig) {
			good = true
			break
		}
	}
	if !good {
		return nil, errors.New("signature not verified")
	}
	if s, _ := claims["iss"].(string); s != p.cfg.Issuer {
		return nil, errors.New("wrong issuer")
	}
	aud := claimStrings(claims["aud"])
	found := false
	for _, a := range aud {
		found = found || a == p.cfg.ClientID
	}
	azp, _ := claims["azp"].(string)
	if !found || (len(aud) > 1 && azp != p.cfg.ClientID) || (azp != "" && azp != p.cfg.ClientID) {
		return nil, errors.New("token is for another audience")
	}
	now := time.Now()
	exp, ok := claims["exp"].(float64)
	if !ok || now.After(time.Unix(int64(exp), 0).Add(oidcSkew)) {
		return nil, errors.New("token expired")
	}
	if iat, ok := claims["iat"].(float64); ok && time.Unix(int64(iat), 0).After(now.Add(oidcSkew)) {
		return nil, errors.New("token issued in the future")
	}
	if got, _ := claims["nonce"].(string); nonce == "" || subtle.ConstantTimeCompare([]byte(got), []byte(nonce)) != 1 {
		return nil, errors.New("wrong nonce")
	}
	if s, _ := claims["sub"].(string); s == "" {
		return nil, errors.New("no subject")
	}
	return claims, nil
}

func claimStrings(v any) []string {
	switch x := v.(type) {
	case string:
		return []string{x}
	case []any:
		var out []string
		for _, e := range x {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// role maps the role claim to a Kavach role; "" refuses the sign-in. With several, the broadest wins.
func (p *oidcProvider) role(claims map[string]any) string {
	got := map[string]bool{}
	for _, v := range claimStrings(claims[p.cfg.RoleClaim]) {
		v = strings.TrimPrefix(strings.TrimSpace(v), "/")
		if len(p.cfg.RoleMap) > 0 {
			got[p.cfg.RoleMap[v]] = true
		} else {
			got[strings.ToLower(v)] = true
		}
	}
	for _, r := range []string{"admin", "analyst", "mssp", "viewer"} {
		if got[r] {
			return r
		}
	}
	return p.cfg.DefaultRole
}

// username is the name shown and audited. It is tied to the subject whenever the claim cannot be used as it is, so
// two people can never share one.
func (p *oidcProvider) username(claims map[string]any) string {
	sub, _ := claims["sub"].(string)
	name, _ := claims[p.cfg.UserClaim].(string)
	if name == "" {
		name, _ = claims["email"].(string)
	}
	if name != "" && validConsoleUsername(name) {
		return oidcUserPrefix + strings.ToLower(name)
	}
	sum := sha256.Sum256([]byte(sub))
	return oidcUserPrefix + "sub-" + hex.EncodeToString(sum[:12])
}

func randomB64() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return b64url.EncodeToString(b), nil
}

func oidcStateSig(secret, payload string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("kavach-oidc-state-v1:" + payload))
	return b64url.EncodeToString(mac.Sum(nil))
}

// RegisterOIDC wires single sign-on. A bad configuration disables it and says so; it never stops the server.
func RegisterOIDC(mux *http.ServeMux, token string) {
	p, err := oidcFromEnv()
	if err != nil {
		log.Printf("oidc: single sign-on is off: %v", err)
	}
	mux.HandleFunc("GET /v1/oidc/config", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		out := map[string]any{"enabled": p != nil}
		if p != nil {
			out["name"] = p.cfg.Name
		}
		_ = json.NewEncoder(w).Encode(out)
	})
	if p == nil {
		return
	}
	secureCookie := strings.HasPrefix(p.cfg.RedirectURL, "https://")
	unreachable := func(w http.ResponseWriter, err error) {
		log.Printf("oidc: provider unavailable: %v", err)
		http.Error(w, "the identity provider is unavailable; sign in with a console account or the token", http.StatusServiceUnavailable)
	}
	mux.HandleFunc("GET /v1/oidc/login", func(w http.ResponseWriter, r *http.Request) {
		d, err := p.discovery(r.Context())
		if err != nil {
			unreachable(w, err)
			return
		}
		state, e1 := randomB64()
		nonce, e2 := randomB64()
		verifier, e3 := randomB64()
		u, e4 := url.Parse(d.AuthURL)
		if e1 != nil || e2 != nil || e3 != nil || e4 != nil {
			http.Error(w, "server error", 500)
			return
		}
		payload := strconv.FormatInt(time.Now().Add(oidcStateLifetime).Unix(), 10) + "." + state + "." + nonce + "." + verifier
		// Lax, not Strict: the provider sends the browser back from another site.
		http.SetCookie(w, &http.Cookie{Name: oidcStateCookie, Value: payload + "." + oidcStateSig(token, payload), Path: "/v1/oidc/", HttpOnly: true, Secure: secureCookie, SameSite: http.SameSiteLaxMode, MaxAge: int(oidcStateLifetime / time.Second)})
		challenge := sha256.Sum256([]byte(verifier))
		q := u.Query()
		q.Set("response_type", "code")
		q.Set("client_id", p.cfg.ClientID)
		q.Set("redirect_uri", p.cfg.RedirectURL)
		q.Set("scope", p.cfg.Scopes)
		q.Set("state", state)
		q.Set("nonce", nonce)
		q.Set("code_challenge", b64url.EncodeToString(challenge[:]))
		q.Set("code_challenge_method", "S256")
		u.RawQuery = q.Encode()
		http.Redirect(w, r, u.String(), http.StatusSeeOther)
	})
	mux.HandleFunc("GET /v1/oidc/callback", func(w http.ResponseWriter, r *http.Request) {
		refuse := func(code int, msg string, err error) {
			log.Printf("oidc: sign-in refused: %s %v", msg, err)
			http.Error(w, msg, code)
		}
		c, err := r.Cookie(oidcStateCookie)
		if err != nil {
			refuse(400, "sign-in expired; start again", nil)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: oidcStateCookie, Value: "", Path: "/v1/oidc/", HttpOnly: true, Secure: secureCookie, SameSite: http.SameSiteLaxMode, MaxAge: -1})
		parts := strings.Split(c.Value, ".")
		if len(parts) != 5 || subtle.ConstantTimeCompare([]byte(parts[4]), []byte(oidcStateSig(token, strings.Join(parts[:4], ".")))) != 1 {
			refuse(400, "sign-in expired; start again", nil)
			return
		}
		exp, _ := strconv.ParseInt(parts[0], 10, 64)
		if time.Now().Unix() > exp || subtle.ConstantTimeCompare([]byte(r.URL.Query().Get("state")), []byte(parts[1])) != 1 {
			refuse(400, "sign-in expired; start again", nil)
			return
		}
		code := r.URL.Query().Get("code")
		if code == "" {
			refuse(401, "the identity provider did not sign you in", errors.New(truncate(r.URL.Query().Get("error"), 80)))
			return
		}
		d, err := p.discovery(r.Context())
		if err != nil {
			unreachable(w, err)
			return
		}
		form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {p.cfg.RedirectURL}, "client_id": {p.cfg.ClientID}, "code_verifier": {parts[3]}}
		req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, d.TokenURL, strings.NewReader(form.Encode()))
		if err != nil {
			refuse(500, "server error", err)
			return
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if p.cfg.ClientSecret != "" {
			req.SetBasicAuth(url.QueryEscape(p.cfg.ClientID), url.QueryEscape(p.cfg.ClientSecret))
		}
		var tok struct {
			IDToken string `json:"id_token"`
		}
		if err := p.getJSON(req, &tok); err != nil {
			refuse(502, "the identity provider refused the sign-in", err)
			return
		}
		claims, err := p.verifyIDToken(r.Context(), d.JWKSURL, tok.IDToken, parts[2])
		if err != nil {
			refuse(401, "the identity token was not accepted", err)
			return
		}
		role := p.role(claims)
		user := p.username(claims)
		if role == "" {
			recordAction("user:"+user, "", http.MethodPost, "/v1/session", http.StatusForbidden)
			refuse(403, "your account has no Kavach role", nil)
			return
		}
		if globalSessions == nil {
			refuse(500, "server error", errors.New("no session store"))
			return
		}
		sid, err := globalSessions.CreateWithRole(user, role, clientAddr(r), r.UserAgent())
		if err != nil {
			refuse(500, "server error", err)
			return
		}
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		http.SetCookie(w, &http.Cookie{Name: "zyvor_session", Value: sessionCookieValue(token, ts, user, sid), Path: "/", HttpOnly: true, Secure: secureCookie || r.TLS != nil, SameSite: http.SameSiteStrictMode, MaxAge: int(sessionLifetime / time.Second)})
		recordAction("user:"+user, consoleRole(role), http.MethodPost, "/v1/session", http.StatusOK)
		http.Redirect(w, r, "/", http.StatusSeeOther)
	})
}
