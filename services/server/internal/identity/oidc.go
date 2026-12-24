package identity

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const flowCookie = "__Host-pointer-oidc"

type flow struct {
	State, Nonce, Verifier string
	Expires                int64
}

func (c *Call) provider() (*oidc.Provider, *oauth2.Config, error) {
	if c.issuer == "" {
		return nil, nil, Missing
	}
	p, err := oidc.NewProvider(c, c.issuer)
	if err != nil {
		return nil, nil, unavailable
	}
	ep := p.Endpoint()
	var metadata struct {
		JWKS string `json:"jwks_uri"`
	}
	if p.Claims(&metadata) != nil || !validURL(ep.AuthURL, false) || !validURL(ep.TokenURL, false) || !validURL(metadata.JWKS, false) {
		return nil, nil, unavailable
	}
	return p, &oauth2.Config{ClientID: c.clientID, ClientSecret: c.clientSecret, Endpoint: ep,
		RedirectURL: c.origin + "/api/v1/oidc/callback", Scopes: []string{oidc.ScopeOpenID}}, nil
}

func oidcStart(c *Call) (any, error) {
	_, client, err := c.provider()
	if err != nil {
		return nil, err
	}
	f := flow{rand.Text(), rand.Text(), oauth2.GenerateVerifier(), time.Now().Add(5 * time.Minute).Unix()}
	b, err := json.Marshal(f)
	if err != nil {
		return nil, err
	}
	c.setCookie(flowCookie, base64.RawURLEncoding.EncodeToString(c.seal(string(b), "oidc:"+c.issuer)), 300)
	c.location = client.AuthCodeURL(f.State, oidc.Nonce(f.Nonce), oauth2.S256ChallengeOption(f.Verifier))
	return nil, nil
}

func oidcCallback(c *Call) (any, error) {
	c.setCookie(flowCookie, "", -1)
	data, err := base64.RawURLEncoding.DecodeString(c.cookie(flowCookie))
	if err != nil {
		return unauthorized, nil
	}
	raw, err := c.open(data, "oidc:"+c.issuer)
	var f flow
	q := c.Req.URL.Query()
	if err != nil || json.Unmarshal([]byte(raw), &f) != nil || time.Now().Unix() >= f.Expires || f.State != q.Get("state") || q.Get("code") == "" {
		return unauthorized, nil
	}
	p, client, err := c.provider()
	if err != nil {
		return nil, err
	}
	token, err := client.Exchange(c, q.Get("code"), oauth2.VerifierOption(f.Verifier))
	if err != nil {
		return unauthorized, nil
	}
	encoded, _ := token.Extra("id_token").(string)
	idToken, err := p.Verifier(&oidc.Config{ClientID: c.clientID}).Verify(c, encoded)
	if err != nil || idToken.Nonce != f.Nonce || idToken.Subject == "" || idToken.IssuedAt.After(time.Now().Add(time.Minute)) {
		return unauthorized, nil
	}
	var claims struct {
		AMR []string `json:"amr"`
		AZP string   `json:"azp"`
	}
	if idToken.Claims(&claims) != nil || ((len(idToken.Audience) > 1 || claims.AZP != "") && claims.AZP != c.clientID) {
		return unauthorized, nil
	}
	return c.Transact(func(c *Call) (any, error) {
		return c.enter(idToken.Subject, slices.Contains(claims.AMR, "mfa"))
	})
}

// enter signs in the account that was linked to a verified subject.
func (c *Call) enter(subject string, verified bool) (any, error) {
	var id int64
	var admin bool
	err := c.Row(`SELECT a.id,cardinality(a.roles)>0 FROM account a JOIN external_identity e ON e.account_id=a.id
 WHERE e.issuer=$1 AND e.subject=$2 AND a.enabled FOR SHARE OF a`, c.issuer, subject).Scan(&id, &admin)
	if err != nil {
		return unauthorized, nil
	}
	if (admin || c.mfaAll) && !verified {
		c.actor = fmt.Sprintf("account:%d", id)
		return Forbidden, c.Audit("oidc.mfa", fmt.Sprint(id), "denied")
	}
	c.location = "/"
	return c.issueSession(id, verified)
}
