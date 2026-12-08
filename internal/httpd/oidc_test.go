// Copyright (C) 2019 Nicola Murino
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published
// by the Free Software Foundation, version 3.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.

package httpd

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/rs/xid"
	"github.com/sftpgo/sdk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/drakkan/sftpgo/v2/internal/common"
	"github.com/drakkan/sftpgo/v2/internal/dataprovider"
	"github.com/drakkan/sftpgo/v2/internal/jwt"
	"github.com/drakkan/sftpgo/v2/internal/kms"
	"github.com/drakkan/sftpgo/v2/internal/util"
	"github.com/drakkan/sftpgo/v2/internal/vfs"
)

const (
	oidcMockAddr = "127.0.0.1:11111"
)

type mockTokenSource struct {
	token *oauth2.Token
	err   error
}

func (t *mockTokenSource) Token() (*oauth2.Token, error) {
	return t.token, t.err
}

type mockOAuth2Config struct {
	tokenSource *mockTokenSource
	authCodeURL string
	token       *oauth2.Token
	err         error
}

func (c *mockOAuth2Config) AuthCodeURL(_ string, _ ...oauth2.AuthCodeOption) string {
	return c.authCodeURL
}

func (c *mockOAuth2Config) Exchange(_ context.Context, _ string, _ ...oauth2.AuthCodeOption) (*oauth2.Token, error) {
	return c.token, c.err
}

func (c *mockOAuth2Config) TokenSource(_ context.Context, _ *oauth2.Token) oauth2.TokenSource {
	return c.tokenSource
}

type mockOIDCVerifier struct {
	token *oidc.IDToken
	err   error
}

func (v *mockOIDCVerifier) Verify(_ context.Context, _ string) (*oidc.IDToken, error) {
	return v.token, v.err
}

// hack because the field is unexported
func setIDTokenClaims(idToken *oidc.IDToken, claims []byte) {
	pointerVal := reflect.ValueOf(idToken)
	val := reflect.Indirect(pointerVal)
	member := val.FieldByName("claims")
	ptr := unsafe.Pointer(member.UnsafeAddr())
	realPtr := (*[]byte)(ptr)
	*realPtr = claims
}

func TestOIDCInitialization(t *testing.T) {
	config := OIDC{}
	err := config.initialize()
	assert.NoError(t, err)
	secret := "jRsmE0SWnuZjP7djBqNq0mrf8QN77j2c"
	config = OIDC{
		ClientID:        "sftpgo-client",
		ClientSecret:    util.GenerateUniqueID(),
		ConfigURL:       fmt.Sprintf("http://%v/", oidcMockAddr),
		RedirectBaseURL: "http://127.0.0.1:8081/",
		UsernameField:   "preferred_username",
		RoleField:       "sftpgo_role",
	}
	err = config.initialize()
	if assert.Error(t, err) {
		assert.Contains(t, err.Error(), "oidc: required scope \"openid\" is not set")
	}
	config.Scopes = []string{oidc.ScopeOpenID}
	config.ClientSecretFile = "missing file"
	err = config.initialize()
	assert.ErrorIs(t, err, fs.ErrNotExist)
	secretFile := filepath.Join(os.TempDir(), util.GenerateUniqueID())
	defer os.Remove(secretFile)
	err = os.WriteFile(secretFile, []byte(secret), 0600)
	assert.NoError(t, err)
	config.ClientSecretFile = secretFile
	err = config.initialize()
	if assert.Error(t, err) {
		assert.Contains(t, err.Error(), "oidc: unable to initialize provider")
	}
	assert.Equal(t, secret, config.ClientSecret)
	config.ConfigURL = fmt.Sprintf("http://%v/auth/realms/sftpgo", oidcMockAddr)
	err = config.initialize()
	assert.NoError(t, err)
	assert.Equal(t, "http://127.0.0.1:8081"+webOIDCRedirectPath, config.getRedirectURL())
	config.QueryUserInfo = true
	err = config.initialize()
	assert.NoError(t, err)
	// the sftpgo2 realm has no userinfo endpoint
	config.ConfigURL = fmt.Sprintf("http://%v/auth/realms/sftpgo2", oidcMockAddr)
	err = config.initialize()
	if assert.Error(t, err) {
		assert.Contains(t, err.Error(), "userinfo endpoint")
	}
	config.QueryUserInfo = false
	err = config.initialize()
	assert.NoError(t, err)
}

func TestMergeOIDCClaims(t *testing.T) {
	// ID token claims take precedence, empty values do not override
	merged := mergeOIDCClaims(
		map[string]any{"sub": "123", "preferred_username": "user", "email": "", "groups": []any{}},
		map[string]any{"sub": "123", "preferred_username": "userinfo_user", "email": "user@example.com",
			"groups": []any{"g1"}, "sftpgo_role": "admin", "empty": nil},
	)
	assert.Equal(t, "user", merged["preferred_username"])
	assert.Equal(t, "user@example.com", merged["email"])
	assert.Equal(t, []any{"g1"}, merged["groups"])
	assert.Equal(t, "admin", merged["sftpgo_role"])
	assert.NotContains(t, merged, "empty")
	// claims describing the authentication event are read from the ID token only
	merged = mergeOIDCClaims(
		map[string]any{"sub": "123", "sid": "sid123"},
		map[string]any{"sub": "123", "sid": "sid456", "auth_time": 1, "nonce": "nonce456"},
	)
	assert.Equal(t, "sid123", merged["sid"])
	assert.NotContains(t, merged, "auth_time")
	assert.NotContains(t, merged, "nonce")
	merged = mergeOIDCClaims(nil, map[string]any{"preferred_username": "userinfo_user"})
	assert.Equal(t, "userinfo_user", merged["preferred_username"])
	merged = mergeOIDCClaims(map[string]any{"preferred_username": "user"}, nil)
	assert.Equal(t, "user", merged["preferred_username"])
}

func TestOIDCAuthRequestBoundToBrowser(t *testing.T) {
	server := getTestOIDCServer()
	err := server.binding.OIDC.initialize()
	assert.NoError(t, err)
	err = server.initializeRouter()
	require.NoError(t, err)

	startAuth := func(r *http.Request) (string, *httptest.ResponseRecorder) {
		rr := httptest.NewRecorder()
		server.router.ServeHTTP(rr, r)
		require.Equal(t, http.StatusFound, rr.Code)
		return getOIDCPendingAuthFromResponse(t, rr).State, rr
	}
	newLoginRequest := func() *http.Request {
		r, err := http.NewRequest(http.MethodGet, webClientOIDCLoginPath, nil)
		require.NoError(t, err)
		return r
	}
	checkRefused := func(r *http.Request) {
		rr := httptest.NewRecorder()
		server.router.ServeHTTP(rr, r)
		assert.Equal(t, http.StatusBadRequest, rr.Code)
		assert.Contains(t, rr.Body.String(), util.I18nInvalidAuth)
		// a refused attempt leaves the state cookie in place
		assert.Nil(t, getOIDCStateCookie(rr))
	}

	server.binding.OIDC.oauth2Config = &mockOAuth2Config{
		tokenSource: &mockTokenSource{},
		authCodeURL: webOIDCRedirectPath,
		err:         common.ErrGenericFailure,
	}

	// the refused attempts must not discard the request: the browser that started
	// it completes it afterwards, failing later on the token exchange
	state, loginRR := startAuth(newLoginRequest())
	stateCookie := getOIDCStateCookie(loginRR)
	require.NotNil(t, stateCookie)
	assert.True(t, stateCookie.HttpOnly)
	assert.Equal(t, http.SameSiteLaxMode, stateCookie.SameSite)
	assert.Equal(t, "/", stateCookie.Path)
	assert.Equal(t, authStateValidity/1000, stateCookie.MaxAge)

	r, err := http.NewRequest(http.MethodGet, webOIDCRedirectPath+"?state="+state, nil)
	assert.NoError(t, err)
	checkRefused(r)
	// the state cookie of another browser
	_, otherRR := startAuth(newLoginRequest())
	r, err = http.NewRequest(http.MethodGet, webOIDCRedirectPath+"?state="+state, nil)
	assert.NoError(t, err)
	addOIDCStateCookie(r, otherRR)
	checkRefused(r)
	// a tampered state cookie
	data, err := base64.RawURLEncoding.DecodeString(stateCookie.Value)
	require.NoError(t, err)
	data[len(data)/2] ^= 0x01
	r, err = http.NewRequest(http.MethodGet, webOIDCRedirectPath+"?state="+state, nil)
	assert.NoError(t, err)
	r.AddCookie(&http.Cookie{Name: oidcStateCookieKey, Value: base64.RawURLEncoding.EncodeToString(data)})
	checkRefused(r)
	// a state cookie encrypted with another key
	authReq := newTestOIDCPendingAuth(tokenAudienceWebClient)
	authReq.State = state
	value, err := encodeOIDCPendingAuth(authReq, util.GenerateRandomBytes(32))
	assert.NoError(t, err)
	r, err = http.NewRequest(http.MethodGet, webOIDCRedirectPath+"?state="+state, nil)
	assert.NoError(t, err)
	r.AddCookie(&http.Cookie{Name: oidcStateCookieKey, Value: value})
	checkRefused(r)
	// no state
	r, err = http.NewRequest(http.MethodGet, webOIDCRedirectPath, nil)
	assert.NoError(t, err)
	addOIDCStateCookie(r, loginRR)
	checkRefused(r)

	rr := httptest.NewRecorder()
	r, err = http.NewRequest(http.MethodGet, webOIDCRedirectPath+"?state="+state, nil)
	assert.NoError(t, err)
	addOIDCStateCookie(r, loginRR)
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusFound, rr.Code)
	assert.Equal(t, webClientLoginPath, rr.Header().Get("Location"))
	assert.True(t, isOIDCStateCookieRemoved(rr))

	// a request started later replaces the state cookie, so the earlier one can no
	// longer be completed while the later one can
	firstState, firstRR := startAuth(newLoginRequest())
	r = newLoginRequest()
	addOIDCStateCookie(r, firstRR)
	secondState, secondRR := startAuth(r)
	assert.NotEqual(t, firstState, secondState)

	r, err = http.NewRequest(http.MethodGet, webOIDCRedirectPath+"?state="+firstState, nil)
	assert.NoError(t, err)
	addOIDCStateCookie(r, secondRR)
	checkRefused(r)

	rr = httptest.NewRecorder()
	r, err = http.NewRequest(http.MethodGet, webOIDCRedirectPath+"?state="+secondState, nil)
	assert.NoError(t, err)
	addOIDCStateCookie(r, secondRR)
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusFound, rr.Code)
	assert.Equal(t, webClientLoginPath, rr.Header().Get("Location"))
	assert.True(t, isOIDCStateCookieRemoved(rr))
}

const base64URLAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

func newTestOIDCPendingAuth(audience tokenAudience) oidcPendingAuth {
	return newOIDCPendingAuth(audience)
}

func newOIDCRedirectRequest(authReq oidcPendingAuth) (*http.Request, error) {
	r, err := http.NewRequest(http.MethodGet, webOIDCRedirectPath+"?state="+authReq.State, nil)
	if err != nil {
		return nil, err
	}
	value, err := encodeOIDCPendingAuth(authReq, oidcStateKey)
	if err != nil {
		return nil, err
	}
	r.AddCookie(&http.Cookie{Name: oidcStateCookieKey, Value: value})
	return r, nil
}

func getOIDCStateCookie(rr *httptest.ResponseRecorder) *http.Cookie {
	for _, c := range rr.Result().Cookies() {
		if c.Name == oidcStateCookieKey {
			return c
		}
	}
	return nil
}

func addOIDCStateCookie(r *http.Request, rr *httptest.ResponseRecorder) {
	if c := getOIDCStateCookie(rr); c != nil {
		r.AddCookie(&http.Cookie{Name: c.Name, Value: c.Value})
	}
}

func getOIDCPendingAuthFromResponse(t *testing.T, rr *httptest.ResponseRecorder) oidcPendingAuth {
	t.Helper()

	c := getOIDCStateCookie(rr)
	require.NotNil(t, c)
	authReq, err := decodeOIDCPendingAuth(c.Value, oidcStateKey)
	require.NoError(t, err)
	return authReq
}

func isOIDCStateCookieRemoved(rr *httptest.ResponseRecorder) bool {
	c := getOIDCStateCookie(rr)
	return c != nil && c.MaxAge < 0
}

func TestOIDCQueryUserInfo(t *testing.T) {
	oidcMgr, ok := oidcMgr.(*memoryOIDCManager)
	require.True(t, ok)
	server := getTestOIDCServer()
	server.binding.OIDC.QueryUserInfo = true
	server.binding.OIDC.CustomFields = []string{"email"}
	err := server.binding.OIDC.initialize()
	assert.NoError(t, err)
	err = server.initializeRouter()
	require.NoError(t, err)

	admin := dataprovider.Admin{
		Username:    "oidc_user",
		Password:    "p",
		Permissions: []string{dataprovider.PermAdminAny},
		Status:      1,
	}
	err = dataprovider.AddAdmin(&admin, "", "", "")
	assert.NoError(t, err)
	defer func() {
		err := dataprovider.DeleteAdmin(admin.Username, "", "", "")
		assert.NoError(t, err)
	}()

	// the mock user info endpoint returns preferred_username "oidc_user" and sftpgo_role "admin"
	token := (&oauth2.Token{
		AccessToken: "123",
		Expiry:      time.Now().Add(5 * time.Minute),
	}).WithExtra(map[string]any{"id_token": "id_token_val"})
	server.binding.OIDC.oauth2Config = &mockOAuth2Config{
		tokenSource: &mockTokenSource{},
		token:       token,
	}
	// minimal ID token: username and role come from the user info response
	authReq := newTestOIDCPendingAuth(tokenAudienceWebAdmin)
	idToken := &oidc.IDToken{
		Nonce:   authReq.Nonce,
		Expiry:  time.Now().Add(5 * time.Minute),
		Subject: "123",
	}
	setIDTokenClaims(idToken, []byte(`{"sub":"123","sid":"sid789"}`))
	server.binding.OIDC.verifier = &mockOIDCVerifier{token: idToken}
	rr := httptest.NewRecorder()
	r, err := newOIDCRedirectRequest(authReq)
	assert.NoError(t, err)
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusFound, rr.Code, rr.Body.String())
	assert.Equal(t, webUsersPath, rr.Header().Get("Location"))
	require.Len(t, oidcMgr.tokens, 1)
	var tokenCookie string
	for k := range oidcMgr.tokens {
		tokenCookie = k
	}
	oidcToken, err := oidcMgr.getToken(tokenCookie)
	assert.NoError(t, err)
	assert.Equal(t, "oidc_user", oidcToken.Username)
	assert.Equal(t, "sid789", oidcToken.SessionID)
	assert.True(t, oidcToken.isAdmin())
	// custom fields can be read from the user info response
	if assert.NotNil(t, oidcToken.CustomFields) {
		assert.Equal(t, "example@example.com", (*oidcToken.CustomFields)["email"])
	}
	oidcMgr.removeToken(tokenCookie)

	// ID token claims take precedence over user info claims
	authReq = newTestOIDCPendingAuth(tokenAudienceWebAdmin)
	idToken = &oidc.IDToken{
		Nonce:   authReq.Nonce,
		Expiry:  time.Now().Add(5 * time.Minute),
		Subject: "123",
	}
	setIDTokenClaims(idToken, []byte(`{"sub":"123","preferred_username":"admin","sftpgo_role":"admin"}`))
	server.binding.OIDC.verifier = &mockOIDCVerifier{token: idToken}
	rr = httptest.NewRecorder()
	r, err = newOIDCRedirectRequest(authReq)
	assert.NoError(t, err)
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusFound, rr.Code, rr.Body.String())
	assert.Equal(t, webUsersPath, rr.Header().Get("Location"))
	require.Len(t, oidcMgr.tokens, 1)
	for k := range oidcMgr.tokens {
		tokenCookie = k
	}
	oidcToken, err = oidcMgr.getToken(tokenCookie)
	assert.NoError(t, err)
	assert.Equal(t, "admin", oidcToken.Username)
	oidcMgr.removeToken(tokenCookie)

	// the role from the user info response cannot override the ID token role
	authReq = newTestOIDCPendingAuth(tokenAudienceWebAdmin)
	idToken = &oidc.IDToken{
		Nonce:   authReq.Nonce,
		Expiry:  time.Now().Add(5 * time.Minute),
		Subject: "123",
	}
	setIDTokenClaims(idToken, []byte(`{"sub":"123","preferred_username":"oidc_user","sftpgo_role":"user"}`))
	server.binding.OIDC.verifier = &mockOIDCVerifier{token: idToken}
	rr = httptest.NewRecorder()
	r, err = newOIDCRedirectRequest(authReq)
	assert.NoError(t, err)
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusFound, rr.Code)
	assert.Equal(t, webAdminLoginPath, rr.Header().Get("Location"))
	require.Len(t, oidcMgr.tokens, 0)

	// a user info subject not matching the ID token subject rejects the login
	authReq = newTestOIDCPendingAuth(tokenAudienceWebAdmin)
	idToken = &oidc.IDToken{
		Nonce:   authReq.Nonce,
		Expiry:  time.Now().Add(5 * time.Minute),
		Subject: "456",
	}
	setIDTokenClaims(idToken, []byte(`{"sub":"456","preferred_username":"admin","sftpgo_role":"admin"}`))
	server.binding.OIDC.verifier = &mockOIDCVerifier{token: idToken}
	rr = httptest.NewRecorder()
	r, err = newOIDCRedirectRequest(authReq)
	assert.NoError(t, err)
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusFound, rr.Code)
	assert.Equal(t, webAdminLoginPath, rr.Header().Get("Location"))
	require.Len(t, oidcMgr.tokens, 0)

	// a user info endpoint error rejects the login
	token = (&oauth2.Token{
		AccessToken: "500",
		Expiry:      time.Now().Add(5 * time.Minute),
	}).WithExtra(map[string]any{"id_token": "id_token_val"})
	server.binding.OIDC.oauth2Config = &mockOAuth2Config{
		tokenSource: &mockTokenSource{},
		token:       token,
	}
	authReq = newTestOIDCPendingAuth(tokenAudienceWebAdmin)
	idToken = &oidc.IDToken{
		Nonce:   authReq.Nonce,
		Expiry:  time.Now().Add(5 * time.Minute),
		Subject: "123",
	}
	setIDTokenClaims(idToken, []byte(`{"sub":"123","preferred_username":"admin","sftpgo_role":"admin"}`))
	server.binding.OIDC.verifier = &mockOIDCVerifier{token: idToken}
	rr = httptest.NewRecorder()
	r, err = newOIDCRedirectRequest(authReq)
	assert.NoError(t, err)
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusFound, rr.Code)
	assert.Equal(t, webAdminLoginPath, rr.Header().Get("Location"))
	require.Len(t, oidcMgr.tokens, 0)
}

func TestValidateOIDCEmailVerified(t *testing.T) {
	tests := []struct {
		name     string
		claims   map[string]any
		required bool
		wantErr  bool
	}{
		{
			name:     "check disabled",
			claims:   map[string]any{"sub": "user1"},
			required: false,
			wantErr:  false,
		},
		{
			name:     "verified, boolean claim",
			claims:   map[string]any{"email_verified": true},
			required: true,
			wantErr:  false,
		},
		{
			name:     "not verified, boolean claim",
			claims:   map[string]any{"email_verified": false},
			required: true,
			wantErr:  true,
		},
		{
			name:     "invalid claim type, string",
			claims:   map[string]any{"email_verified": "true"},
			required: true,
			wantErr:  true,
		},
		{
			name:     "invalid claim type, number",
			claims:   map[string]any{"email_verified": float64(1)},
			required: true,
			wantErr:  true,
		},
		{
			name:     "missing claim",
			claims:   map[string]any{"sub": "user1"},
			required: true,
			wantErr:  true,
		},
		{
			name:     "null claim",
			claims:   map[string]any{"email_verified": nil},
			required: true,
			wantErr:  true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateOIDCEmailVerified(tt.claims, tt.required)
			if tt.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestOIDCRequireVerifiedEmail(t *testing.T) {
	oidcMgr, ok := oidcMgr.(*memoryOIDCManager)
	require.True(t, ok)
	server := getTestOIDCServer()
	server.binding.OIDC.RequireVerifiedEmail = true
	err := server.binding.OIDC.initialize()
	assert.NoError(t, err)
	err = server.initializeRouter()
	require.NoError(t, err)

	admin := dataprovider.Admin{
		Username:    "oidc_user",
		Password:    "p",
		Permissions: []string{dataprovider.PermAdminAny},
		Status:      1,
	}
	err = dataprovider.AddAdmin(&admin, "", "", "")
	assert.NoError(t, err)
	defer func() {
		err := dataprovider.DeleteAdmin(admin.Username, "", "", "")
		assert.NoError(t, err)
	}()

	token := (&oauth2.Token{
		AccessToken: "123",
		Expiry:      time.Now().Add(5 * time.Minute),
	}).WithExtra(map[string]any{"id_token": "id_token_val"})
	server.binding.OIDC.oauth2Config = &mockOAuth2Config{
		tokenSource: &mockTokenSource{},
		token:       token,
	}

	doLogin := func(idTokenClaims string) *httptest.ResponseRecorder {
		authReq := newTestOIDCPendingAuth(tokenAudienceWebAdmin)
		idToken := &oidc.IDToken{
			Nonce:   authReq.Nonce,
			Expiry:  time.Now().Add(5 * time.Minute),
			Subject: "123",
		}
		setIDTokenClaims(idToken, []byte(idTokenClaims))
		server.binding.OIDC.verifier = &mockOIDCVerifier{token: idToken}
		rr := httptest.NewRecorder()
		r, err := newOIDCRedirectRequest(authReq)
		assert.NoError(t, err)
		server.router.ServeHTTP(rr, r)
		return rr
	}

	// a missing email_verified claim rejects the login
	rr := doLogin(`{"sub":"123","preferred_username":"oidc_user","sftpgo_role":"admin"}`)
	assert.Equal(t, http.StatusFound, rr.Code)
	assert.Equal(t, webAdminLoginPath, rr.Header().Get("Location"))
	require.Len(t, oidcMgr.tokens, 0)

	// an email_verified claim set to false rejects the login
	rr = doLogin(`{"sub":"123","preferred_username":"oidc_user","sftpgo_role":"admin","email_verified":false}`)
	assert.Equal(t, http.StatusFound, rr.Code)
	assert.Equal(t, webAdminLoginPath, rr.Header().Get("Location"))
	require.Len(t, oidcMgr.tokens, 0)

	// an email_verified claim set to true allows the login
	rr = doLogin(`{"sub":"123","preferred_username":"oidc_user","sftpgo_role":"admin","email_verified":true}`)
	assert.Equal(t, http.StatusFound, rr.Code, rr.Body.String())
	assert.Equal(t, webUsersPath, rr.Header().Get("Location"))
	require.Len(t, oidcMgr.tokens, 1)
	for k := range oidcMgr.tokens {
		oidcMgr.removeToken(k)
	}

	// the claim can also be provided by the user info endpoint
	server.binding.OIDC.QueryUserInfo = true
	rr = doLogin(`{"sub":"123","preferred_username":"oidc_user","sftpgo_role":"admin"}`)
	assert.Equal(t, http.StatusFound, rr.Code, rr.Body.String())
	assert.Equal(t, webUsersPath, rr.Header().Get("Location"))
	require.Len(t, oidcMgr.tokens, 1)
	for k := range oidcMgr.tokens {
		oidcMgr.removeToken(k)
	}

	// the ID token claim takes precedence over the user info one, which is set to true
	rr = doLogin(`{"sub":"123","preferred_username":"oidc_user","sftpgo_role":"admin","email_verified":false}`)
	assert.Equal(t, http.StatusFound, rr.Code)
	assert.Equal(t, webAdminLoginPath, rr.Header().Get("Location"))
	require.Len(t, oidcMgr.tokens, 0)

	// the login is rejected if neither source provides the claim
	server.binding.OIDC.oauth2Config = &mockOAuth2Config{
		tokenSource: &mockTokenSource{},
		token: (&oauth2.Token{
			AccessToken: "789",
			Expiry:      time.Now().Add(5 * time.Minute),
		}).WithExtra(map[string]any{"id_token": "id_token_val"}),
	}
	rr = doLogin(`{"sub":"123","preferred_username":"oidc_user","sftpgo_role":"admin"}`)
	assert.Equal(t, http.StatusFound, rr.Code)
	assert.Equal(t, webAdminLoginPath, rr.Header().Get("Location"))
	require.Len(t, oidcMgr.tokens, 0)
}

func TestOIDCLoginLogout(t *testing.T) {
	tokenValidationMode = 2

	oidcMgr, ok := oidcMgr.(*memoryOIDCManager)
	require.True(t, ok)
	server := getTestOIDCServer()
	err := server.binding.OIDC.initialize()
	assert.NoError(t, err)
	err = server.initializeRouter()
	require.NoError(t, err)

	rr := httptest.NewRecorder()
	r, err := http.NewRequest(http.MethodGet, webOIDCRedirectPath, nil)
	assert.NoError(t, err)
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusBadRequest, rr.Code)
	assert.Contains(t, rr.Body.String(), util.I18nInvalidAuth)

	expiredAuthReq := oidcPendingAuth{
		State:    util.GenerateOpaqueString(),
		Nonce:    util.GenerateOpaqueString(),
		Audience: tokenAudienceWebClient,
		IssuedAt: util.GetTimeAsMsSinceEpoch(time.Now().Add(-15 * time.Minute)),
	}
	rr = httptest.NewRecorder()
	r, err = newOIDCRedirectRequest(expiredAuthReq)
	assert.NoError(t, err)
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusBadRequest, rr.Code)
	assert.Contains(t, rr.Body.String(), util.I18nInvalidAuth)

	server.binding.OIDC.oauth2Config = &mockOAuth2Config{
		tokenSource: &mockTokenSource{},
		authCodeURL: webOIDCRedirectPath,
		err:         common.ErrGenericFailure,
	}
	server.binding.OIDC.verifier = &mockOIDCVerifier{
		err: common.ErrGenericFailure,
	}

	rr = httptest.NewRecorder()
	r, err = http.NewRequest(http.MethodGet, webAdminOIDCLoginPath, nil)
	assert.NoError(t, err)
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusFound, rr.Code)
	assert.Equal(t, webOIDCRedirectPath, rr.Header().Get("Location"))
	state := getOIDCPendingAuthFromResponse(t, rr).State
	loginRR := rr
	rr = httptest.NewRecorder()
	r, err = http.NewRequest(http.MethodGet, webOIDCRedirectPath+"?state="+state, nil)
	assert.NoError(t, err)
	addOIDCStateCookie(r, loginRR)
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusFound, rr.Code)
	assert.Equal(t, webAdminLoginPath, rr.Header().Get("Location"))
	rr = httptest.NewRecorder()
	r, err = http.NewRequest(http.MethodGet, webAdminLoginPath, nil)
	assert.NoError(t, err)
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusOK, rr.Code)
	// now the same for the web client
	rr = httptest.NewRecorder()
	r, err = http.NewRequest(http.MethodGet, webClientOIDCLoginPath, nil)
	assert.NoError(t, err)
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusFound, rr.Code)
	assert.Equal(t, webOIDCRedirectPath, rr.Header().Get("Location"))
	state = getOIDCPendingAuthFromResponse(t, rr).State
	loginRR = rr
	rr = httptest.NewRecorder()
	r, err = http.NewRequest(http.MethodGet, webOIDCRedirectPath+"?state="+state, nil)
	assert.NoError(t, err)
	addOIDCStateCookie(r, loginRR)
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusFound, rr.Code)
	assert.Equal(t, webClientLoginPath, rr.Header().Get("Location"))
	rr = httptest.NewRecorder()
	r, err = http.NewRequest(http.MethodGet, webClientLoginPath, nil)
	assert.NoError(t, err)
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusOK, rr.Code)
	// now return an OAuth2 token without the id_token
	server.binding.OIDC.oauth2Config = &mockOAuth2Config{
		tokenSource: &mockTokenSource{},
		authCodeURL: webOIDCRedirectPath,
		token: &oauth2.Token{
			AccessToken: "123",
			Expiry:      time.Now().Add(5 * time.Minute),
		},
		err: nil,
	}
	authReq := newTestOIDCPendingAuth(tokenAudienceWebClient)
	rr = httptest.NewRecorder()
	r, err = newOIDCRedirectRequest(authReq)
	assert.NoError(t, err)
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusFound, rr.Code)
	assert.Equal(t, webClientLoginPath, rr.Header().Get("Location"))
	// now fail to verify the id token
	token := &oauth2.Token{
		AccessToken: "123",
		Expiry:      time.Now().Add(5 * time.Minute),
	}
	token = token.WithExtra(map[string]any{
		"id_token": "id_token_val",
	})
	server.binding.OIDC.oauth2Config = &mockOAuth2Config{
		tokenSource: &mockTokenSource{},
		authCodeURL: webOIDCRedirectPath,
		token:       token,
		err:         nil,
	}
	authReq = newTestOIDCPendingAuth(tokenAudienceWebClient)
	rr = httptest.NewRecorder()
	r, err = newOIDCRedirectRequest(authReq)
	assert.NoError(t, err)
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusFound, rr.Code)
	assert.Equal(t, webClientLoginPath, rr.Header().Get("Location"))
	// id token nonce does not match
	server.binding.OIDC.verifier = &mockOIDCVerifier{
		err:   nil,
		token: &oidc.IDToken{},
	}
	authReq = newTestOIDCPendingAuth(tokenAudienceWebClient)
	rr = httptest.NewRecorder()
	r, err = newOIDCRedirectRequest(authReq)
	assert.NoError(t, err)
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusFound, rr.Code)
	assert.Equal(t, webClientLoginPath, rr.Header().Get("Location"))
	// null id token claims
	authReq = newTestOIDCPendingAuth(tokenAudienceWebClient)
	server.binding.OIDC.verifier = &mockOIDCVerifier{
		err: nil,
		token: &oidc.IDToken{
			Nonce: authReq.Nonce,
		},
	}
	rr = httptest.NewRecorder()
	r, err = newOIDCRedirectRequest(authReq)
	assert.NoError(t, err)
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusFound, rr.Code)
	assert.Equal(t, webClientLoginPath, rr.Header().Get("Location"))
	// invalid id token claims: no username
	authReq = newTestOIDCPendingAuth(tokenAudienceWebClient)
	idToken := &oidc.IDToken{
		Nonce:  authReq.Nonce,
		Expiry: time.Now().Add(5 * time.Minute),
	}
	setIDTokenClaims(idToken, []byte(`{"aud": "my_client_id"}`))
	server.binding.OIDC.verifier = &mockOIDCVerifier{
		err:   nil,
		token: idToken,
	}
	rr = httptest.NewRecorder()
	r, err = newOIDCRedirectRequest(authReq)
	assert.NoError(t, err)
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusFound, rr.Code)
	assert.Equal(t, webClientLoginPath, rr.Header().Get("Location"))
	// invalid id token clamims: username not a string
	authReq = newTestOIDCPendingAuth(tokenAudienceWebClient)
	idToken = &oidc.IDToken{
		Nonce:  authReq.Nonce,
		Expiry: time.Now().Add(5 * time.Minute),
	}
	setIDTokenClaims(idToken, []byte(`{"aud": "my_client_id","preferred_username": 1}`))
	server.binding.OIDC.verifier = &mockOIDCVerifier{
		err:   nil,
		token: idToken,
	}
	rr = httptest.NewRecorder()
	r, err = newOIDCRedirectRequest(authReq)
	assert.NoError(t, err)
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusFound, rr.Code)
	assert.Equal(t, webClientLoginPath, rr.Header().Get("Location"))
	// invalid audience
	authReq = newTestOIDCPendingAuth(tokenAudienceWebClient)
	idToken = &oidc.IDToken{
		Nonce:  authReq.Nonce,
		Expiry: time.Now().Add(5 * time.Minute),
	}
	setIDTokenClaims(idToken, []byte(`{"preferred_username":"test","sftpgo_role":"admin"}`))
	server.binding.OIDC.verifier = &mockOIDCVerifier{
		err:   nil,
		token: idToken,
	}
	rr = httptest.NewRecorder()
	r, err = newOIDCRedirectRequest(authReq)
	assert.NoError(t, err)
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusFound, rr.Code)
	assert.Equal(t, webClientLoginPath, rr.Header().Get("Location"))
	// invalid audience
	authReq = newTestOIDCPendingAuth(tokenAudienceWebAdmin)
	idToken = &oidc.IDToken{
		Nonce:  authReq.Nonce,
		Expiry: time.Now().Add(5 * time.Minute),
	}
	setIDTokenClaims(idToken, []byte(`{"preferred_username":"test"}`))
	server.binding.OIDC.verifier = &mockOIDCVerifier{
		err:   nil,
		token: idToken,
	}
	rr = httptest.NewRecorder()
	r, err = newOIDCRedirectRequest(authReq)
	assert.NoError(t, err)
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusFound, rr.Code)
	assert.Equal(t, webAdminLoginPath, rr.Header().Get("Location"))
	// mapped user not found
	authReq = newTestOIDCPendingAuth(tokenAudienceWebAdmin)
	idToken = &oidc.IDToken{
		Nonce:  authReq.Nonce,
		Expiry: time.Now().Add(5 * time.Minute),
	}
	setIDTokenClaims(idToken, []byte(`{"preferred_username":"test","sftpgo_role":"admin"}`))
	server.binding.OIDC.verifier = &mockOIDCVerifier{
		err:   nil,
		token: idToken,
	}
	rr = httptest.NewRecorder()
	r, err = newOIDCRedirectRequest(authReq)
	assert.NoError(t, err)
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusFound, rr.Code)
	assert.Equal(t, webAdminLoginPath, rr.Header().Get("Location"))
	// admin login ok
	authReq = newTestOIDCPendingAuth(tokenAudienceWebAdmin)
	idToken = &oidc.IDToken{
		Nonce:  authReq.Nonce,
		Expiry: time.Now().Add(5 * time.Minute),
	}
	setIDTokenClaims(idToken, []byte(`{"preferred_username":"admin","sftpgo_role":"admin","sid":"sid123"}`))
	server.binding.OIDC.verifier = &mockOIDCVerifier{
		err:   nil,
		token: idToken,
	}
	rr = httptest.NewRecorder()
	r, err = newOIDCRedirectRequest(authReq)
	assert.NoError(t, err)
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusFound, rr.Code)
	assert.Equal(t, webUsersPath, rr.Header().Get("Location"))
	require.Len(t, oidcMgr.tokens, 1)
	// admin profile is not available
	var tokenCookie string
	for k := range oidcMgr.tokens {
		tokenCookie = k
	}
	oidcToken, err := oidcMgr.getToken(tokenCookie)
	assert.NoError(t, err)
	assert.Equal(t, "sid123", oidcToken.SessionID)
	assert.True(t, oidcToken.isAdmin())
	assert.False(t, oidcToken.isExpired())
	rr = httptest.NewRecorder()
	r, err = http.NewRequest(http.MethodGet, webAdminProfilePath, nil)
	assert.NoError(t, err)
	r.Header.Set("Cookie", fmt.Sprintf("%v=%v", oidcCookieKey, tokenCookie))
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusForbidden, rr.Code)
	// the admin can access the allowed pages
	rr = httptest.NewRecorder()
	r, err = http.NewRequest(http.MethodGet, webUsersPath, nil)
	assert.NoError(t, err)
	r.Header.Set("Cookie", fmt.Sprintf("%v=%v", oidcCookieKey, tokenCookie))
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusOK, rr.Code)
	// try with an invalid cookie
	rr = httptest.NewRecorder()
	r, err = http.NewRequest(http.MethodGet, webUsersPath, nil)
	assert.NoError(t, err)
	r.Header.Set("Cookie", fmt.Sprintf("%v=%v", oidcCookieKey, xid.New().String()))
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusFound, rr.Code)
	assert.Equal(t, webAdminLoginPath, rr.Header().Get("Location"))
	// Web Client is not available with an admin token
	rr = httptest.NewRecorder()
	r, err = http.NewRequest(http.MethodGet, webClientFilesPath, nil)
	assert.NoError(t, err)
	r.Header.Set("Cookie", fmt.Sprintf("%v=%v", oidcCookieKey, tokenCookie))
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusFound, rr.Code)
	assert.Equal(t, webClientLoginPath, rr.Header().Get("Location"))
	// logout the admin user
	rr = httptest.NewRecorder()
	r, err = http.NewRequest(http.MethodGet, webLogoutPath, nil)
	assert.NoError(t, err)
	r.Header.Set("Cookie", fmt.Sprintf("%v=%v", oidcCookieKey, tokenCookie))
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusFound, rr.Code)
	assert.Equal(t, webAdminLoginPath, rr.Header().Get("Location"))
	require.Len(t, oidcMgr.tokens, 0)
	// now login and logout a user
	username := "test_oidc_user"
	user := dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username: username,
			Password: "pwd",
			HomeDir:  filepath.Join(os.TempDir(), username),
			Status:   1,
			Permissions: map[string][]string{
				"/": {dataprovider.PermAny},
			},
		},
		Filters: dataprovider.UserFilters{
			BaseUserFilters: sdk.BaseUserFilters{
				WebClient: []string{sdk.WebClientSharesDisabled},
			},
		},
	}
	err = dataprovider.AddUser(&user, "", "", "")
	assert.NoError(t, err)

	authReq = newTestOIDCPendingAuth(tokenAudienceWebClient)
	idToken = &oidc.IDToken{
		Nonce:  authReq.Nonce,
		Expiry: time.Now().Add(5 * time.Minute),
	}
	setIDTokenClaims(idToken, []byte(`{"preferred_username":"test_oidc_user"}`))
	server.binding.OIDC.verifier = &mockOIDCVerifier{
		err:   nil,
		token: idToken,
	}
	rr = httptest.NewRecorder()
	r, err = newOIDCRedirectRequest(authReq)
	assert.NoError(t, err)
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusFound, rr.Code)
	assert.Equal(t, webClientFilesPath, rr.Header().Get("Location"))
	require.Len(t, oidcMgr.tokens, 1)
	// user profile is not available
	for k := range oidcMgr.tokens {
		tokenCookie = k
	}
	oidcToken, err = oidcMgr.getToken(tokenCookie)
	assert.NoError(t, err)
	assert.Empty(t, oidcToken.SessionID)
	assert.False(t, oidcToken.isAdmin())
	assert.False(t, oidcToken.isExpired())
	if assert.Len(t, oidcToken.Permissions, 1) {
		assert.Equal(t, sdk.WebClientSharesDisabled, oidcToken.Permissions[0])
	}
	rr = httptest.NewRecorder()
	r, err = http.NewRequest(http.MethodGet, webClientProfilePath, nil)
	assert.NoError(t, err)
	r.RequestURI = webClientProfilePath
	r.Header.Set("Cookie", fmt.Sprintf("%v=%v", oidcCookieKey, tokenCookie))
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusOK, rr.Code)
	// the user can access the allowed pages
	rr = httptest.NewRecorder()
	r, err = http.NewRequest(http.MethodGet, webClientFilesPath, nil)
	assert.NoError(t, err)
	r.Header.Set("Cookie", fmt.Sprintf("%v=%v", oidcCookieKey, tokenCookie))
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusOK, rr.Code)
	// try with an invalid cookie
	rr = httptest.NewRecorder()
	r, err = http.NewRequest(http.MethodGet, webClientFilesPath, nil)
	assert.NoError(t, err)
	r.Header.Set("Cookie", fmt.Sprintf("%v=%v", oidcCookieKey, xid.New().String()))
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusFound, rr.Code)
	assert.Equal(t, webClientLoginPath, rr.Header().Get("Location"))
	// Web Admin is not available with a client cookie
	rr = httptest.NewRecorder()
	r, err = http.NewRequest(http.MethodGet, webUsersPath, nil)
	assert.NoError(t, err)
	r.Header.Set("Cookie", fmt.Sprintf("%v=%v", oidcCookieKey, tokenCookie))
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusFound, rr.Code)
	assert.Equal(t, webAdminLoginPath, rr.Header().Get("Location"))
	// logout the user
	rr = httptest.NewRecorder()
	r, err = http.NewRequest(http.MethodGet, webClientLogoutPath, nil)
	assert.NoError(t, err)
	r.Header.Set("Cookie", fmt.Sprintf("%v=%v", oidcCookieKey, tokenCookie))
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusFound, rr.Code)
	assert.Equal(t, webClientLoginPath, rr.Header().Get("Location"))
	require.Len(t, oidcMgr.tokens, 0)

	err = os.RemoveAll(user.GetHomeDir())
	assert.NoError(t, err)
	err = dataprovider.DeleteUser(username, "", "", "")
	assert.NoError(t, err)

	tokenValidationMode = 0
}

func TestOIDCLoginNextRedirect(t *testing.T) {
	oidcMgr, ok := oidcMgr.(*memoryOIDCManager)
	require.True(t, ok)
	server := getTestOIDCServer()
	err := server.binding.OIDC.initialize()
	assert.NoError(t, err)
	err = server.initializeRouter()
	require.NoError(t, err)

	safeNext := webClientFilesPath + "?path=%2Ffoo"

	// the OIDC login redirect stores a safe next bound to the auth state
	rr := httptest.NewRecorder()
	r, err := http.NewRequest(http.MethodGet, webClientOIDCLoginPath+"?next="+url.QueryEscape(safeNext), nil)
	assert.NoError(t, err)
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusFound, rr.Code)
	assert.Equal(t, safeNext, getOIDCPendingAuthFromResponse(t, rr).Next)

	// an unsafe next (external URL) is dropped
	rr = httptest.NewRecorder()
	r, err = http.NewRequest(http.MethodGet, webClientOIDCLoginPath+"?next="+url.QueryEscape("https://evil.example.com"), nil)
	assert.NoError(t, err)
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusFound, rr.Code)
	assert.Empty(t, getOIDCPendingAuthFromResponse(t, rr).Next)

	// an over-long next is dropped
	longNext := webClientFilesPath + "?path=" + strings.Repeat("a", maxWebClientNextLength)
	rr = httptest.NewRecorder()
	r, err = http.NewRequest(http.MethodGet, webClientOIDCLoginPath+"?next="+url.QueryEscape(longNext), nil)
	assert.NoError(t, err)
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusFound, rr.Code)
	assert.Empty(t, getOIDCPendingAuthFromResponse(t, rr).Next)

	// a safe next that does not fit in the state cookie is dropped, the login
	// proceeds without it and the cookie stays within the browser limits.
	// The size is checked on the cookie: escaping can make a short next large
	for _, next := range []string{
		webClientFilesPath + "?path=" + strings.Repeat("a", 1500),
		webClientFilesPath + "?" + strings.Repeat("&", 1000),
		webClientFilesPath + "?path=" + strings.Repeat("<>", 500),
	} {
		rr = httptest.NewRecorder()
		r, err = http.NewRequest(http.MethodGet, webClientOIDCLoginPath+"?next="+url.QueryEscape(next), nil)
		assert.NoError(t, err)
		server.router.ServeHTTP(rr, r)
		assert.Equal(t, http.StatusFound, rr.Code)
		assert.Empty(t, getOIDCPendingAuthFromResponse(t, rr).Next)
		assert.LessOrEqual(t, len(getOIDCStateCookie(rr).Value), maxOIDCStateCookieLength)
	}
	// a next that fits is kept
	keptNext := webClientFilesPath + "?path=" + strings.Repeat("a", 1000)
	rr = httptest.NewRecorder()
	r, err = http.NewRequest(http.MethodGet, webClientOIDCLoginPath+"?next="+url.QueryEscape(keptNext), nil)
	assert.NoError(t, err)
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusFound, rr.Code)
	assert.Equal(t, keptNext, getOIDCPendingAuthFromResponse(t, rr).Next)
	assert.LessOrEqual(t, len(getOIDCStateCookie(rr).Value), maxOIDCStateCookieLength)

	// the web admin login flow ignores next
	rr = httptest.NewRecorder()
	r, err = http.NewRequest(http.MethodGet, webAdminOIDCLoginPath+"?next="+url.QueryEscape(safeNext), nil)
	assert.NoError(t, err)
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusFound, rr.Code)
	assert.Empty(t, getOIDCPendingAuthFromResponse(t, rr).Next)

	// the login page builds the OIDC button URL preserving a safe next
	rr = httptest.NewRecorder()
	r, err = http.NewRequest(http.MethodGet, webClientLoginPath+"?next="+url.QueryEscape(safeNext), nil)
	assert.NoError(t, err)
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusOK, rr.Code)
	assert.Contains(t, rr.Body.String(), webClientOIDCLoginPath+"?next="+url.QueryEscape(safeNext))

	// set up a working token exchange so the callback can log the user in
	username := "test_oidc_next_user"
	user := dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username: username,
			Password: "pwd",
			HomeDir:  filepath.Join(os.TempDir(), username),
			Status:   1,
			Permissions: map[string][]string{
				"/": {dataprovider.PermAny},
			},
		},
	}
	err = dataprovider.AddUser(&user, "", "", "")
	assert.NoError(t, err)

	token := &oauth2.Token{
		AccessToken: "456",
		Expiry:      time.Now().Add(5 * time.Minute),
	}
	token = token.WithExtra(map[string]any{
		"id_token": "id_token_val",
	})
	server.binding.OIDC.oauth2Config = &mockOAuth2Config{
		tokenSource: &mockTokenSource{},
		authCodeURL: webOIDCRedirectPath,
		token:       token,
		err:         nil,
	}

	// the callback redirects to the stored safe next
	authReq := newTestOIDCPendingAuth(tokenAudienceWebClient)
	authReq.Next = safeNext
	idToken := &oidc.IDToken{
		Nonce:  authReq.Nonce,
		Expiry: time.Now().Add(5 * time.Minute),
	}
	setIDTokenClaims(idToken, []byte(`{"preferred_username":"test_oidc_next_user"}`))
	server.binding.OIDC.verifier = &mockOIDCVerifier{
		err:   nil,
		token: idToken,
	}
	rr = httptest.NewRecorder()
	r, err = newOIDCRedirectRequest(authReq)
	assert.NoError(t, err)
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusFound, rr.Code, rr.Body.String())
	assert.Equal(t, safeNext, rr.Header().Get("Location"))
	for k := range oidcMgr.tokens {
		oidcMgr.removeToken(k)
	}

	// with no stored next the callback falls back to the files page
	authReq = newTestOIDCPendingAuth(tokenAudienceWebClient)
	idToken = &oidc.IDToken{
		Nonce:  authReq.Nonce,
		Expiry: time.Now().Add(5 * time.Minute),
	}
	setIDTokenClaims(idToken, []byte(`{"preferred_username":"test_oidc_next_user"}`))
	server.binding.OIDC.verifier = &mockOIDCVerifier{
		err:   nil,
		token: idToken,
	}
	rr = httptest.NewRecorder()
	r, err = newOIDCRedirectRequest(authReq)
	assert.NoError(t, err)
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusFound, rr.Code, rr.Body.String())
	assert.Equal(t, webClientFilesPath, rr.Header().Get("Location"))
	for k := range oidcMgr.tokens {
		oidcMgr.removeToken(k)
	}

	err = os.RemoveAll(user.GetHomeDir())
	assert.NoError(t, err)
	err = dataprovider.DeleteUser(username, "", "", "")
	assert.NoError(t, err)
}

func TestOIDCRefreshToken(t *testing.T) {
	oidcMgr, ok := oidcMgr.(*memoryOIDCManager)
	require.True(t, ok)
	r, err := http.NewRequest(http.MethodGet, webUsersPath, nil)
	assert.NoError(t, err)
	token := oidcToken{
		Cookie:      util.GenerateOpaqueString(),
		AccessToken: xid.New().String(),
		TokenType:   "Bearer",
		ExpiresAt:   util.GetTimeAsMsSinceEpoch(time.Now().Add(-1 * time.Minute)),
		Nonce:       xid.New().String(),
		Role:        adminRoleFieldValue,
		Username:    defaultAdminUsername,
	}
	config := mockOAuth2Config{
		tokenSource: &mockTokenSource{
			err: common.ErrGenericFailure,
		},
	}
	verifier := mockOIDCVerifier{
		err: common.ErrGenericFailure,
	}
	err = token.refresh(context.Background(), &config, &verifier, r)
	if assert.Error(t, err) {
		assert.Contains(t, err.Error(), "refresh token not set")
	}
	token.RefreshToken = xid.New().String()
	err = token.refresh(context.Background(), &config, &verifier, r)
	assert.ErrorIs(t, err, common.ErrGenericFailure)

	newToken := &oauth2.Token{
		AccessToken:  xid.New().String(),
		RefreshToken: xid.New().String(),
		Expiry:       time.Now().Add(5 * time.Minute),
	}
	config = mockOAuth2Config{
		tokenSource: &mockTokenSource{
			token: newToken,
		},
	}
	verifier = mockOIDCVerifier{
		token: &oidc.IDToken{},
	}
	err = token.refresh(context.Background(), &config, &verifier, r)
	if assert.Error(t, err) {
		assert.Contains(t, err.Error(), "the refreshed token has no id token")
	}
	newToken = newToken.WithExtra(map[string]any{
		"id_token": "id_token_val",
	})
	newToken.Expiry = time.Time{}
	config = mockOAuth2Config{
		tokenSource: &mockTokenSource{
			token: newToken,
		},
	}
	verifier = mockOIDCVerifier{
		err: common.ErrGenericFailure,
	}
	err = token.refresh(context.Background(), &config, &verifier, r)
	assert.ErrorIs(t, err, common.ErrGenericFailure)

	newToken = newToken.WithExtra(map[string]any{
		"id_token": "id_token_val",
	})
	newToken.Expiry = time.Now().Add(5 * time.Minute)
	config = mockOAuth2Config{
		tokenSource: &mockTokenSource{
			token: newToken,
		},
	}
	verifier = mockOIDCVerifier{
		token: &oidc.IDToken{
			Nonce: xid.New().String(), // nonce is different from the expected one
		},
	}
	err = token.refresh(context.Background(), &config, &verifier, r)
	if assert.Error(t, err) {
		assert.Contains(t, err.Error(), "the refreshed token nonce mismatch")
	}
	verifier = mockOIDCVerifier{
		token: &oidc.IDToken{
			Nonce: "", // empty token is fine on refresh but claims are not set
		},
	}
	err = token.refresh(context.Background(), &config, &verifier, r)
	if assert.Error(t, err) {
		assert.Contains(t, err.Error(), "oidc: claims not set")
	}
	idToken := &oidc.IDToken{
		Nonce: token.Nonce,
	}
	setIDTokenClaims(idToken, []byte(`{"sid":"id_token_sid"}`))
	verifier = mockOIDCVerifier{
		token: idToken,
	}
	err = token.refresh(context.Background(), &config, &verifier, r)
	assert.NoError(t, err)
	assert.Len(t, token.Permissions, 1)
	token.Role = nil
	// user does not exist
	err = token.refresh(context.Background(), &config, &verifier, r)
	assert.Error(t, err)
	require.Len(t, oidcMgr.tokens, 1)
	oidcMgr.removeToken(token.Cookie)
	require.Len(t, oidcMgr.tokens, 0)
}

func TestOIDCRefreshWithUserInfoClaims(t *testing.T) {
	oidcMgr, ok := oidcMgr.(*memoryOIDCManager)
	require.True(t, ok)
	admin := dataprovider.Admin{
		Username:    "oidc_userinfo_refresh",
		Password:    "p",
		Permissions: []string{dataprovider.PermAdminAny},
		Status:      1,
	}
	err := dataprovider.AddAdmin(&admin, "", "", "")
	assert.NoError(t, err)
	defer func() {
		err := dataprovider.DeleteAdmin(admin.Username, "", "", "")
		assert.NoError(t, err)
	}()

	r, err := http.NewRequest(http.MethodGet, webUsersPath, nil)
	assert.NoError(t, err)
	// username and role as populated from the UserInfo claims at login
	token := oidcToken{
		Cookie:       util.GenerateOpaqueString(),
		AccessToken:  xid.New().String(),
		RefreshToken: xid.New().String(),
		TokenType:    "Bearer",
		ExpiresAt:    util.GetTimeAsMsSinceEpoch(time.Now().Add(-1 * time.Minute)),
		Nonce:        xid.New().String(),
		Username:     admin.Username,
		Role:         adminRoleFieldValue,
	}
	newToken := (&oauth2.Token{
		AccessToken:  xid.New().String(),
		RefreshToken: xid.New().String(),
		Expiry:       time.Now().Add(5 * time.Minute),
	}).WithExtra(map[string]any{"id_token": "id_token_val"})
	config := mockOAuth2Config{
		tokenSource: &mockTokenSource{
			token: newToken,
		},
	}
	idToken := &oidc.IDToken{
		Nonce: token.Nonce,
	}
	// the refreshed ID token has no username or role claim: the identity
	// established at login must survive the refresh
	setIDTokenClaims(idToken, []byte(`{"sid":"new_sid"}`))
	verifier := mockOIDCVerifier{
		token: idToken,
	}
	err = token.refresh(context.Background(), &config, &verifier, r)
	assert.NoError(t, err)
	assert.Equal(t, admin.Username, token.Username)
	assert.True(t, token.isAdmin())
	assert.Equal(t, "new_sid", token.SessionID)
	require.Len(t, oidcMgr.tokens, 1)
	oidcMgr.removeToken(token.Cookie)
	require.Len(t, oidcMgr.tokens, 0)
}

func TestOIDCRefreshUser(t *testing.T) {
	token := oidcToken{
		Cookie:      util.GenerateOpaqueString(),
		AccessToken: xid.New().String(),
		TokenType:   "Bearer",
		ExpiresAt:   util.GetTimeAsMsSinceEpoch(time.Now().Add(1 * time.Minute)),
		Nonce:       xid.New().String(),
		Role:        adminRoleFieldValue,
		Username:    "missing username",
	}
	r, err := http.NewRequest(http.MethodGet, webUsersPath, nil)
	assert.NoError(t, err)
	err = token.refreshUser(r)
	assert.Error(t, err)
	admin := dataprovider.Admin{
		Username:    "test_oidc_admin_refresh",
		Password:    "p",
		Permissions: []string{dataprovider.PermAdminAny},
		Status:      0,
		Filters: dataprovider.AdminFilters{
			Preferences: dataprovider.AdminPreferences{
				HideUserPageSections: 1 + 2 + 4,
			},
		},
	}
	err = dataprovider.AddAdmin(&admin, "", "", "")
	assert.NoError(t, err)

	token.Username = admin.Username
	err = token.refreshUser(r)
	if assert.Error(t, err) {
		assert.Contains(t, err.Error(), "is disabled")
	}

	admin.Status = 1
	err = dataprovider.UpdateAdmin(&admin, "", "", "")
	assert.NoError(t, err)
	err = token.refreshUser(r)
	assert.NoError(t, err)
	assert.Equal(t, admin.Permissions, token.Permissions)
	assert.Equal(t, admin.Filters.Preferences.HideUserPageSections, token.HideUserPageSections)

	err = dataprovider.DeleteAdmin(admin.Username, "", "", "")
	assert.NoError(t, err)

	username := "test_oidc_user_refresh_token"
	user := dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username: username,
			Password: "p",
			HomeDir:  filepath.Join(os.TempDir(), username),
			Status:   0,
			Permissions: map[string][]string{
				"/": {dataprovider.PermAny},
			},
		},
		Filters: dataprovider.UserFilters{
			BaseUserFilters: sdk.BaseUserFilters{
				DeniedProtocols: []string{common.ProtocolHTTP},
				WebClient:       []string{sdk.WebClientSharesDisabled, sdk.WebClientWriteDisabled},
			},
		},
	}
	err = dataprovider.AddUser(&user, "", "", "")
	assert.NoError(t, err)

	r, err = http.NewRequest(http.MethodGet, webClientFilesPath, nil)
	assert.NoError(t, err)
	token.Role = nil
	token.Username = username
	assert.False(t, token.isAdmin())
	err = token.refreshUser(r)
	if assert.Error(t, err) {
		assert.Contains(t, err.Error(), "is disabled")
	}
	user, err = dataprovider.UserExists(username, "")
	assert.NoError(t, err)
	user.Status = 1
	err = dataprovider.UpdateUser(&user, "", "", "")
	assert.NoError(t, err)
	err = token.refreshUser(r)
	if assert.Error(t, err) {
		assert.Contains(t, err.Error(), "protocol HTTP is not allowed")
	}

	user.Filters.DeniedProtocols = []string{common.ProtocolFTP}
	err = dataprovider.UpdateUser(&user, "", "", "")
	assert.NoError(t, err)
	err = token.refreshUser(r)
	assert.NoError(t, err)
	assert.Equal(t, user.Filters.WebClient, token.Permissions)

	err = dataprovider.DeleteUser(username, "", "", "")
	assert.NoError(t, err)
}

func TestValidateOIDCToken(t *testing.T) {
	oidcMgr, ok := oidcMgr.(*memoryOIDCManager)
	require.True(t, ok)
	server := getTestOIDCServer()
	err := server.binding.OIDC.initialize()
	assert.NoError(t, err)
	err = server.initializeRouter()
	require.NoError(t, err)

	rr := httptest.NewRecorder()
	r, err := http.NewRequest(http.MethodGet, webClientLogoutPath, nil)
	assert.NoError(t, err)
	_, err = server.validateOIDCToken(rr, r, false)
	assert.ErrorIs(t, err, errInvalidToken)
	// expired token and refresh error
	server.binding.OIDC.oauth2Config = &mockOAuth2Config{
		tokenSource: &mockTokenSource{
			err: common.ErrGenericFailure,
		},
	}
	token := oidcToken{
		Cookie:      util.GenerateOpaqueString(),
		AccessToken: xid.New().String(),
		ExpiresAt:   util.GetTimeAsMsSinceEpoch(time.Now().Add(-2 * time.Minute)),
	}
	oidcMgr.addToken(token)
	rr = httptest.NewRecorder()
	r, err = http.NewRequest(http.MethodGet, webClientLogoutPath, nil)
	assert.NoError(t, err)
	r.Header.Set("Cookie", fmt.Sprintf("%v=%v", oidcCookieKey, token.Cookie))
	_, err = server.validateOIDCToken(rr, r, false)
	assert.ErrorIs(t, err, errInvalidToken)
	oidcMgr.removeToken(token.Cookie)
	assert.Len(t, oidcMgr.tokens, 0)

	server.tokenAuth.SetSigner(&failingJoseSigner{})
	token = oidcToken{
		Cookie:      util.GenerateOpaqueString(),
		AccessToken: util.GenerateUniqueID(),
	}
	oidcMgr.addToken(token)
	rr = httptest.NewRecorder()
	r, err = http.NewRequest(http.MethodGet, webClientLogoutPath, nil)
	assert.NoError(t, err)
	r.Header.Set("Cookie", fmt.Sprintf("%v=%v", oidcCookieKey, token.Cookie))
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusFound, rr.Code)
	assert.Equal(t, webClientLoginPath, rr.Header().Get("Location"))
	oidcMgr.removeToken(token.Cookie)
	assert.Len(t, oidcMgr.tokens, 0)

	token = oidcToken{
		Cookie:      util.GenerateOpaqueString(),
		AccessToken: xid.New().String(),
		Role:        "admin",
	}
	oidcMgr.addToken(token)
	rr = httptest.NewRecorder()
	r, err = http.NewRequest(http.MethodGet, webLogoutPath, nil)
	assert.NoError(t, err)
	r.Header.Set("Cookie", fmt.Sprintf("%v=%v", oidcCookieKey, token.Cookie))
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusFound, rr.Code)
	assert.Equal(t, webAdminLoginPath, rr.Header().Get("Location"))
	oidcMgr.removeToken(token.Cookie)
	assert.Len(t, oidcMgr.tokens, 0)
}

func TestSkipOIDCAuth(t *testing.T) {
	server := getTestOIDCServer()
	err := server.binding.OIDC.initialize()
	assert.NoError(t, err)
	err = server.initializeRouter()
	require.NoError(t, err)

	claims := jwt.NewClaims(tokenAudienceWebClient, "", getTokenDuration(tokenAudienceWebClient))
	claims.Username = "user"
	tokenString, err := server.tokenAuth.Sign(claims)
	assert.NoError(t, err)
	rr := httptest.NewRecorder()
	r, err := http.NewRequest(http.MethodGet, webClientLogoutPath, nil)
	assert.NoError(t, err)
	r.Header.Set("Cookie", fmt.Sprintf("%v=%v", jwt.CookieKey, tokenString))
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusFound, rr.Code)
	assert.Equal(t, webClientLoginPath, rr.Header().Get("Location"))
}

func TestOIDCLogoutErrors(t *testing.T) {
	server := getTestOIDCServer()
	assert.Empty(t, server.binding.OIDC.providerLogoutURL)
	server.logoutFromOIDCOP("")
	server.binding.OIDC.providerLogoutURL = "http://foo\x7f.com/"
	server.doOIDCFromLogout("")
	server.binding.OIDC.providerLogoutURL = "http://127.0.0.1:11234"
	server.doOIDCFromLogout("")
}

func TestOIDCLogoutFromProviderRequest(t *testing.T) {
	type logoutRequest struct {
		method      string
		rawQuery    string
		idTokenHint string
	}
	requests := make(chan logoutRequest, 1)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.NoError(t, r.ParseForm())
		requests <- logoutRequest{
			method:      r.Method,
			rawQuery:    r.URL.RawQuery,
			idTokenHint: r.PostForm.Get("id_token_hint"),
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	server := getTestOIDCServer()
	server.binding.OIDC.providerLogoutURL = ts.URL + "/logout?p=1"
	// the ID token is sent in the form body and never in the URL
	server.doOIDCFromLogout("id_token_val")
	require.Len(t, requests, 1)
	req := <-requests
	assert.Equal(t, http.MethodPost, req.method)
	assert.Equal(t, "p=1", req.rawQuery)
	assert.Equal(t, "id_token_val", req.idTokenHint)
}

func TestOIDCToken(t *testing.T) {
	admin := dataprovider.Admin{
		Username:    "test_oidc_admin",
		Password:    "p",
		Permissions: []string{dataprovider.PermAdminAny},
		Status:      0,
	}
	err := dataprovider.AddAdmin(&admin, "", "", "")
	assert.NoError(t, err)

	token := oidcToken{
		Username: admin.Username,
	}
	// role not initialized, user with the specified username does not exist
	req, err := http.NewRequest(http.MethodGet, webUsersPath, nil)
	assert.NoError(t, err)
	err = token.getUser(req)
	assert.ErrorIs(t, err, util.ErrNotFound)
	token.Role = "admin"
	req, err = http.NewRequest(http.MethodGet, webUsersPath, nil)
	assert.NoError(t, err)
	err = token.getUser(req)
	if assert.Error(t, err) {
		assert.Contains(t, err.Error(), "is disabled")
	}
	err = dataprovider.DeleteAdmin(admin.Username, "", "", "")
	assert.NoError(t, err)

	username := "test_oidc_user"
	token.Username = username
	token.Role = ""
	err = token.getUser(req)
	if assert.Error(t, err) {
		assert.ErrorIs(t, err, util.ErrNotFound)
	}

	user := dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username: username,
			Password: "p",
			HomeDir:  filepath.Join(os.TempDir(), username),
			Status:   0,
			Permissions: map[string][]string{
				"/": {dataprovider.PermAny},
			},
		},
		Filters: dataprovider.UserFilters{
			BaseUserFilters: sdk.BaseUserFilters{
				DeniedProtocols:    []string{common.ProtocolHTTP},
				DeniedLoginMethods: []string{dataprovider.LoginMethodPassword},
			},
		},
	}
	err = dataprovider.AddUser(&user, "", "", "")
	assert.NoError(t, err)
	err = token.getUser(req)
	if assert.Error(t, err) {
		assert.Contains(t, err.Error(), "is disabled")
	}
	user, err = dataprovider.UserExists(username, "")
	assert.NoError(t, err)
	user.Status = 1
	user.Password = "np"
	err = dataprovider.UpdateUser(&user, "", "", "")
	assert.NoError(t, err)

	err = token.getUser(req)
	if assert.Error(t, err) {
		assert.Contains(t, err.Error(), "protocol HTTP is not allowed")
	}

	user.Filters.DeniedProtocols = nil
	user.FsConfig.Provider = sdk.SFTPFilesystemProvider
	user.FsConfig.SFTPConfig = vfs.SFTPFsConfig{
		BaseSFTPFsConfig: sdk.BaseSFTPFsConfig{
			Endpoint: "127.0.0.1:8022",
			Username: username,
		},
		Password: kms.NewPlainSecret("np"),
	}
	err = dataprovider.UpdateUser(&user, "", "", "")
	assert.NoError(t, err)
	err = token.getUser(req)
	if assert.Error(t, err) {
		assert.Contains(t, err.Error(), "SFTP loop")
	}

	common.Config.PostConnectHook = fmt.Sprintf("http://%v/404", oidcMockAddr)

	err = token.getUser(req)
	if assert.Error(t, err) {
		assert.Contains(t, err.Error(), "access denied")
	}

	common.Config.PostConnectHook = ""

	err = os.RemoveAll(user.GetHomeDir())
	assert.NoError(t, err)
	err = dataprovider.DeleteUser(username, "", "", "")
	assert.NoError(t, err)
}

func TestOIDCImplicitRoles(t *testing.T) {
	oidcMgr, ok := oidcMgr.(*memoryOIDCManager)
	require.True(t, ok)

	server := getTestOIDCServer()
	server.binding.OIDC.ImplicitRoles = true
	err := server.binding.OIDC.initialize()
	assert.NoError(t, err)
	err = server.initializeRouter()
	require.NoError(t, err)

	authReq := newTestOIDCPendingAuth(tokenAudienceWebAdmin)
	token := &oauth2.Token{
		AccessToken: "1234",
		Expiry:      time.Now().Add(5 * time.Minute),
	}
	token = token.WithExtra(map[string]any{
		"id_token": "id_token_val",
	})
	server.binding.OIDC.oauth2Config = &mockOAuth2Config{
		tokenSource: &mockTokenSource{},
		authCodeURL: webOIDCRedirectPath,
		token:       token,
	}
	idToken := &oidc.IDToken{
		Nonce:  authReq.Nonce,
		Expiry: time.Now().Add(5 * time.Minute),
	}
	setIDTokenClaims(idToken, []byte(`{"preferred_username":"admin","sid":"sid456"}`))
	server.binding.OIDC.verifier = &mockOIDCVerifier{
		err:   nil,
		token: idToken,
	}
	rr := httptest.NewRecorder()
	r, err := newOIDCRedirectRequest(authReq)
	assert.NoError(t, err)
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusFound, rr.Code)
	assert.Equal(t, webUsersPath, rr.Header().Get("Location"))
	require.Len(t, oidcMgr.tokens, 1)
	var tokenCookie string
	for k := range oidcMgr.tokens {
		tokenCookie = k
	}
	// Web Client is not available with an admin token
	rr = httptest.NewRecorder()
	r, err = http.NewRequest(http.MethodGet, webClientFilesPath, nil)
	assert.NoError(t, err)
	r.Header.Set("Cookie", fmt.Sprintf("%v=%v", oidcCookieKey, tokenCookie))
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusFound, rr.Code)
	assert.Equal(t, webClientLoginPath, rr.Header().Get("Location"))
	// logout the admin user
	rr = httptest.NewRecorder()
	r, err = http.NewRequest(http.MethodGet, webLogoutPath, nil)
	assert.NoError(t, err)
	r.Header.Set("Cookie", fmt.Sprintf("%v=%v", oidcCookieKey, tokenCookie))
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusFound, rr.Code)
	assert.Equal(t, webAdminLoginPath, rr.Header().Get("Location"))
	require.Len(t, oidcMgr.tokens, 0)
	// now login and logout a user
	username := "test_oidc_implicit_user"
	user := dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username: username,
			Password: "pwd",
			HomeDir:  filepath.Join(os.TempDir(), username),
			Status:   1,
			Permissions: map[string][]string{
				"/": {dataprovider.PermAny},
			},
		},
		Filters: dataprovider.UserFilters{
			BaseUserFilters: sdk.BaseUserFilters{
				WebClient: []string{sdk.WebClientSharesDisabled},
			},
		},
	}
	err = dataprovider.AddUser(&user, "", "", "")
	assert.NoError(t, err)

	authReq = newTestOIDCPendingAuth(tokenAudienceWebClient)
	idToken = &oidc.IDToken{
		Nonce:  authReq.Nonce,
		Expiry: time.Now().Add(5 * time.Minute),
	}
	setIDTokenClaims(idToken, []byte(`{"preferred_username":"test_oidc_implicit_user"}`))
	server.binding.OIDC.verifier = &mockOIDCVerifier{
		err:   nil,
		token: idToken,
	}
	rr = httptest.NewRecorder()
	r, err = newOIDCRedirectRequest(authReq)
	assert.NoError(t, err)
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusFound, rr.Code)
	assert.Equal(t, webClientFilesPath, rr.Header().Get("Location"))
	require.Len(t, oidcMgr.tokens, 1)
	for k := range oidcMgr.tokens {
		tokenCookie = k
	}

	rr = httptest.NewRecorder()
	r, err = http.NewRequest(http.MethodGet, webClientLogoutPath, nil)
	assert.NoError(t, err)
	r.Header.Set("Cookie", fmt.Sprintf("%v=%v", oidcCookieKey, tokenCookie))
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusFound, rr.Code)
	assert.Equal(t, webClientLoginPath, rr.Header().Get("Location"))
	require.Len(t, oidcMgr.tokens, 0)

	err = os.RemoveAll(user.GetHomeDir())
	assert.NoError(t, err)
	err = dataprovider.DeleteUser(username, "", "", "")
	assert.NoError(t, err)
}

func TestOIDCRedirectWithoutWebClient(t *testing.T) {
	server := getTestOIDCServer()
	server.enableWebClient = false
	err := server.binding.OIDC.initialize()
	assert.NoError(t, err)
	err = server.initializeRouter()
	require.NoError(t, err)
	savedClientTemplates := clientTemplates
	clientTemplates = make(map[string]*template.Template)
	defer func() {
		clientTemplates = savedClientTemplates
	}()

	rr := httptest.NewRecorder()
	r, err := http.NewRequest(http.MethodGet, webOIDCRedirectPath+"?state=abc", nil)
	require.NoError(t, err)
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusBadRequest, rr.Code)
	assert.Contains(t, rr.Body.String(), util.I18nInvalidAuth)
}

func TestOIDCRedirectLoginNotEnabled(t *testing.T) {
	oidcMgr, ok := oidcMgr.(*memoryOIDCManager)
	require.True(t, ok)
	testCases := []struct {
		name     string
		audience tokenAudience
		setup    func(s *httpdServer)
	}{
		{
			name:     "WebAdmin disabled",
			audience: tokenAudienceWebAdmin,
			setup: func(s *httpdServer) {
				s.enableWebAdmin = false
				s.binding.EnableWebAdmin = false
			},
		},
		{
			name:     "WebAdmin OIDC login disabled",
			audience: tokenAudienceWebAdmin,
			setup: func(s *httpdServer) {
				s.binding.DisabledLoginMethods = 1
			},
		},
		{
			name:     "no roles",
			audience: tokenAudienceWebAdmin,
			setup: func(s *httpdServer) {
				s.binding.OIDC.ImplicitRoles = false
				s.binding.OIDC.RoleField = ""
			},
		},
		{
			name:     "WebClient disabled",
			audience: tokenAudienceWebClient,
			setup: func(s *httpdServer) {
				s.enableWebClient = false
				s.binding.EnableWebClient = false
			},
		},
		{
			name:     "WebClient OIDC login disabled",
			audience: tokenAudienceWebClient,
			setup: func(s *httpdServer) {
				s.binding.DisabledLoginMethods = 2
			},
		},
		{
			name:     "unexpected audience",
			audience: tokenAudienceAPI,
			setup:    func(_ *httpdServer) {},
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			server := getTestOIDCServer()
			server.binding.EnableWebAdmin = true
			server.binding.EnableWebClient = true
			server.binding.OIDC.ImplicitRoles = true
			tc.setup(server)
			err := server.binding.OIDC.initialize()
			assert.NoError(t, err)
			err = server.initializeRouter()
			require.NoError(t, err)
			assert.False(t, server.isOIDCLoginEnabled(tc.audience))

			authReq := newTestOIDCPendingAuth(tc.audience)
			token := &oauth2.Token{
				AccessToken: "1234",
				Expiry:      time.Now().Add(5 * time.Minute),
			}
			token = token.WithExtra(map[string]any{
				"id_token": "id_token_val",
			})
			server.binding.OIDC.oauth2Config = &mockOAuth2Config{
				tokenSource: &mockTokenSource{},
				authCodeURL: webOIDCRedirectPath,
				token:       token,
			}
			idToken := &oidc.IDToken{
				Nonce:  authReq.Nonce,
				Expiry: time.Now().Add(5 * time.Minute),
			}
			setIDTokenClaims(idToken, []byte(`{"preferred_username":"admin","sid":"sid456"}`))
			server.binding.OIDC.verifier = &mockOIDCVerifier{
				err:   nil,
				token: idToken,
			}
			rr := httptest.NewRecorder()
			r, err := newOIDCRedirectRequest(authReq)
			assert.NoError(t, err)
			server.router.ServeHTTP(rr, r)
			assert.Equal(t, http.StatusBadRequest, rr.Code)
			assert.False(t, isOIDCStateCookieRemoved(rr))
			assert.Len(t, oidcMgr.tokens, 0)
		})
	}
}

func TestOIDCPendingAuthCookie(t *testing.T) {
	server := getTestOIDCServer()
	err := server.binding.OIDC.initialize()
	assert.NoError(t, err)
	err = server.initializeRouter()
	require.NoError(t, err)

	authReq := newTestOIDCPendingAuth(tokenAudienceWebAdmin)
	r, err := newOIDCRedirectRequest(authReq)
	require.NoError(t, err)
	stored, err := getOIDCPendingAuth(r, authReq.State)
	assert.NoError(t, err)
	assert.Equal(t, authReq, stored)
	_, err = getOIDCPendingAuth(r, authReq.State+"a")
	assert.ErrorContains(t, err, "does not match")
	_, err = getOIDCPendingAuth(r, "")
	assert.ErrorContains(t, err, "does not match")

	authReq.IssuedAt = util.GetTimeAsMsSinceEpoch(time.Now().Add(-900 * time.Second))
	r, err = newOIDCRedirectRequest(authReq)
	require.NoError(t, err)
	_, err = getOIDCPendingAuth(r, authReq.State)
	assert.ErrorContains(t, err, "too old")

	r, err = http.NewRequest(http.MethodGet, webOIDCRedirectPath+"?state="+authReq.State, nil)
	require.NoError(t, err)
	_, err = getOIDCPendingAuth(r, authReq.State)
	assert.ErrorContains(t, err, "no auth request")
	r.AddCookie(&http.Cookie{Name: oidcStateCookieKey, Value: "invalid"})
	_, err = getOIDCPendingAuth(r, authReq.State)
	assert.ErrorContains(t, err, "invalid auth request")
	// a valid ciphertext with an unexpected payload
	header := make([]byte, 1+oidcStateSaltSize)
	header[0] = oidcStateVersion
	_, err = io.ReadFull(rand.Reader, header[1:])
	require.NoError(t, err)
	aead, err := newOIDCStateAEAD(oidcStateKey, header[1:])
	require.NoError(t, err)
	value := base64.RawURLEncoding.EncodeToString(append(header, aead.Seal(nil, nil, []byte("not json"), header)...))
	_, err = decodeOIDCPendingAuth(value, oidcStateKey)
	assert.Error(t, err)
	r, err = http.NewRequest(http.MethodGet, webOIDCRedirectPath+"?state="+authReq.State, nil)
	require.NoError(t, err)
	r.AddCookie(&http.Cookie{Name: oidcStateCookieKey, Value: value})
	_, err = getOIDCPendingAuth(r, authReq.State)
	assert.ErrorContains(t, err, "invalid auth request")
	// the same request is encrypted with a different salt each time
	authReq = newTestOIDCPendingAuth(tokenAudienceWebAdmin)
	value1, err := encodeOIDCPendingAuth(authReq, oidcStateKey)
	require.NoError(t, err)
	value2, err := encodeOIDCPendingAuth(authReq, oidcStateKey)
	require.NoError(t, err)
	assert.NotEqual(t, value1, value2)
	data1, err := base64.RawURLEncoding.DecodeString(value1)
	require.NoError(t, err)
	data2, err := base64.RawURLEncoding.DecodeString(value2)
	require.NoError(t, err)
	assert.NotEqual(t, data1[1:1+oidcStateSaltSize], data2[1:1+oidcStateSaltSize])
	for _, v := range []string{value1, value2} {
		decoded, err := decodeOIDCPendingAuth(v, oidcStateKey)
		assert.NoError(t, err)
		assert.Equal(t, authReq, decoded)
	}
	// the salt and the version are authenticated
	tampered := slices.Clone(data1)
	tampered[1] ^= 0x01
	_, err = decodeOIDCPendingAuth(base64.RawURLEncoding.EncodeToString(tampered), oidcStateKey)
	assert.Error(t, err)
	tampered = slices.Clone(data1)
	tampered[0] = oidcStateVersion + 1
	_, err = decodeOIDCPendingAuth(base64.RawURLEncoding.EncodeToString(tampered), oidcStateKey)
	assert.ErrorContains(t, err, "unsupported state format")
	// truncated values
	for _, size := range []int{0, 1, oidcStateSaltSize, 1 + oidcStateSaltSize, 1 + oidcStateSaltSize + 27} {
		_, err = decodeOIDCPendingAuth(base64.RawURLEncoding.EncodeToString(data1[:size]), oidcStateKey)
		assert.Error(t, err, "size %d", size)
	}
	// a non canonical encoding of the same bytes is refused: the unused low bits
	// of the last character are set
	if len(data1)%3 != 0 {
		last := strings.IndexByte(base64URLAlphabet, value1[len(value1)-1])
		require.GreaterOrEqual(t, last, 0)
		nonCanonical := value1[:len(value1)-1] + string(base64URLAlphabet[last|1])
		decodedBytes, err := base64.RawURLEncoding.DecodeString(nonCanonical)
		require.NoError(t, err)
		require.Equal(t, data1, decodedBytes)
		_, err = decodeOIDCPendingAuth(nonCanonical, oidcStateKey)
		assert.Error(t, err)
	}
	// an uninitialized key
	_, err = decodeOIDCPendingAuth(value1, nil)
	assert.ErrorContains(t, err, "invalid state key")

	// the key is derived deterministically, so the nodes of a cluster sharing the
	// signing passphrase accept the state cookies of each other
	signingKey := util.GenerateRandomBytes(32)
	key1, err := deriveOIDCStateKey(signingKey)
	require.NoError(t, err)
	key2, err := deriveOIDCStateKey(signingKey)
	require.NoError(t, err)
	assert.Equal(t, key1, key2)
	assert.Len(t, key1, 32)
	assert.NotEqual(t, signingKey, key1)
	key3, err := deriveOIDCStateKey(util.GenerateRandomBytes(32))
	require.NoError(t, err)
	assert.NotEqual(t, key1, key3)

	// the state cookie cannot be encrypted with an invalid key: the login cannot start
	oldKey := oidcStateKey
	t.Cleanup(func() {
		oidcStateKey = oldKey
	})
	oidcStateKey = []byte("short key")
	for _, loginPath := range []string{webAdminOIDCLoginPath, webClientOIDCLoginPath} {
		rr := httptest.NewRecorder()
		r, err = http.NewRequest(http.MethodGet, loginPath, nil)
		require.NoError(t, err)
		server.router.ServeHTTP(rr, r)
		assert.Equal(t, http.StatusInternalServerError, rr.Code)
		assert.Nil(t, getOIDCStateCookie(rr))
	}
}

func TestMemoryOIDCManager(t *testing.T) {
	oidcMgr, ok := oidcMgr.(*memoryOIDCManager)
	require.True(t, ok)
	oidcMgr.cleanup()

	token := oidcToken{
		AccessToken: xid.New().String(),
		Nonce:       xid.New().String(),
		SessionID:   xid.New().String(),
		Cookie:      util.GenerateOpaqueString(),
		Username:    xid.New().String(),
		Role:        "admin",
		Permissions: []string{dataprovider.PermAdminAny},
	}
	require.Len(t, oidcMgr.tokens, 0)
	oidcMgr.addToken(token)
	require.Len(t, oidcMgr.tokens, 1)
	_, err := oidcMgr.getToken(xid.New().String())
	assert.Error(t, err)
	storedToken, err := oidcMgr.getToken(token.Cookie)
	assert.NoError(t, err)
	token.UsedAt = 0 // ensure we don't modify the stored token
	assert.Greater(t, storedToken.UsedAt, int64(0))
	token.UsedAt = storedToken.UsedAt
	assert.Equal(t, token, storedToken)
	// the usage will not be updated, it is recent
	oidcMgr.updateTokenUsage(storedToken)
	storedToken, err = oidcMgr.getToken(token.Cookie)
	assert.NoError(t, err)
	assert.Equal(t, token, storedToken)
	usedAt := util.GetTimeAsMsSinceEpoch(time.Now().Add(-5 * time.Minute))
	storedToken.UsedAt = usedAt
	oidcMgr.tokens[token.Cookie] = storedToken
	storedToken, err = oidcMgr.getToken(token.Cookie)
	assert.NoError(t, err)
	assert.Equal(t, usedAt, storedToken.UsedAt)
	token.UsedAt = storedToken.UsedAt
	assert.Equal(t, token, storedToken)
	oidcMgr.updateTokenUsage(storedToken)
	storedToken, err = oidcMgr.getToken(token.Cookie)
	assert.NoError(t, err)
	assert.Greater(t, storedToken.UsedAt, usedAt)
	token.UsedAt = storedToken.UsedAt
	assert.Equal(t, token, storedToken)
	storedToken.UsedAt = util.GetTimeAsMsSinceEpoch(time.Now()) - tokenDeleteInterval - 1
	oidcMgr.tokens[token.Cookie] = storedToken
	storedToken, err = oidcMgr.getToken(token.Cookie)
	if assert.Error(t, err) {
		assert.Contains(t, err.Error(), "token is too old")
	}
	oidcMgr.removeToken(xid.New().String())
	require.Len(t, oidcMgr.tokens, 1)
	oidcMgr.removeToken(token.Cookie)
	require.Len(t, oidcMgr.tokens, 0)
	oidcMgr.addToken(token)
	usedAt = util.GetTimeAsMsSinceEpoch(time.Now().Add(-6 * time.Hour))
	token.UsedAt = usedAt
	oidcMgr.tokens[token.Cookie] = token
	newToken := oidcToken{
		Cookie: util.GenerateOpaqueString(),
	}
	oidcMgr.addToken(newToken)
	oidcMgr.cleanup()
	require.Len(t, oidcMgr.tokens, 1)
	_, err = oidcMgr.getToken(token.Cookie)
	assert.Error(t, err)
	_, err = oidcMgr.getToken(newToken.Cookie)
	assert.NoError(t, err)
	oidcMgr.removeToken(newToken.Cookie)
	require.Len(t, oidcMgr.tokens, 0)
}

func TestOIDCEvMgrIntegration(t *testing.T) {
	providerConf := dataprovider.GetProviderConfig()
	err := dataprovider.Close()
	assert.NoError(t, err)
	newProviderConf := providerConf
	newProviderConf.NamingRules = 5
	err = dataprovider.Initialize(newProviderConf, configDir, true)
	assert.NoError(t, err)
	// add a special chars to check json replacer
	username := `test_'oidc_eventmanager`
	u := map[string]any{
		"username": "{{.Name}}",
		"status":   1,
		"home_dir": filepath.Join(os.TempDir(), "{{.IDPFieldcustom1.sub}}"),
		"permissions": map[string][]string{
			"/": {dataprovider.PermAny},
		},
		"description": "{{.IDPFieldcustom2}}",
	}
	userTmpl, err := json.Marshal(u)
	require.NoError(t, err)
	a := map[string]any{
		"username":    "{{.Name}}",
		"status":      1,
		"permissions": []string{dataprovider.PermAdminAny},
	}
	adminTmpl, err := json.Marshal(a)
	require.NoError(t, err)

	action := &dataprovider.BaseEventAction{
		Name: "a",
		Type: dataprovider.ActionTypeIDPAccountCheck,
		Options: dataprovider.BaseEventActionOptions{
			IDPConfig: dataprovider.EventActionIDPAccountCheck{
				Mode:          0,
				TemplateUser:  string(userTmpl),
				TemplateAdmin: string(adminTmpl),
			},
		},
	}
	err = dataprovider.AddEventAction(action, "", "", "")
	assert.NoError(t, err)
	rule := &dataprovider.EventRule{
		Name:    "r",
		Status:  1,
		Trigger: dataprovider.EventTriggerIDPLogin,
		Conditions: dataprovider.EventConditions{
			IDPLoginEvent: 0,
		},
		Actions: []dataprovider.EventAction{
			{
				BaseEventAction: dataprovider.BaseEventAction{
					Name: action.Name,
				},
				Options: dataprovider.EventActionOptions{
					ExecuteSync: true,
				},
			},
		},
	}
	err = dataprovider.AddEventRule(rule, "", "", "")
	assert.NoError(t, err)

	oidcMgr, ok := oidcMgr.(*memoryOIDCManager)
	require.True(t, ok)
	server := getTestOIDCServer()
	server.binding.OIDC.ImplicitRoles = true
	server.binding.OIDC.CustomFields = []string{"custom1.sub", "custom2"}
	err = server.binding.OIDC.initialize()
	assert.NoError(t, err)
	err = server.initializeRouter()
	require.NoError(t, err)
	// login a user with OIDC
	_, err = dataprovider.UserExists(username, "")
	assert.ErrorIs(t, err, util.ErrNotFound)
	authReq := newTestOIDCPendingAuth(tokenAudienceWebClient)
	token := &oauth2.Token{
		AccessToken: "1234",
		Expiry:      time.Now().Add(5 * time.Minute),
	}
	token = token.WithExtra(map[string]any{
		"id_token": "id_token_val",
	})
	server.binding.OIDC.oauth2Config = &mockOAuth2Config{
		tokenSource: &mockTokenSource{},
		authCodeURL: webOIDCRedirectPath,
		token:       token,
	}
	idToken := &oidc.IDToken{
		Nonce:  authReq.Nonce,
		Expiry: time.Now().Add(5 * time.Minute),
	}
	setIDTokenClaims(idToken, []byte(`{"preferred_username":"`+util.JSONEscape(username)+`","custom1":{"sub":"val1"},"custom2":"desc"}`))
	server.binding.OIDC.verifier = &mockOIDCVerifier{
		err:   nil,
		token: idToken,
	}
	rr := httptest.NewRecorder()
	r, err := newOIDCRedirectRequest(authReq)
	assert.NoError(t, err)
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusFound, rr.Code)
	assert.Equal(t, webClientFilesPath, rr.Header().Get("Location"))
	user, err := dataprovider.UserExists(username, "")
	assert.NoError(t, err)
	assert.Equal(t, filepath.Join(os.TempDir(), "val1"), user.GetHomeDir())
	assert.Equal(t, "desc", user.Description)

	err = dataprovider.DeleteUser(username, "", "", "")
	assert.NoError(t, err)
	err = os.RemoveAll(user.GetHomeDir())
	assert.NoError(t, err)
	// login an admin with OIDC
	_, err = dataprovider.AdminExists(username)
	assert.ErrorIs(t, err, util.ErrNotFound)
	authReq = newTestOIDCPendingAuth(tokenAudienceWebAdmin)
	idToken = &oidc.IDToken{
		Nonce:  authReq.Nonce,
		Expiry: time.Now().Add(5 * time.Minute),
	}
	setIDTokenClaims(idToken, []byte(`{"preferred_username":"`+util.JSONEscape(username)+`"}`))
	server.binding.OIDC.verifier = &mockOIDCVerifier{
		err:   nil,
		token: idToken,
	}
	rr = httptest.NewRecorder()
	r, err = newOIDCRedirectRequest(authReq)
	assert.NoError(t, err)
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusFound, rr.Code)
	assert.Equal(t, webUsersPath, rr.Header().Get("Location"))

	_, err = dataprovider.AdminExists(username)
	assert.NoError(t, err)
	err = dataprovider.DeleteAdmin(username, "", "", "")
	assert.NoError(t, err)
	// set invalid templates and try again
	action.Options.IDPConfig.TemplateUser = `{}`
	action.Options.IDPConfig.TemplateAdmin = `{}`
	err = dataprovider.UpdateEventAction(action, "", "", "")
	assert.NoError(t, err)

	for _, audience := range []string{tokenAudienceWebAdmin, tokenAudienceWebClient} {
		authReq = newTestOIDCPendingAuth(audience)
		idToken = &oidc.IDToken{
			Nonce:  authReq.Nonce,
			Expiry: time.Now().Add(5 * time.Minute),
		}
		setIDTokenClaims(idToken, []byte(`{"preferred_username":"`+util.JSONEscape(username)+`"}`))
		server.binding.OIDC.verifier = &mockOIDCVerifier{
			err:   nil,
			token: idToken,
		}
		rr = httptest.NewRecorder()
		r, err = newOIDCRedirectRequest(authReq)
		assert.NoError(t, err)
		server.router.ServeHTTP(rr, r)
		assert.Equal(t, http.StatusFound, rr.Code)
	}
	for k := range oidcMgr.tokens {
		oidcMgr.removeToken(k)
	}

	err = dataprovider.DeleteEventRule(rule.Name, "", "", "")
	assert.NoError(t, err)
	err = dataprovider.DeleteEventAction(action.Name, "", "", "")
	assert.NoError(t, err)

	err = dataprovider.Close()
	assert.NoError(t, err)
	err = dataprovider.Initialize(providerConf, configDir, true)
	assert.NoError(t, err)
}

func TestOIDCPreLoginHook(t *testing.T) {
	if runtime.GOOS == osWindows {
		t.Skip("this test is not available on Windows")
	}
	oidcMgr, ok := oidcMgr.(*memoryOIDCManager)
	require.True(t, ok)
	username := "test_oidc_user_prelogin"
	u := dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username: username,
			HomeDir:  filepath.Join(os.TempDir(), username),
			Status:   1,
			Permissions: map[string][]string{
				"/": {dataprovider.PermAny},
			},
		},
	}
	preLoginPath := filepath.Join(os.TempDir(), "prelogin.sh")
	providerConf := dataprovider.GetProviderConfig()
	err := dataprovider.Close()
	assert.NoError(t, err)
	err = os.WriteFile(preLoginPath, getPreLoginScriptContent(u, false), os.ModePerm)
	assert.NoError(t, err)
	newProviderConf := providerConf
	newProviderConf.PreLoginHook = preLoginPath
	err = dataprovider.Initialize(newProviderConf, configDir, true)
	assert.NoError(t, err)
	server := getTestOIDCServer()
	server.binding.OIDC.CustomFields = []string{"field1", "field2"}
	err = server.binding.OIDC.initialize()
	assert.NoError(t, err)
	err = server.initializeRouter()
	require.NoError(t, err)

	_, err = dataprovider.UserExists(username, "")
	assert.ErrorIs(t, err, util.ErrNotFound)
	// now login with OIDC
	authReq := newTestOIDCPendingAuth(tokenAudienceWebClient)
	token := &oauth2.Token{
		AccessToken: "1234",
		Expiry:      time.Now().Add(5 * time.Minute),
	}
	token = token.WithExtra(map[string]any{
		"id_token": "id_token_val",
	})
	server.binding.OIDC.oauth2Config = &mockOAuth2Config{
		tokenSource: &mockTokenSource{},
		authCodeURL: webOIDCRedirectPath,
		token:       token,
	}
	idToken := &oidc.IDToken{
		Nonce:  authReq.Nonce,
		Expiry: time.Now().Add(5 * time.Minute),
	}
	setIDTokenClaims(idToken, []byte(`{"preferred_username":"`+username+`"}`))
	server.binding.OIDC.verifier = &mockOIDCVerifier{
		err:   nil,
		token: idToken,
	}
	rr := httptest.NewRecorder()
	r, err := newOIDCRedirectRequest(authReq)
	assert.NoError(t, err)
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusFound, rr.Code)
	assert.Equal(t, webClientFilesPath, rr.Header().Get("Location"))
	_, err = dataprovider.UserExists(username, "")
	assert.NoError(t, err)

	err = dataprovider.DeleteUser(username, "", "", "")
	assert.NoError(t, err)
	err = os.RemoveAll(u.HomeDir)
	assert.NoError(t, err)

	err = os.WriteFile(preLoginPath, getPreLoginScriptContent(u, true), os.ModePerm)
	assert.NoError(t, err)

	authReq = newTestOIDCPendingAuth(tokenAudienceWebClient)
	idToken = &oidc.IDToken{
		Nonce:  authReq.Nonce,
		Expiry: time.Now().Add(5 * time.Minute),
	}
	setIDTokenClaims(idToken, []byte(`{"preferred_username":"`+username+`","field1":"value1","field2":"value2","field3":"value3"}`))
	server.binding.OIDC.verifier = &mockOIDCVerifier{
		err:   nil,
		token: idToken,
	}
	rr = httptest.NewRecorder()
	r, err = newOIDCRedirectRequest(authReq)
	assert.NoError(t, err)
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusFound, rr.Code)
	assert.Equal(t, webClientLoginPath, rr.Header().Get("Location"))
	_, err = dataprovider.UserExists(username, "")
	assert.ErrorIs(t, err, util.ErrNotFound)
	if assert.Len(t, oidcMgr.tokens, 1) {
		for k := range oidcMgr.tokens {
			oidcMgr.removeToken(k)
		}
	}
	require.Len(t, oidcMgr.tokens, 0)

	err = dataprovider.Close()
	assert.NoError(t, err)
	err = dataprovider.Initialize(providerConf, configDir, true)
	assert.NoError(t, err)
	err = os.Remove(preLoginPath)
	assert.NoError(t, err)
}

func TestOIDCIsAdmin(t *testing.T) {
	type test struct {
		input any
		want  bool
	}

	emptySlice := make([]any, 0)

	tests := []test{
		{input: "admin", want: true},
		{input: append(emptySlice, "admin"), want: true},
		{input: append(emptySlice, "user", "admin"), want: true},
		{input: "user", want: false},
		{input: emptySlice, want: false},
		{input: append(emptySlice, 1), want: false},
		{input: 1, want: false},
		{input: nil, want: false},
		{input: map[string]string{"admin": "admin"}, want: false},
	}
	for _, tc := range tests {
		token := oidcToken{
			Role: tc.input,
		}
		assert.Equal(t, tc.want, token.isAdmin(), "%v should return %t", tc.input, tc.want)
	}
}

func TestParseAdminRole(t *testing.T) {
	claims := make(map[string]any)
	rawClaims := []byte(`{
		"sub": "35666371",
		"email": "example@example.com",
		"preferred_username": "Sally",
		"name": "Sally Tyler",
		"updated_at": "2018-04-13T22:08:45Z",
		"given_name": "Sally",
		"family_name": "Tyler",
		"params": {
		  "sftpgo_role": "admin",
		  "subparams": {
			"sftpgo_role": "admin",
			"inner": {
				"sftpgo_role": ["user","admin"]
			}
		  }
		},
		"at_hash": "lPLhxI2wjEndc-WfyroDZA",
		"rt_hash": "mCmxPtA04N-55AxlEUbq-A",
		"aud": "78d1d040-20c9-0136-5146-067351775fae92920",
		"exp": 1523664997,
		"iat": 1523657797
	  }`)
	err := json.Unmarshal(rawClaims, &claims)
	assert.NoError(t, err)

	type test struct {
		input string
		want  bool
		val   any
	}

	tests := []test{
		{input: "", want: false},
		{input: "sftpgo_role", want: false},
		{input: "params.sftpgo_role", want: true, val: "admin"},
		{input: "params.subparams.sftpgo_role", want: true, val: "admin"},
		{input: "params.subparams.inner.sftpgo_role", want: true, val: []any{"user", "admin"}},
		{input: "email", want: false},
		{input: "missing", want: false},
		{input: "params.email", want: false},
		{input: "missing.sftpgo_role", want: false},
		{input: "params", want: false},
		{input: "params.subparams.inner.sftpgo_role.missing", want: false},
	}

	for _, tc := range tests {
		token := oidcToken{}
		token.getRoleFromField(claims, tc.input)
		assert.Equal(t, tc.want, token.isAdmin(), "%q should return %t", tc.input, tc.want)
		if tc.want {
			assert.Equal(t, tc.val, token.Role)
		}
	}
}

func TestOIDCWithLoginFormsDisabled(t *testing.T) {
	oidcMgr, ok := oidcMgr.(*memoryOIDCManager)
	require.True(t, ok)

	server := getTestOIDCServer()
	server.binding.OIDC.ImplicitRoles = true
	server.binding.DisabledLoginMethods = 12
	server.binding.EnableWebAdmin = true
	server.binding.EnableWebClient = true
	err := server.binding.OIDC.initialize()
	assert.NoError(t, err)
	err = server.initializeRouter()
	require.NoError(t, err)
	// login with an admin user
	authReq := newTestOIDCPendingAuth(tokenAudienceWebAdmin)
	token := &oauth2.Token{
		AccessToken: "1234",
		Expiry:      time.Now().Add(5 * time.Minute),
	}
	token = token.WithExtra(map[string]any{
		"id_token": "id_token_val",
	})
	server.binding.OIDC.oauth2Config = &mockOAuth2Config{
		tokenSource: &mockTokenSource{},
		authCodeURL: webOIDCRedirectPath,
		token:       token,
	}
	idToken := &oidc.IDToken{
		Nonce:  authReq.Nonce,
		Expiry: time.Now().Add(5 * time.Minute),
	}
	setIDTokenClaims(idToken, []byte(`{"preferred_username":"admin","sid":"sid456"}`))
	server.binding.OIDC.verifier = &mockOIDCVerifier{
		err:   nil,
		token: idToken,
	}
	rr := httptest.NewRecorder()
	r, err := newOIDCRedirectRequest(authReq)
	assert.NoError(t, err)
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusFound, rr.Code)
	assert.Equal(t, webUsersPath, rr.Header().Get("Location"))
	var tokenCookie string
	for k := range oidcMgr.tokens {
		tokenCookie = k
	}
	rr = httptest.NewRecorder()
	r, err = http.NewRequest(http.MethodGet, webAdminPath, nil)
	assert.NoError(t, err)
	r.Header.Set("Cookie", fmt.Sprintf("%v=%v", oidcCookieKey, tokenCookie))
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusOK, rr.Code)
	csrfToken, err := getCSRFTokenFromBody(rr.Body)
	require.NoError(t, err)
	csrfClaims, err := jwt.VerifyToken(server.csrfTokenAuth, csrfToken)
	require.NoError(t, err)
	assert.NotEmpty(t, csrfClaims.Ref)
	assert.NotEqual(t, tokenCookie, csrfClaims.Ref)
	assert.Equal(t, getOIDCTokenID(tokenCookie), csrfClaims.Ref)
	// we should be able to create admins without setting a password
	adminUsername := "testAdmin"
	form := make(url.Values)
	form.Set(csrfFormToken, csrfToken)
	form.Set("username", adminUsername)
	form.Set("password", "")
	form.Set("status", "1")
	form.Set("permissions", "*")
	rr = httptest.NewRecorder()
	r, err = http.NewRequest(http.MethodPost, webAdminPath, bytes.NewBuffer([]byte(form.Encode())))
	assert.NoError(t, err)
	r.Header.Set("Cookie", fmt.Sprintf("%v=%v", oidcCookieKey, tokenCookie))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusSeeOther, rr.Code)
	_, err = dataprovider.AdminExists(adminUsername)
	assert.NoError(t, err)
	err = dataprovider.DeleteAdmin(adminUsername, "", "", "")
	assert.NoError(t, err)
	// login and password related routes are disabled
	rr = httptest.NewRecorder()
	r, err = http.NewRequest(http.MethodPost, webAdminLoginPath, nil)
	assert.NoError(t, err)
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusMethodNotAllowed, rr.Code)
	rr = httptest.NewRecorder()
	r, err = http.NewRequest(http.MethodPost, webAdminTwoFactorPath, nil)
	assert.NoError(t, err)
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusNotFound, rr.Code)
	rr = httptest.NewRecorder()
	r, err = http.NewRequest(http.MethodPost, webClientLoginPath, nil)
	assert.NoError(t, err)
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusMethodNotAllowed, rr.Code)
	rr = httptest.NewRecorder()
	r, err = http.NewRequest(http.MethodPost, webClientForgotPwdPath, nil)
	assert.NoError(t, err)
	server.router.ServeHTTP(rr, r)
	assert.Equal(t, http.StatusNotFound, rr.Code)
}

func TestDbOIDCManager(t *testing.T) {
	if !isSharedProviderSupported() {
		t.Skip("this test it is not available with this provider")
	}
	mgr := newOIDCManager(1)
	token := oidcToken{
		Cookie:       util.GenerateOpaqueString(),
		AccessToken:  xid.New().String(),
		TokenType:    "Bearer",
		RefreshToken: xid.New().String(),
		ExpiresAt:    util.GetTimeAsMsSinceEpoch(time.Now().Add(-2 * time.Minute)),
		SessionID:    xid.New().String(),
		IDToken:      xid.New().String(),
		Nonce:        xid.New().String(),
		Username:     xid.New().String(),
		Permissions:  []string{dataprovider.PermAdminAny},
		Role:         "admin",
	}
	mgr.addToken(token)
	tokenGet, err := mgr.getToken(token.Cookie)
	assert.NoError(t, err)
	assert.Greater(t, tokenGet.UsedAt, int64(0))
	token.UsedAt = tokenGet.UsedAt
	assert.Equal(t, token, tokenGet)
	time.Sleep(100 * time.Millisecond)
	mgr.updateTokenUsage(token)
	// no change
	tokenGet, err = mgr.getToken(token.Cookie)
	assert.NoError(t, err)
	assert.Equal(t, token.UsedAt, tokenGet.UsedAt)
	tokenGet.UsedAt = util.GetTimeAsMsSinceEpoch(time.Now().Add(-24 * time.Hour))
	tokenGet.RefreshToken = xid.New().String()
	mgr.updateTokenUsage(tokenGet)
	tokenGet, err = mgr.getToken(token.Cookie)
	assert.NoError(t, err)
	assert.NotEmpty(t, tokenGet.RefreshToken)
	assert.NotEqual(t, token.RefreshToken, tokenGet.RefreshToken)
	assert.Greater(t, tokenGet.UsedAt, token.UsedAt)
	mgr.removeToken(token.Cookie)
	tokenGet, err = mgr.getToken(token.Cookie)
	if assert.Error(t, err) {
		assert.Contains(t, err.Error(), "unable to get the token for the specified session")
	}
	// add an expired token
	token.UsedAt = util.GetTimeAsMsSinceEpoch(time.Now().Add(-24 * time.Hour))
	session := dataprovider.Session{
		Key:       token.Cookie,
		Data:      token,
		Type:      dataprovider.SessionTypeOIDCToken,
		Timestamp: token.UsedAt + tokenDeleteInterval,
	}
	err = dataprovider.AddSharedSession(session)
	assert.NoError(t, err)
	_, err = mgr.getToken(token.Cookie)
	if assert.Error(t, err) {
		assert.Contains(t, err.Error(), "token is too old")
	}
	mgr.cleanup()
	_, err = mgr.getToken(token.Cookie)
	if assert.Error(t, err) {
		assert.Contains(t, err.Error(), "unable to get the token for the specified session")
	}
	// adding a session without a key should fail
	session.Key = ""
	err = dataprovider.AddSharedSession(session)
	if assert.Error(t, err) {
		assert.Contains(t, err.Error(), "unable to save a session with an empty key")
	}
	session.Key = xid.New().String()
	session.Type = 1000
	err = dataprovider.AddSharedSession(session)
	if assert.Error(t, err) {
		assert.Contains(t, err.Error(), "invalid session type")
	}

	dbMgr, ok := mgr.(*dbOIDCManager)
	if assert.True(t, ok) {
		_, err = dbMgr.decodeTokenData(true)
		assert.Error(t, err)
	}
}

func getTestOIDCServer() *httpdServer {
	return &httpdServer{
		binding: Binding{
			OIDC: OIDC{
				ClientID:        "sftpgo-client",
				ClientSecret:    "jRsmE0SWnuZjP7djBqNq0mrf8QN77j2c",
				ConfigURL:       fmt.Sprintf("http://%v/auth/realms/sftpgo", oidcMockAddr),
				RedirectBaseURL: "http://127.0.0.1:8081/",
				UsernameField:   "preferred_username",
				RoleField:       "sftpgo_role",
				ImplicitRoles:   false,
				Scopes:          []string{oidc.ScopeOpenID, "profile", "email"},
				CustomFields:    nil,
				Debug:           true,
			},
		},
		enableWebAdmin:  true,
		enableWebClient: true,
	}
}

func getPreLoginScriptContent(user dataprovider.User, nonJSONResponse bool) []byte {
	content := []byte("#!/bin/sh\n\n")
	if nonJSONResponse {
		content = append(content, []byte("echo 'text response'\n")...)
		return content
	}
	if len(user.Username) > 0 {
		u, _ := json.Marshal(user)
		content = append(content, fmt.Appendf(nil, "echo '%v'\n", string(u))...)
	}
	return content
}

func TestOIDCTokenExpiration(t *testing.T) {
	expiry := time.Now().Add(10 * time.Minute)
	assert.Equal(t, util.GetTimeAsMsSinceEpoch(expiry), getOIDCTokenExpiration(expiry))
	// a token without expiration gets the cookie lifetime
	expiresAt := getOIDCTokenExpiration(time.Time{})
	assert.InDelta(t, util.GetTimeAsMsSinceEpoch(time.Now().Add(cookieTokenDuration)), expiresAt, 1000)
	token := oidcToken{ExpiresAt: expiresAt}
	assert.False(t, token.isExpired())
	token.ExpiresAt = util.GetTimeAsMsSinceEpoch(time.Now().Add(-1 * time.Second))
	assert.True(t, token.isExpired())
}

func TestOIDCTokenIP(t *testing.T) {
	oidcMgr, ok := oidcMgr.(*memoryOIDCManager)
	require.True(t, ok)
	server := getTestOIDCServer()
	err := server.binding.OIDC.initialize()
	assert.NoError(t, err)
	err = server.initializeRouter()
	require.NoError(t, err)

	validate := func(token oidcToken, remoteAddr string) (*httptest.ResponseRecorder, error) {
		oidcMgr.addToken(token)
		rr := httptest.NewRecorder()
		r, err := http.NewRequest(http.MethodGet, webClientFilesPath, nil)
		require.NoError(t, err)
		r.RemoteAddr = remoteAddr
		r.Header.Set("Cookie", fmt.Sprintf("%v=%v", oidcCookieKey, token.Cookie))
		_, err = server.validateOIDCToken(rr, r, true)
		return rr, err
	}

	token := oidcToken{
		Cookie:      util.GenerateOpaqueString(),
		AccessToken: xid.New().String(),
		ExpiresAt:   util.GetTimeAsMsSinceEpoch(time.Now().Add(10 * time.Minute)),
		Username:    "test_oidc_admin_ip",
		Role:        adminRoleFieldValue,
		IP:          "127.0.0.1",
	}
	_, err = validate(token, "127.0.0.1:1234")
	assert.NoError(t, err)
	// the token must be used from the IP address it was issued for
	rr, err := validate(token, "127.0.0.2:1234")
	assert.ErrorIs(t, err, errInvalidToken)
	assert.Equal(t, http.StatusFound, rr.Code)
	_, err = oidcMgr.getToken(token.Cookie)
	assert.NoError(t, err)
	// tokens issued without an IP address are not accepted
	token.IP = ""
	_, err = validate(token, "127.0.0.2:1234")
	assert.ErrorIs(t, err, errInvalidToken)
	// the IP check can be disabled
	token.IP = "127.0.0.1"
	tokenValidationMode = tokenValidationModeNoIPMatch
	defer func() {
		tokenValidationMode = tokenValidationModeDefault
	}()
	_, err = validate(token, "127.0.0.2:1234")
	assert.NoError(t, err)
	oidcMgr.removeToken(token.Cookie)
}

func TestOIDCTokenSignature(t *testing.T) {
	oidcMgr, ok := oidcMgr.(*memoryOIDCManager)
	require.True(t, ok)
	server := getTestOIDCServer()
	err := server.binding.OIDC.initialize()
	assert.NoError(t, err)
	err = server.initializeRouter()
	require.NoError(t, err)

	tokenValidationMode = 2
	defer func() {
		tokenValidationMode = 0
	}()

	validate := func(token oidcToken, isAdmin bool) error {
		oidcMgr.addToken(token)
		rr := httptest.NewRecorder()
		r, err := http.NewRequest(http.MethodGet, webClientFilesPath, nil)
		require.NoError(t, err)
		r.Header.Set("Cookie", fmt.Sprintf("%v=%v", oidcCookieKey, token.Cookie))
		_, err = server.validateOIDCToken(rr, r, isAdmin)
		return err
	}

	admin := dataprovider.Admin{
		Username:    "test_oidc_admin_signature",
		Password:    "p",
		Permissions: []string{dataprovider.PermAdminAny},
		Status:      1,
	}
	err = dataprovider.AddAdmin(&admin, "", "", "")
	require.NoError(t, err)
	admin, err = dataprovider.AdminExists(admin.Username)
	require.NoError(t, err)
	token := oidcToken{
		Cookie:      util.GenerateOpaqueString(),
		AccessToken: xid.New().String(),
		ExpiresAt:   util.GetTimeAsMsSinceEpoch(time.Now().Add(10 * time.Minute)),
		Username:    admin.Username,
		Role:        adminRoleFieldValue,
		Signature:   admin.GetSignature(),
	}
	assert.NoError(t, validate(token, true))
	_, err = oidcMgr.getToken(token.Cookie)
	assert.NoError(t, err)
	// any change to the account ends the session
	time.Sleep(10 * time.Millisecond)
	admin.Description = "updated"
	err = dataprovider.UpdateAdmin(&admin, "", "", "")
	require.NoError(t, err)
	assert.ErrorIs(t, validate(token, true), errInvalidToken)
	_, err = oidcMgr.getToken(token.Cookie)
	assert.Error(t, err)
	// a session without signature ends too
	token.Signature = ""
	assert.ErrorIs(t, validate(token, true), errInvalidToken)
	// without signature validation the session is accepted
	tokenValidationMode = 0
	assert.NoError(t, validate(token, true))
	oidcMgr.removeToken(token.Cookie)
	tokenValidationMode = 2

	err = dataprovider.DeleteAdmin(admin.Username, "", "", "")
	require.NoError(t, err)

	username := "test_oidc_user_signature"
	user := dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username: username,
			Password: "p",
			HomeDir:  filepath.Join(os.TempDir(), username),
			Status:   1,
			Permissions: map[string][]string{
				"/": {dataprovider.PermAny},
			},
		},
	}
	err = dataprovider.AddUser(&user, "", "", "")
	require.NoError(t, err)
	user, err = dataprovider.UserExists(username, "")
	require.NoError(t, err)
	token = oidcToken{
		Cookie:      util.GenerateOpaqueString(),
		AccessToken: xid.New().String(),
		ExpiresAt:   util.GetTimeAsMsSinceEpoch(time.Now().Add(10 * time.Minute)),
		Username:    username,
		Signature:   user.GetSignature(),
	}
	assert.NoError(t, validate(token, false))
	oidcMgr.removeToken(token.Cookie)
	// a deleted account ends the session
	err = dataprovider.DeleteUser(username, "", "", "")
	require.NoError(t, err)
	assert.ErrorIs(t, validate(token, false), errInvalidToken)
	_, err = oidcMgr.getToken(token.Cookie)
	assert.Error(t, err)
}
