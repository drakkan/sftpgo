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
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/rs/xid"
	"golang.org/x/oauth2"

	"github.com/drakkan/sftpgo/v2/internal/common"
	"github.com/drakkan/sftpgo/v2/internal/dataprovider"
	"github.com/drakkan/sftpgo/v2/internal/httpclient"
	"github.com/drakkan/sftpgo/v2/internal/jwt"
	"github.com/drakkan/sftpgo/v2/internal/logger"
	"github.com/drakkan/sftpgo/v2/internal/util"
)

const (
	oidcCookieKey            = "oidc"
	oidcStateCookieKey       = "oidc_state"
	adminRoleFieldValue      = "admin"
	authStateValidity        = 10 * 60 * 1000 // 10 minutes
	maxWebClientNextLength   = 4096
	maxOIDCStateCookieLength = 2048
	oidcStateSaltSize        = 32
	oidcStateVersion         = byte(1)
	emailVerifiedClaim       = "email_verified"
	tokenUpdateInterval      = 3 * 60 * 1000   // 3 minutes
	tokenDeleteInterval      = 2 * 3600 * 1000 // 2 hours
)

var (
	oidcStateKey       []byte
	oidcTokenKey       = &contextKey{"OIDC token key"}
	oidcGeneratedToken = &contextKey{"OIDC generated token"}
)

// OAuth2Config defines an interface for OAuth2 methods, so we can mock them
type OAuth2Config interface {
	AuthCodeURL(state string, opts ...oauth2.AuthCodeOption) string
	Exchange(ctx context.Context, code string, opts ...oauth2.AuthCodeOption) (*oauth2.Token, error)
	TokenSource(ctx context.Context, t *oauth2.Token) oauth2.TokenSource
}

// OIDCTokenVerifier defines an interface for OpenID token verifier, so we can mock them
type OIDCTokenVerifier interface {
	Verify(ctx context.Context, rawIDToken string) (*oidc.IDToken, error)
}

// OIDC defines the OpenID Connect configuration
type OIDC struct {
	// ClientID is the application's ID
	ClientID string `json:"client_id" mapstructure:"client_id"`
	// ClientSecret is the application's secret
	ClientSecret     string `json:"client_secret" mapstructure:"client_secret"`
	ClientSecretFile string `json:"client_secret_file" mapstructure:"client_secret_file"`
	// ConfigURL is the identifier for the service.
	// SFTPGo will try to retrieve the provider configuration on startup and then
	// will refuse to start if it fails to connect to the specified URL
	ConfigURL string `json:"config_url" mapstructure:"config_url"`
	// RedirectBaseURL is the base URL to redirect to after OpenID authentication.
	// The suffix "/web/oidc/redirect" will be added to this base URL, adding also the
	// "web_root" if configured
	RedirectBaseURL string `json:"redirect_base_url" mapstructure:"redirect_base_url"`
	// ID token claims field to map to the SFTPGo username
	UsernameField string `json:"username_field" mapstructure:"username_field"`
	// Optional ID token claims field to map to a SFTPGo role.
	// If the defined ID token claims field is set to "admin" the authenticated user
	// is mapped to an SFTPGo admin.
	// You don't need to specify this field if you want to use OpenID only for the
	// Web Client UI
	RoleField string `json:"role_field" mapstructure:"role_field"`
	// If set, the `RoleField` is ignored and the SFTPGo role is assumed based on
	// the login link used
	ImplicitRoles bool `json:"implicit_roles" mapstructure:"implicit_roles"`
	// Scopes required by the OAuth provider to retrieve information about the authenticated user.
	// The "openid" scope is required.
	// Refer to your OAuth provider documentation for more information about this
	Scopes []string `json:"scopes" mapstructure:"scopes"`
	// Custom token claims fields to pass to the pre-login hook
	CustomFields []string `json:"custom_fields" mapstructure:"custom_fields"`
	// QueryUserInfo defines whether to query the UserInfo endpoint after
	// authentication and read the user claims from both sources.
	// Non-empty ID token claims take precedence over UserInfo claims with the
	// same name. The UserInfo subject must match the ID token subject.
	QueryUserInfo bool `json:"query_userinfo" mapstructure:"query_userinfo"`
	// RequireVerifiedEmail defines whether to accept only users whose "email_verified"
	// claim is set to true in the ID token or, when QueryUserInfo is enabled,
	// in the merged claims.
	RequireVerifiedEmail bool `json:"require_verified_email" mapstructure:"require_verified_email"`
	// InsecureSkipSignatureCheck causes SFTPGo to skip JWT signature validation.
	// It's intended for special cases where providers, such as Azure, use the "none"
	// algorithm. Skipping the signature validation can cause security issues
	InsecureSkipSignatureCheck bool `json:"insecure_skip_signature_check" mapstructure:"insecure_skip_signature_check"`
	// Debug enables the OIDC debug mode. In debug mode, the received id_token will be logged
	// at the debug level
	Debug             bool `json:"debug" mapstructure:"debug"`
	provider          *oidc.Provider
	verifier          OIDCTokenVerifier
	providerLogoutURL string
	oauth2Config      OAuth2Config
}

func (o *OIDC) isEnabled() bool {
	return o.provider != nil
}

func (o *OIDC) hasRoles() bool {
	return o.isEnabled() && (o.RoleField != "" || o.ImplicitRoles)
}

func (o *OIDC) getForcedRole(audience string) string {
	if !o.ImplicitRoles {
		return ""
	}
	if audience == tokenAudienceWebAdmin {
		return adminRoleFieldValue
	}
	return ""
}

func (o *OIDC) getRedirectURL() string {
	url := o.RedirectBaseURL
	if before, ok := strings.CutSuffix(o.RedirectBaseURL, "/"); ok {
		url = before
	}
	url += webOIDCRedirectPath
	logger.Debug(logSender, "", "oidc redirect URL: %q", url)
	return url
}

func (o *OIDC) initialize() error {
	if o.ConfigURL == "" {
		return nil
	}
	if o.UsernameField == "" {
		return errors.New("oidc: username field cannot be empty")
	}
	if o.RedirectBaseURL == "" {
		return errors.New("oidc: redirect base URL cannot be empty")
	}
	if !slices.Contains(o.Scopes, oidc.ScopeOpenID) {
		return fmt.Errorf("oidc: required scope %q is not set", oidc.ScopeOpenID)
	}
	secret, err := util.ResolveConfigValue(o.ClientSecret, o.ClientSecretFile, configurationDir)
	if err != nil {
		return err
	}
	o.ClientSecret = secret
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	provider, err := oidc.NewProvider(ctx, o.ConfigURL)
	if err != nil {
		return fmt.Errorf("oidc: unable to initialize provider for URL %q: %w", o.ConfigURL, err)
	}
	claims := make(map[string]any)
	// we cannot get an error here because the response body was already parsed as JSON
	// on provider creation
	_ = provider.Claims(&claims)
	endSessionEndPoint, ok := claims["end_session_endpoint"]
	if ok {
		if val, ok := endSessionEndPoint.(string); ok {
			o.providerLogoutURL = val
			logger.Debug(logSender, "", "oidc end session endpoint %q", o.providerLogoutURL)
		}
	}
	if o.QueryUserInfo && provider.UserInfoEndpoint() == "" {
		return errors.New("oidc: query_userinfo is enabled but the provider has no userinfo endpoint")
	}
	if o.RequireVerifiedEmail && !slices.Contains(o.Scopes, "email") {
		logger.Warn(logSender, "", "oidc: require_verified_email is enabled and the \"email\" scope is not requested, "+
			"ensure the provider returns the %q claim", emailVerifiedClaim)
	}
	o.provider = provider
	o.verifier = nil
	o.oauth2Config = &oauth2.Config{
		ClientID:     o.ClientID,
		ClientSecret: o.ClientSecret,
		Endpoint:     o.provider.Endpoint(),
		RedirectURL:  o.getRedirectURL(),
		Scopes:       o.Scopes,
	}

	return nil
}

func (o *OIDC) getVerifier(ctx context.Context) OIDCTokenVerifier {
	if o.verifier != nil {
		return o.verifier
	}
	return o.provider.VerifierContext(ctx, &oidc.Config{
		ClientID:                   o.ClientID,
		InsecureSkipSignatureCheck: o.InsecureSkipSignatureCheck,
	})
}

type oidcPendingAuth struct {
	State    string        `json:"state"`
	Nonce    string        `json:"nonce"`
	Audience tokenAudience `json:"audience"`
	IssuedAt int64         `json:"issued_at"`
	Verifier string        `json:"verifier"`
	Next     string        `json:"next,omitempty"`
}

func newOIDCPendingAuth(audience tokenAudience) oidcPendingAuth {
	return oidcPendingAuth{
		State:    util.GenerateOpaqueString(),
		Nonce:    util.GenerateOpaqueString(),
		Audience: audience,
		IssuedAt: util.GetTimeAsMsSinceEpoch(time.Now()),
		Verifier: oauth2.GenerateVerifier(),
	}
}

func deriveOIDCStateKey(signingKey []byte) ([]byte, error) {
	return hkdf.Key(sha256.New, signingKey, nil, "SFTPGo OIDC state", 32)
}

func newOIDCStateAEAD(masterKey, salt []byte) (cipher.AEAD, error) {
	if len(masterKey) != 32 {
		return nil, errors.New("oidc: invalid state key")
	}
	key, err := hkdf.Key(sha256.New, masterKey, salt, "SFTPGo OIDC state cookie", 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func encodeOIDCPendingAuth(pendingAuth oidcPendingAuth, key []byte) (string, error) {
	payload, err := json.Marshal(pendingAuth)
	if err != nil {
		return "", err
	}
	header := make([]byte, 1+oidcStateSaltSize)
	header[0] = oidcStateVersion
	if _, err := io.ReadFull(rand.Reader, header[1:]); err != nil {
		return "", err
	}
	aead, err := newOIDCStateAEAD(key, header[1:])
	if err != nil {
		return "", err
	}
	sealed := aead.Seal(nil, nil, payload, header)
	return base64.RawURLEncoding.EncodeToString(append(header, sealed...)), nil
}

func decodeOIDCPendingAuth(value string, key []byte) (oidcPendingAuth, error) {
	var pendingAuth oidcPendingAuth

	data, err := base64.RawURLEncoding.Strict().DecodeString(value)
	if err != nil {
		return pendingAuth, err
	}
	if len(data) < 1+oidcStateSaltSize || data[0] != oidcStateVersion {
		return pendingAuth, errors.New("oidc: unsupported state format")
	}
	header := data[:1+oidcStateSaltSize]
	aead, err := newOIDCStateAEAD(key, header[1:])
	if err != nil {
		return pendingAuth, err
	}
	payload, err := aead.Open(nil, nil, data[len(header):], header)
	if err != nil {
		return pendingAuth, err
	}
	err = json.Unmarshal(payload, &pendingAuth)
	return pendingAuth, err
}

func setOIDCStateCookie(w http.ResponseWriter, r *http.Request, pendingAuth oidcPendingAuth) error {
	value, err := encodeOIDCPendingAuth(pendingAuth, oidcStateKey)
	if err != nil {
		return err
	}
	// the redirect target is dropped if it does not fit in the cookie: the
	// encoded size depends on the escaping, so the cookie itself is measured
	if len(value) > maxOIDCStateCookieLength && pendingAuth.Next != "" {
		logger.Debug(logSender, "", "oidc: redirect target too long, it will be ignored, length: %d", len(pendingAuth.Next))
		pendingAuth.Next = ""
		value, err = encodeOIDCPendingAuth(pendingAuth, oidcStateKey)
		if err != nil {
			return err
		}
	}
	http.SetCookie(w, &http.Cookie{
		Name:     oidcStateCookieKey,
		Value:    value,
		Path:     "/",
		MaxAge:   authStateValidity / 1000,
		HttpOnly: true,
		Secure:   isTLS(r),
		SameSite: http.SameSiteLaxMode,
	})
	w.Header().Add("Cache-Control", `no-cache="Set-Cookie"`)
	return nil
}

func getOIDCPendingAuth(r *http.Request, state string) (oidcPendingAuth, error) {
	cookie, err := r.Cookie(oidcStateCookieKey)
	if err != nil {
		return oidcPendingAuth{}, errors.New("oidc: no auth request found for this browser")
	}
	pendingAuth, err := decodeOIDCPendingAuth(cookie.Value, oidcStateKey)
	if err != nil {
		return oidcPendingAuth{}, fmt.Errorf("oidc: invalid auth request: %w", err)
	}
	if util.GetTimeAsMsSinceEpoch(time.Now())-pendingAuth.IssuedAt > authStateValidity {
		return oidcPendingAuth{}, errors.New("oidc: auth request is too old")
	}
	if state == "" || subtle.ConstantTimeCompare([]byte(state), []byte(pendingAuth.State)) != 1 {
		return oidcPendingAuth{}, errors.New("oidc: the auth request does not match the specified state")
	}
	return pendingAuth, nil
}

func removeOIDCStateCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     oidcStateCookieKey,
		Value:    "",
		Path:     "/",
		Expires:  time.Unix(0, 0),
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   isTLS(r),
		SameSite: http.SameSiteLaxMode,
	})
}

type oidcToken struct {
	AccessToken                string          `json:"access_token"`
	TokenType                  string          `json:"token_type,omitempty"`
	RefreshToken               string          `json:"refresh_token,omitempty"`
	ExpiresAt                  int64           `json:"expires_at,omitempty"`
	SessionID                  string          `json:"session_id"`
	IDToken                    string          `json:"id_token"`
	Nonce                      string          `json:"nonce"`
	Username                   string          `json:"username"`
	Permissions                []string        `json:"permissions"`
	HideUserPageSections       int             `json:"hide_user_page_sections,omitempty"`
	MustSetTwoFactorAuth       bool            `json:"must_set_2fa,omitempty"`
	MustChangePassword         bool            `json:"must_change_password,omitempty"`
	RequiredTwoFactorProtocols []string        `json:"required_two_factor_protocols,omitempty"`
	TokenRole                  string          `json:"token_role,omitempty"` // SFTPGo role name
	Role                       any             `json:"role"`                 // oidc user role: SFTPGo user or admin
	CustomFields               *map[string]any `json:"custom_fields,omitempty"`
	Cookie                     string          `json:"cookie"`
	IP                         string          `json:"ip,omitempty"` // client IP address the token was issued for
	UsedAt                     int64           `json:"used_at"`
	Signature                  string          `json:"signature,omitempty"` // signature of the SFTPGo account
}

func (t *oidcToken) parseClaims(claims map[string]any, usernameField, roleField string, customFields []string,
	forcedRole string,
) error {
	getClaimsFields := func() []string {
		keys := make([]string, 0, len(claims))
		for k := range claims {
			keys = append(keys, k)
		}
		return keys
	}

	var username string
	val, ok := getOIDCFieldFromClaims(claims, usernameField)
	if ok {
		username, ok = val.(string)
	}
	if !ok || username == "" {
		logger.Warn(logSender, "", "username field %q not found, empty or not a string, claims fields: %+v",
			usernameField, getClaimsFields())
		return errors.New("no username field")
	}
	t.Username = username
	if forcedRole != "" {
		t.Role = forcedRole
	} else {
		t.getRoleFromField(claims, roleField)
	}
	t.CustomFields = nil
	if len(customFields) > 0 {
		for _, field := range customFields {
			if val, ok := getOIDCFieldFromClaims(claims, field); ok {
				if t.CustomFields == nil {
					customFields := make(map[string]any)
					t.CustomFields = &customFields
				}
				logger.Debug(logSender, "", "custom field %q found in token claims", field)
				(*t.CustomFields)[field] = val
			} else {
				logger.Info(logSender, "", "custom field %q not found in token claims", field)
			}
		}
	}
	sid, ok := claims["sid"].(string)
	if ok {
		t.SessionID = sid
	}
	return nil
}

// mergeOIDCClaims combines the UserInfo claims with the ID token claims: ID
// token values take precedence, and null, empty string and empty array values
// are dropped from both sources, so an empty value never replaces the value
// returned by the other source. OIDC Core 5.3.2 says providers SHOULD omit
// UserInfo claims they do not return instead of sending them empty; the same
// handling is applied to the ID token. sid, auth_time and nonce are read from
// the ID token only: the merged claims provide the session ID and the value
// for the max_age check.
func mergeOIDCClaims(idTokenClaims, userInfoClaims map[string]any) map[string]any {
	merged := make(map[string]any, len(idTokenClaims)+len(userInfoClaims))
	for k, v := range userInfoClaims {
		switch k {
		case "sid", "auth_time", "nonce":
			continue
		}
		if isEmptyOIDCClaim(v) {
			continue
		}
		merged[k] = v
	}
	for k, v := range idTokenClaims {
		if isEmptyOIDCClaim(v) {
			continue
		}
		merged[k] = v
	}
	return merged
}

func isEmptyOIDCClaim(v any) bool {
	if v == nil || v == "" {
		return true
	}
	if s, ok := v.([]any); ok && len(s) == 0 {
		return true
	}
	return false
}

func (t *oidcToken) getRoleFromField(claims map[string]any, roleField string) {
	role, ok := getOIDCFieldFromClaims(claims, roleField)
	if ok {
		t.Role = role
	}
}

func getOIDCTokenID(cookie string) string {
	hash := sha256.Sum256([]byte(cookie))
	return hex.EncodeToString(hash[:])
}

func (t *oidcToken) getID() string {
	return getOIDCTokenID(t.Cookie)
}

func (t *oidcToken) isAdmin() bool {
	switch v := t.Role.(type) {
	case string:
		return v == adminRoleFieldValue
	case []any:
		for _, s := range v {
			if val, ok := s.(string); ok && val == adminRoleFieldValue {
				return true
			}
		}
		return false
	default:
		return false
	}
}

func getOIDCTokenExpiration(expiry time.Time) int64 {
	if expiry.IsZero() {
		return util.GetTimeAsMsSinceEpoch(time.Now().Add(cookieTokenDuration))
	}
	return util.GetTimeAsMsSinceEpoch(expiry)
}

func (t *oidcToken) checkSignature() error {
	var signature string
	var err error
	if t.isAdmin() {
		signature, err = dataprovider.GetAdminSignature(t.Username)
	} else {
		signature, err = dataprovider.GetUserSignature(t.Username)
	}
	if err != nil {
		return err
	}
	if signature == "" || signature != t.Signature {
		return fmt.Errorf("signature mismatch for username %q, signature %q, session signature %q",
			t.Username, signature, t.Signature)
	}
	return nil
}

func (t *oidcToken) isExpired() bool {
	if t.ExpiresAt == 0 {
		return false
	}
	return t.ExpiresAt < util.GetTimeAsMsSinceEpoch(time.Now())
}

func (t *oidcToken) refresh(ctx context.Context, config OAuth2Config, verifier OIDCTokenVerifier, r *http.Request) error {
	if t.RefreshToken == "" {
		logger.Debug(logSender, "", "refresh token not set, unable to refresh token with id %q", t.getID())
		return errors.New("refresh token not set")
	}
	oauth2Token := oauth2.Token{
		AccessToken:  t.AccessToken,
		TokenType:    t.TokenType,
		RefreshToken: t.RefreshToken,
	}
	if t.ExpiresAt > 0 {
		oauth2Token.Expiry = util.GetTimeFromMsecSinceEpoch(t.ExpiresAt)
	}

	newToken, err := config.TokenSource(ctx, &oauth2Token).Token()
	if err != nil {
		logger.Debug(logSender, "", "unable to refresh token with id %q: %v", t.getID(), err)
		return err
	}
	rawIDToken, ok := newToken.Extra("id_token").(string)
	if !ok {
		logger.Debug(logSender, "", "the refreshed token has no id token, token id %q", t.getID())
		return errors.New("the refreshed token has no id token")
	}

	t.AccessToken = newToken.AccessToken
	t.TokenType = newToken.TokenType
	t.RefreshToken = newToken.RefreshToken
	t.IDToken = rawIDToken
	t.ExpiresAt = getOIDCTokenExpiration(newToken.Expiry)
	idToken, err := verifier.Verify(ctx, rawIDToken)
	if err != nil {
		logger.Debug(logSender, "", "unable to verify refreshed id token for token id %q: %v", t.getID(), err)
		return err
	}
	if idToken.Nonce != "" && idToken.Nonce != t.Nonce {
		logger.Warn(logSender, "", "unable to verify refreshed id token for token id %q: nonce mismatch, expected: %q, actual: %q",
			t.getID(), t.Nonce, idToken.Nonce)
		return errors.New("the refreshed token nonce mismatch")
	}
	claims := make(map[string]any)
	err = idToken.Claims(&claims)
	if err != nil {
		logger.Warn(logSender, "", "unable to get refreshed id token claims for token id %q: %v", t.getID(), err)
		return err
	}
	sid, ok := claims["sid"].(string)
	if ok {
		t.SessionID = sid
	}
	err = t.refreshUser(r)
	if err != nil {
		logger.Debug(logSender, "", "unable to refresh user after token refresh for token id %q: %v", t.getID(), err)
		return err
	}
	logger.Debug(logSender, "", "oidc token refreshed for user %q, token id %q", t.Username, t.getID())
	oidcMgr.addToken(*t)

	return nil
}

func (t *oidcToken) refreshUser(r *http.Request) error {
	if t.isAdmin() {
		admin, err := dataprovider.AdminExists(t.Username)
		if err != nil {
			return err
		}
		if err := admin.CanLogin(util.GetIPFromRemoteAddress(r.RemoteAddr)); err != nil {
			return err
		}
		t.Permissions = admin.Permissions
		t.TokenRole = admin.Role
		t.HideUserPageSections = admin.Filters.Preferences.HideUserPageSections
		t.Signature = admin.GetSignature()
		return nil
	}
	user, err := dataprovider.GetUserWithGroupSettings(t.Username, "")
	if err != nil {
		return err
	}
	if err := user.CheckLoginConditions(); err != nil {
		return err
	}
	if err := checkHTTPClientUser(&user, r, xid.New().String(), true, false); err != nil {
		return err
	}
	t.Permissions = user.EffectiveWebClientPermissions()
	t.TokenRole = user.Role
	t.Signature = user.GetSignature()
	t.MustSetTwoFactorAuth = user.MustSetSecondFactor()
	t.MustChangePassword = user.MustChangePassword()
	t.RequiredTwoFactorProtocols = user.Filters.TwoFactorAuthProtocols
	return nil
}

func (t *oidcToken) getUser(r *http.Request) error {
	ipAddr := util.GetIPFromRemoteAddress(r.RemoteAddr)
	params := common.EventParams{
		Name:      t.Username,
		IP:        ipAddr,
		Protocol:  common.ProtocolOIDC,
		Timestamp: time.Now(),
		Status:    1,
	}
	if t.isAdmin() {
		params.Event = common.IDPLoginAdmin
		_, admin, err := common.HandleIDPLoginEvent(params, t.CustomFields)
		if err != nil {
			return err
		}
		if admin == nil {
			a, err := dataprovider.AdminExists(t.Username)
			if err != nil {
				return err
			}
			admin = &a
		}
		if err := admin.CanLogin(ipAddr); err != nil {
			return err
		}
		t.Permissions = admin.Permissions
		t.TokenRole = admin.Role
		t.HideUserPageSections = admin.Filters.Preferences.HideUserPageSections
		t.Signature = admin.GetSignature()
		dataprovider.UpdateAdminLastLogin(admin)
		common.DelayLogin(nil)
		return nil
	}
	params.Event = common.IDPLoginUser
	user, _, err := common.HandleIDPLoginEvent(params, t.CustomFields)
	if err != nil {
		return err
	}
	if user == nil {
		u, err := dataprovider.GetUserAfterIDPAuth(t.Username, ipAddr, common.ProtocolOIDC, t.CustomFields)
		if err != nil {
			return err
		}
		user = &u
	}
	if err := common.Config.ExecutePostConnectHook(ipAddr, common.ProtocolOIDC); err != nil {
		updateLoginMetrics(user, dataprovider.LoginMethodIDP, ipAddr, err, r)
		return fmt.Errorf("access denied: %w", err)
	}
	if err := user.CheckLoginConditions(); err != nil {
		updateLoginMetrics(user, dataprovider.LoginMethodIDP, ipAddr, err, r)
		return err
	}
	connectionID := fmt.Sprintf("%s_%s", common.ProtocolOIDC, xid.New().String())
	if err := checkHTTPClientUser(user, r, connectionID, true, true); err != nil {
		updateLoginMetrics(user, dataprovider.LoginMethodIDP, ipAddr, err, r)
		return err
	}
	defer user.CloseFs()
	err = user.CheckFsRoot(connectionID)
	if err != nil {
		logger.Warn(logSender, connectionID, "unable to check fs root: %v", err)
		updateLoginMetrics(user, dataprovider.LoginMethodIDP, ipAddr, common.ErrInternalFailure, r)
		return err
	}
	updateLoginMetrics(user, dataprovider.LoginMethodIDP, ipAddr, nil, r)
	dataprovider.UpdateLastLogin(user)
	t.Permissions = user.EffectiveWebClientPermissions()
	t.TokenRole = user.Role
	t.Signature = user.GetSignature()
	t.MustSetTwoFactorAuth = user.MustSetSecondFactor()
	t.MustChangePassword = user.MustChangePassword()
	t.RequiredTwoFactorProtocols = user.Filters.TwoFactorAuthProtocols
	return nil
}

func (s *httpdServer) validateOIDCToken(w http.ResponseWriter, r *http.Request, isAdmin bool) (oidcToken, error) {
	doRedirect := func() {
		if isAdmin {
			removeOIDCCookie(w, r, webBaseAdminPath)
			http.Redirect(w, r, webAdminLoginPath, http.StatusFound)
			return
		}
		removeOIDCCookie(w, r, webBaseClientPath)
		http.Redirect(w, r, webClientLoginPath, http.StatusFound)
	}

	cookie, err := r.Cookie(oidcCookieKey)
	if err != nil {
		logger.Debug(logSender, "", "no oidc cookie, redirecting to login page")
		doRedirect()
		return oidcToken{}, errInvalidToken
	}
	token, err := oidcMgr.getToken(cookie.Value)
	if err != nil {
		logger.Debug(logSender, "", "error getting oidc token: %v", err)
		doRedirect()
		return oidcToken{}, errInvalidToken
	}
	if tokenValidationMode&tokenValidationModeUserSignature != 0 {
		if err := token.checkSignature(); err != nil {
			logger.Debug(logSender, "", "oidc token with id %q is no longer valid: %v", token.getID(), err)
			oidcMgr.removeToken(token.Cookie)
			doRedirect()
			return oidcToken{}, errInvalidToken
		}
	}
	if ipAddr := util.GetIPFromRemoteAddress(r.RemoteAddr); tokenValidationMode&tokenValidationModeNoIPMatch == 0 &&
		token.IP != ipAddr {
		logger.Debug(logSender, "", "oidc token with id %q is not valid for IP address %q", token.getID(), ipAddr)
		doRedirect()
		return oidcToken{}, errInvalidToken
	}
	if token.isExpired() {
		logger.Debug(logSender, "", "oidc token with id %q is expired", token.getID())
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()

		if err = token.refresh(ctx, s.binding.OIDC.oauth2Config, s.binding.OIDC.getVerifier(ctx), r); err != nil {
			setFlashMessage(w, r, newFlashMessage("Your OpenID token is expired, please log-in again", util.I18nOIDCTokenExpired))
			doRedirect()
			return oidcToken{}, errInvalidToken
		}
	} else {
		oidcMgr.updateTokenUsage(token)
	}
	if isAdmin {
		if !token.isAdmin() {
			logger.Debug(logSender, "", "oidc token with id %q is not valid for admin users", token.getID())
			setFlashMessage(w, r, newFlashMessage(
				"Your OpenID token is not valid for the SFTPGo Web Admin UI. Please logout from your OpenID server and log-in as an SFTPGo admin",
				util.I18nOIDCTokenInvalidAdmin,
			))
			doRedirect()
			return oidcToken{}, errInvalidToken
		}
		return token, nil
	}
	if token.isAdmin() {
		logger.Debug(logSender, "", "oidc token with id %q is valid for admin users", token.getID())
		setFlashMessage(w, r, newFlashMessage(
			"Your OpenID token is not valid for the SFTPGo Web Client UI. Please logout from your OpenID server and log-in as an SFTPGo user",
			util.I18nOIDCTokenInvalidUser,
		))
		doRedirect()
		return oidcToken{}, errInvalidToken
	}
	return token, nil
}

func (s *httpdServer) oidcTokenAuthenticator(audience tokenAudience) func(next http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if canSkipOIDCValidation(r) {
				next.ServeHTTP(w, r)
				return
			}
			token, err := s.validateOIDCToken(w, r, audience == tokenAudienceWebAdmin)
			if err != nil {
				return
			}
			claims := jwt.Claims{
				Username:             dataprovider.ConvertName(token.Username),
				Permissions:          token.Permissions,
				Role:                 token.TokenRole,
				HideUserPageSections: token.HideUserPageSections,
			}
			claims.ID = token.getID()
			if audience == tokenAudienceWebClient {
				claims.MustSetTwoFactorAuth = token.MustSetTwoFactorAuth
				claims.MustChangePassword = token.MustChangePassword
				claims.RequiredTwoFactorProtocols = token.RequiredTwoFactorProtocols
			}
			tokenString, err := s.tokenAuth.SignWithParams(&claims, audience, util.GetIPFromRemoteAddress(r.RemoteAddr),
				getTokenDuration(audience))
			if err != nil {
				setFlashMessage(w, r, newFlashMessage("Unable to create cookie", util.I18nError500Message))
				if audience == tokenAudienceWebAdmin {
					http.Redirect(w, r, webAdminLoginPath, http.StatusFound)
				} else {
					http.Redirect(w, r, webClientLoginPath, http.StatusFound)
				}
				return
			}
			ctx := context.WithValue(r.Context(), oidcTokenKey, token.Cookie)
			ctx = context.WithValue(ctx, oidcGeneratedToken, tokenString)

			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

func (s *httpdServer) handleWebAdminOIDCLogin(w http.ResponseWriter, r *http.Request) {
	s.oidcLoginRedirect(w, r, tokenAudienceWebAdmin)
}

func (s *httpdServer) handleWebClientOIDCLogin(w http.ResponseWriter, r *http.Request) {
	s.oidcLoginRedirect(w, r, tokenAudienceWebClient)
}

// safeRedirectURL returns the normalized same-origin URL whose cleaned path
// resolves under base, or nil when next is not a safe redirect target.
func safeRedirectURL(next, base string) *url.URL {
	if next == "" || len(next) > maxWebClientNextLength {
		return nil
	}
	u, err := url.Parse(next)
	if err != nil || u.Scheme != "" || u.Host != "" || strings.Contains(u.Path, "\\") {
		return nil
	}
	if u.Path = path.Clean(u.Path); !strings.HasPrefix(u.Path, base) {
		return nil
	}
	u.RawPath = ""
	return u
}

// safeRedirectTarget returns the normalized redirect target for next, or
// ("", false) when next is not a safe same-origin target under base.
func safeRedirectTarget(next, base string) (string, bool) {
	if u := safeRedirectURL(next, base); u != nil {
		return u.String(), true
	}
	return "", false
}

func (s *httpdServer) oidcLoginRedirect(w http.ResponseWriter, r *http.Request, audience tokenAudience) {
	pendingAuth := newOIDCPendingAuth(audience)
	if audience == tokenAudienceWebClient {
		if target, ok := safeRedirectTarget(r.URL.Query().Get("next"), webClientFilesPath); ok {
			pendingAuth.Next = target
		}
	}
	if err := setOIDCStateCookie(w, r, pendingAuth); err != nil {
		logger.Warn(logSender, "", "unable to set the oidc state cookie: %v", err)
		if audience == tokenAudienceWebAdmin {
			s.renderInternalServerErrorPage(w, r, err)
		} else {
			s.renderClientInternalServerErrorPage(w, r, err)
		}
		return
	}
	http.Redirect(w, r, s.binding.OIDC.oauth2Config.AuthCodeURL(pendingAuth.State,
		oidc.Nonce(pendingAuth.Nonce), oauth2.S256ChallengeOption(pendingAuth.Verifier)), http.StatusFound)
}

func (s *httpdServer) debugTokenClaims(claims map[string]any, rawIDToken string) {
	if s.binding.OIDC.Debug {
		if claims == nil {
			logger.Debug(logSender, "", "raw id token %q", rawIDToken)
		} else {
			logger.Debug(logSender, "", "raw id token %q, parsed claims %+v", rawIDToken, claims)
		}
	}
}

func (s *httpdServer) isOIDCLoginEnabled(audience tokenAudience) bool {
	switch audience {
	case tokenAudienceWebAdmin:
		return s.enableWebAdmin && s.binding.OIDC.hasRoles() && !s.binding.isWebAdminOIDCLoginDisabled()
	case tokenAudienceWebClient:
		return s.enableWebClient && s.binding.OIDC.isEnabled() && !s.binding.isWebClientOIDCLoginDisabled()
	default:
		return false
	}
}

func (s *httpdServer) renderOIDCRedirectError(w http.ResponseWriter, r *http.Request, err error) {
	if s.enableWebClient {
		s.renderClientMessagePage(w, r, util.I18nInvalidAuthReqTitle, http.StatusBadRequest,
			util.NewI18nError(err, util.I18nInvalidAuth), "")
		return
	}
	s.renderMessagePage(w, r, util.I18nInvalidAuthReqTitle, http.StatusBadRequest,
		util.NewI18nError(err, util.I18nInvalidAuth), "")
}

func (s *httpdServer) handleOIDCRedirect(w http.ResponseWriter, r *http.Request) {
	// a refused callback leaves the state cookie in place, so the browser that
	// started the request can still complete it
	authReq, err := getOIDCPendingAuth(r, r.URL.Query().Get("state"))
	if err != nil {
		logger.Debug(logSender, "", "oidc authentication state did not match for the request to host %q: %v",
			r.Host, err)
		s.renderOIDCRedirectError(w, r, err)
		return
	}
	if !s.isOIDCLoginEnabled(authReq.Audience) {
		err = fmt.Errorf("oidc: login for audience %q is not enabled on this binding", authReq.Audience)
		logger.Debug(logSender, "", "oidc authentication request to host %q refused: %v", r.Host, err)
		s.renderOIDCRedirectError(w, r, err)
		return
	}
	removeOIDCStateCookie(w, r)

	doRedirect := func() {
		if authReq.Audience == tokenAudienceWebAdmin {
			http.Redirect(w, r, webAdminLoginPath, http.StatusFound)
			return
		}
		http.Redirect(w, r, webClientLoginPath, http.StatusFound)
	}
	doLogout := func(rawIDToken string) {
		s.logoutFromOIDCOP(rawIDToken)
	}

	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()

	oauth2Token, err := s.binding.OIDC.oauth2Config.Exchange(ctx, r.URL.Query().Get("code"),
		oauth2.VerifierOption(authReq.Verifier))
	if err != nil {
		logger.Debug(logSender, "", "failed to exchange oidc token: %v", err)
		setFlashMessage(w, r, newFlashMessage("Failed to exchange OpenID token", util.I18nOIDCErrTokenExchange))
		doRedirect()
		return
	}
	rawIDToken, ok := oauth2Token.Extra("id_token").(string)
	if !ok {
		logger.Debug(logSender, "", "no id_token field in OAuth2 OpenID token")
		setFlashMessage(w, r, newFlashMessage("No id_token field in OAuth2 OpenID token", util.I18nOIDCTokenInvalid))
		doRedirect()
		return
	}
	s.debugTokenClaims(nil, rawIDToken)
	idToken, err := s.binding.OIDC.getVerifier(ctx).Verify(ctx, rawIDToken)
	if err != nil {
		logger.Debug(logSender, "", "failed to verify oidc token: %v", err)
		setFlashMessage(w, r, newFlashMessage("Failed to verify OpenID token", util.I18nOIDCTokenInvalid))
		doRedirect()
		doLogout(rawIDToken)
		return
	}
	if idToken.Nonce != authReq.Nonce {
		logger.Debug(logSender, "", "oidc authentication nonce did not match")
		setFlashMessage(w, r, newFlashMessage("OpenID authentication nonce did not match", util.I18nOIDCTokenInvalid))
		doRedirect()
		doLogout(rawIDToken)
		return
	}

	claims := make(map[string]any)
	err = idToken.Claims(&claims)
	if err != nil {
		logger.Debug(logSender, "", "unable to get oidc token claims: %v", err)
		setFlashMessage(w, r, newFlashMessage("Unable to get OpenID token claims", util.I18nOIDCTokenInvalid))
		doRedirect()
		doLogout(rawIDToken)
		return
	}
	s.debugTokenClaims(claims, rawIDToken)
	if s.binding.OIDC.QueryUserInfo {
		userInfo, err := s.binding.OIDC.provider.UserInfo(ctx, oauth2.StaticTokenSource(oauth2Token))
		if err != nil {
			logger.Warn(logSender, "", "unable to query the user info endpoint: %v", err)
			setFlashMessage(w, r, newFlashMessage("Unable to query the OpenID user info endpoint", util.I18nOIDCErrTokenExchange))
			doRedirect()
			doLogout(rawIDToken)
			return
		}
		if userInfo.Subject != idToken.Subject {
			logger.Debug(logSender, "", "user info subject %q does not match the id token subject %q",
				userInfo.Subject, idToken.Subject)
			setFlashMessage(w, r, newFlashMessage("User info subject does not match the ID token subject", util.I18nOIDCTokenInvalid))
			doRedirect()
			doLogout(rawIDToken)
			return
		}
		userInfoClaims := make(map[string]any)
		if err := userInfo.Claims(&userInfoClaims); err != nil {
			logger.Debug(logSender, "", "unable to get user info claims: %v", err)
			setFlashMessage(w, r, newFlashMessage("Unable to get OpenID user info claims", util.I18nOIDCTokenInvalid))
			doRedirect()
			doLogout(rawIDToken)
			return
		}
		claims = mergeOIDCClaims(claims, userInfoClaims)
		if s.binding.OIDC.Debug {
			logger.Debug(logSender, "", "claims after user info merge %+v", claims)
		}
	}
	token := oidcToken{
		AccessToken:  oauth2Token.AccessToken,
		TokenType:    oauth2Token.TokenType,
		RefreshToken: oauth2Token.RefreshToken,
		IDToken:      rawIDToken,
		Nonce:        idToken.Nonce,
		Cookie:       util.GenerateOpaqueString(),
		IP:           util.GetIPFromRemoteAddress(r.RemoteAddr),
	}
	token.ExpiresAt = getOIDCTokenExpiration(oauth2Token.Expiry)
	if err := validateOIDCEmailVerified(claims, s.binding.OIDC.RequireVerifiedEmail); err != nil {
		logger.Debug(logSender, "", "unable to validate the OpenID email address: %v", err)
		setFlashMessage(w, r, newFlashMessage(fmt.Sprintf("Unable to validate the OpenID email address: %v", err),
			util.I18nOIDCEmailNotVerified))
		doRedirect()
		doLogout(rawIDToken)
		return
	}
	err = token.parseClaims(claims, s.binding.OIDC.UsernameField, s.binding.OIDC.RoleField,
		s.binding.OIDC.CustomFields, s.binding.OIDC.getForcedRole(authReq.Audience))
	if err != nil {
		logger.Debug(logSender, "", "unable to parse oidc token claims: %v", err)
		setFlashMessage(w, r, newFlashMessage(fmt.Sprintf("Unable to parse OpenID token claims: %v", err), util.I18nOIDCTokenInvalid))
		doRedirect()
		doLogout(rawIDToken)
		return
	}
	switch authReq.Audience {
	case tokenAudienceWebAdmin:
		if !token.isAdmin() {
			logger.Debug(logSender, "", "wrong oidc token role, the mapped user is not an SFTPGo admin")
			setFlashMessage(w, r, newFlashMessage(
				"Wrong OpenID role, the logged in user is not an SFTPGo admin",
				util.I18nOIDCTokenInvalidRoleAdmin))
			doRedirect()
			doLogout(rawIDToken)
			return
		}
	case tokenAudienceWebClient:
		if token.isAdmin() {
			logger.Debug(logSender, "", "wrong oidc token role, the mapped user is an SFTPGo admin")
			setFlashMessage(w, r, newFlashMessage(
				"Wrong OpenID role, the logged in user is an SFTPGo admin",
				util.I18nOIDCTokenInvalidRoleUser,
			))
			doRedirect()
			doLogout(rawIDToken)
			return
		}
	}
	err = token.getUser(r)
	if err != nil {
		logger.Debug(logSender, "", "unable to get the sftpgo user associated with oidc token: %v", err)
		setFlashMessage(w, r, newFlashMessage("Unable to get the user associated with the OpenID token", util.I18nOIDCErrGetUser))
		doRedirect()
		doLogout(rawIDToken)
		return
	}

	loginOIDCUser(w, r, token, authReq.Next)
}

func validateOIDCEmailVerified(claims map[string]any, required bool) error {
	if !required {
		return nil
	}
	switch v := claims[emailVerifiedClaim].(type) {
	case bool:
		if !v {
			return errors.New("the email address is not verified by the identity provider")
		}
		return nil
	case nil:
		return fmt.Errorf("missing %q claim required to verify the email address", emailVerifiedClaim)
	default:
		return fmt.Errorf("invalid type for the %q claim: %T", emailVerifiedClaim, v)
	}
}

func loginOIDCUser(w http.ResponseWriter, r *http.Request, token oidcToken, next string) {
	oidcMgr.addToken(token)

	cookiePath := webBaseClientPath
	if token.isAdmin() {
		cookiePath = webBaseAdminPath
	}
	cookie := http.Cookie{
		Name:     oidcCookieKey,
		Value:    token.Cookie,
		Path:     cookiePath,
		HttpOnly: true,
		Secure:   isTLS(r),
		SameSite: http.SameSiteLaxMode,
	}
	// we don't set a cookie expiration so we can refresh the token without setting a new cookie
	// the cookie will be invalidated on browser close
	http.SetCookie(w, &cookie)
	w.Header().Add("Cache-Control", `no-cache="Set-Cookie"`)
	if token.isAdmin() {
		http.Redirect(w, r, webUsersPath, http.StatusFound)
		return
	}
	if target, ok := safeRedirectTarget(next, webClientFilesPath); ok {
		http.Redirect(w, r, target, http.StatusFound)
		return
	}
	http.Redirect(w, r, webClientFilesPath, http.StatusFound)
}

func (s *httpdServer) logoutOIDCUser(w http.ResponseWriter, r *http.Request, cookiePath string) {
	if oidcKey, ok := r.Context().Value(oidcTokenKey).(string); ok {
		removeOIDCCookie(w, r, cookiePath)
		token, err := oidcMgr.getToken(oidcKey)
		if err == nil {
			s.logoutFromOIDCOP(token.IDToken)
		}
		oidcMgr.removeToken(oidcKey)
	}
}

func (s *httpdServer) logoutFromOIDCOP(idToken string) {
	if s.binding.OIDC.providerLogoutURL == "" {
		logger.Debug(logSender, "", "oidc: provider logout URL not set, unable to logout from the OP")
		return
	}
	go s.doOIDCFromLogout(idToken)
}

func (s *httpdServer) doOIDCFromLogout(idToken string) {
	logoutURL := s.binding.OIDC.providerLogoutURL
	form := url.Values{}
	if idToken != "" {
		form.Set("id_token_hint", idToken)
	}
	resp, err := httpclient.RetryablePost(logoutURL, "application/x-www-form-urlencoded",
		strings.NewReader(form.Encode()))
	if err != nil {
		logger.Warn(logSender, "", "oidc: error calling logout URL %q: %v", logoutURL, err)
		return
	}
	defer resp.Body.Close()
	logger.Debug(logSender, "", "oidc: logout url response code %v", resp.StatusCode)
}

func removeOIDCCookie(w http.ResponseWriter, r *http.Request, cookiePath string) {
	// also remove the cookie set with Path "/" by previous versions
	for _, p := range []string{cookiePath, "/"} {
		http.SetCookie(w, &http.Cookie{
			Name:     oidcCookieKey,
			Value:    "",
			Path:     p,
			Expires:  time.Unix(0, 0),
			MaxAge:   -1,
			HttpOnly: true,
			Secure:   isTLS(r),
			SameSite: http.SameSiteLaxMode,
		})
	}
}

// canSkipOIDCValidation returns true if there is no OIDC cookie but a jwt cookie is set
// and so we check if the user is logged in using a built-in user
func canSkipOIDCValidation(r *http.Request) bool {
	_, err := r.Cookie(oidcCookieKey)
	if err != nil {
		_, err = r.Cookie(jwt.CookieKey)
		return err == nil
	}
	return false
}

func isLoggedInWithOIDC(r *http.Request) bool {
	_, ok := r.Context().Value(oidcTokenKey).(string)
	return ok
}

func getOIDCFieldFromClaims(claims map[string]any, fieldName string) (any, bool) {
	if fieldName == "" {
		return nil, false
	}
	val, ok := claims[fieldName]
	if ok {
		return val, true
	}
	if !strings.Contains(fieldName, ".") {
		return nil, false
	}

	getStructValue := func(outer any, field string) (any, bool) {
		switch v := outer.(type) {
		case map[string]any:
			res, ok := v[field]
			return res, ok
		}
		return nil, false
	}

	for idx, field := range strings.Split(fieldName, ".") {
		if idx == 0 {
			val, ok = getStructValue(claims, field)
		} else {
			val, ok = getStructValue(val, field)
		}
		if !ok {
			return nil, false
		}
	}

	return val, ok
}
