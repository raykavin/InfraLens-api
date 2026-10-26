package dto

import "time"

// SessionUser is the minimal identity of the signed-in user.
type SessionUser struct {
	ID uint `json:"id"`
	// Subject is the user's identifier in the SSO (the "sub" claim).
	Subject  string `json:"subject"`
	Name     string `json:"name"`
	Email    string `json:"email"`
	Username string `json:"username"`
} // @name SessionUser

// Session is the signed-in user, their recognized SSO roles and the
// effective platform permissions derived from them.
type Session struct {
	User        SessionUser `json:"user"`
	Roles       []string    `json:"roles"`
	Profiles    []string    `json:"profiles"`
	Permissions []string    `json:"permissions"`
	ExpiresAt   time.Time   `json:"expires_at"`
	// SSO is false when no SSO is configured: every visitor is then the
	// default administrator and signing out has no effect.
	SSO bool `json:"sso"`
} // @name Session

// Logout carries the provider logout URL ("" when the provider has none).
type Logout struct {
	LogoutURL string `json:"logout_url"`
} // @name Logout
