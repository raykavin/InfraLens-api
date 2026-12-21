package dto

import "time"

// SessionUser is the signed-in account.
type SessionUser struct {
	ID       uint   `json:"id"`
	Username string `json:"username"`
	Name     string `json:"name"`
	Email    string `json:"email"`
} // @name SessionUser

// Session is the signed-in user, their profile and the effective platform
// permissions it grants.
type Session struct {
	User SessionUser `json:"user"`
	// Profiles holds the account's profile (one).
	Profiles    []string  `json:"profiles"`
	Permissions []string  `json:"permissions"`
	ExpiresAt   time.Time `json:"expires_at"`
} // @name Session

// LoginRequest signs in with a username and password.
type LoginRequest struct {
	Username string `json:"username" binding:"required,max=64" example:"ana.souza"`
	Password string `json:"password" binding:"required,max=128"`
} // @name LoginRequest

// SetupStatus says whether the first access, which creates the
// administrator, is still pending.
type SetupStatus struct {
	Required bool `json:"required"`
} // @name SetupStatus

// SetupRequest is the administrator the first access creates.
type SetupRequest struct {
	Username string `json:"username" binding:"required,max=64" example:"admin"`
	Name     string `json:"name" binding:"max=100"`
	Password string `json:"password" binding:"required,max=128"`
} // @name SetupRequest

// PasswordChangeRequest changes the signed-in user's own password.
type PasswordChangeRequest struct {
	CurrentPassword string `json:"current_password" binding:"required,max=128"`
	NewPassword     string `json:"new_password" binding:"required,max=128"`
} // @name PasswordChangeRequest

// User is an account as administrators see it: never its password.
type User struct {
	ID       uint   `json:"id"`
	Username string `json:"username"`
	Name     string `json:"name"`
	Email    string `json:"email"`
	Profile  string `json:"profile" enums:"viewer,operator,admin"`
	Disabled bool   `json:"disabled"`
	// Locked: refused until LockedUntil after repeated wrong passwords; a
	// password reset unlocks it.
	Locked            bool       `json:"locked"`
	LockedUntil       *time.Time `json:"locked_until"`
	HasPassword       bool       `json:"has_password"`
	PasswordChangedAt *time.Time `json:"password_changed_at"`
	LastLoginAt       *time.Time `json:"last_login_at"`
	CreatedAt         time.Time  `json:"created_at"`
} // @name User

// UserCreateRequest creates an account with its first password.
type UserCreateRequest struct {
	Username string `json:"username" binding:"required,max=64" example:"ana.souza"`
	Name     string `json:"name" binding:"max=100"`
	Email    string `json:"email" binding:"max=254"`
	Profile  string `json:"profile" binding:"required,oneof=viewer operator admin"`
	Password string `json:"password" binding:"required,max=128"`
} // @name UserCreateRequest

// UserUpdateRequest changes an account; the username never changes.
type UserUpdateRequest struct {
	Name     string `json:"name" binding:"max=100"`
	Email    string `json:"email" binding:"max=254"`
	Profile  string `json:"profile" binding:"required,oneof=viewer operator admin"`
	Disabled *bool  `json:"disabled" binding:"required"`
} // @name UserUpdateRequest

// PasswordResetRequest sets an account's password (by an administrator).
type PasswordResetRequest struct {
	Password string `json:"password" binding:"required,max=128"`
} // @name PasswordResetRequest
