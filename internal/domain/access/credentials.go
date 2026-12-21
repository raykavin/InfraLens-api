package access

import (
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/raykavin/infra-lens/internal/domain/errs"
)

// Password limits: long enough to resist guessing without a composition
// rule (a passphrase is fine), short enough to bound the hashing cost.
const (
	MinPasswordLength = 12
	MaxPasswordLength = 128
)

// Usernames are stored lowercase: letters, digits, ".", "_" and "-",
// starting with a letter or digit, 2 to 64 characters.
var usernameShape = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,63}$`)

// NormalizeUsername is the stored form of a typed username: trimmed and
// lowercase, so "Ana" and "ana" are the same account.
func NormalizeUsername(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

// ValidateUsername checks a normalized username.
func ValidateUsername(e *errs.ValidationError, field, username string) {
	switch {
	case username == "":
		e.Add(field, "is required")
	case !usernameShape.MatchString(username):
		e.Add(field, "must have 2 to 64 letters, digits, dots, hyphens or underscores, starting with a letter or digit")
	}
}

// MaxNameLength bounds a user's display name; MaxEmailLength an e-mail.
const (
	MaxNameLength  = 100
	MaxEmailLength = 254
)

// ValidateName checks an optional display name.
func ValidateName(e *errs.ValidationError, field, name string) {
	if utf8.RuneCountInString(name) > MaxNameLength {
		e.Add(field, "must have at most 100 characters")
	}
}

// ValidateEmail checks an optional e-mail: presentation only (no message is
// ever sent to it), so just its shape.
func ValidateEmail(e *errs.ValidationError, field, email string) {
	if email == "" {
		return
	}
	at := strings.LastIndexByte(email, '@')
	if len(email) > MaxEmailLength || at < 1 || at == len(email)-1 || strings.ContainsAny(email, " \t\r\n") {
		e.Add(field, "is not a valid e-mail")
	}
}

// ValidatePassword checks a new password: its length, and that it is not
// the username itself.
func ValidatePassword(e *errs.ValidationError, field, password, username string) {
	n := utf8.RuneCountInString(password)
	switch {
	case n < MinPasswordLength:
		e.Add(field, "must have at least 12 characters")
	case n > MaxPasswordLength:
		e.Add(field, "must have at most 128 characters")
	case username != "" && strings.EqualFold(strings.TrimSpace(password), username):
		e.Add(field, "must not be the username")
	}
}
