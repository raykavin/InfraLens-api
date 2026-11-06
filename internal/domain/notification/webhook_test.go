package notification

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/raykavin/infra-lens/internal/domain/errs"
)

func problem(check func(e *errs.ValidationError)) string {
	e := &errs.ValidationError{}
	check(e)
	if len(e.Fields) == 0 {
		return ""
	}
	return e.Fields[0].Message
}

func TestValidateURL_RefusesUnsafeDestinations(t *testing.T) {
	office := Policy{Allowed: []netip.Prefix{netip.MustParsePrefix("10.20.30.0/24")}}
	cases := []struct {
		url  string
		p    Policy
		want string
	}{
		{"https://hooks.example.com/infra?team=ops", Policy{}, ""},
		{"http://203.0.114.10:8080/hook", Policy{}, ""},
		{"https://[2606:4700::1111]/hook", Policy{}, ""},
		{"", Policy{}, "is required"},
		{"https://example.com/" + strings.Repeat("a", MaxURLLength), Policy{}, "is too long"},
		{"ftp://example.com/x", Policy{}, "must be an http or https URL"},
		{"mailto:ops@example.com", Policy{}, "must be an http or https URL"},
		{"https:///path-only", Policy{}, "must be an http or https URL"},
		{"https://user:pass@example.com/x", Policy{}, "must not contain a user or password"},
		{"https://example.com/x#frag", Policy{}, "must not contain a fragment"},
		{"http://169.254.169.254/latest/meta-data", Policy{}, "points to a private address outside the allowed networks"},
		{"http://127.0.0.1:3000/", Policy{}, "points to a private address outside the allowed networks"},
		{"http://localhost:3000/", Policy{}, "points to a private address outside the allowed networks"},
		{"http://api.localhost./", Policy{}, "points to a private address outside the allowed networks"},
		{"http://[::ffff:10.0.0.1]/", Policy{}, "points to a private address outside the allowed networks"},
		{"http://10.20.30.40/hook", office, ""},
		{"http://10.20.31.40/hook", office, "points to a private address outside the allowed networks"},
	}
	for _, tc := range cases {
		got := problem(func(e *errs.ValidationError) { ValidateURL(e, "url", tc.url, tc.p) })
		if got != tc.want {
			t.Errorf("%q: got %q, want %q", tc.url, got, tc.want)
		}
	}
}

func TestValidateHeaders_KeepPlatformHeadersAndOneLineValues(t *testing.T) {
	for name, want := range map[string]string{
		"Authorization":         "",
		"X-Team":                "",
		"":                      "is required",
		"Bad Header":            "is not a valid header name",
		"X-Team:":               "is not a valid header name",
		"x-infralens-test":      "is controlled by the platform",
		"X-InfraLens-Signature": "is controlled by the platform",
		"Content-Type":          "is controlled by the platform",
		"host":                  "is controlled by the platform",
		"Sec-Fetch-Site":        "is controlled by the platform",
		"Proxy-Authorization":   "is controlled by the platform",
		strings.Repeat("a", 65): "is too long",
	} {
		if got := problem(func(e *errs.ValidationError) { ValidateHeaderName(e, "headers[0].name", name) }); got != want {
			t.Errorf("name %q: got %q, want %q", name, got, want)
		}
	}
	for value, want := range map[string]string{
		"Bearer abc.def":                      "",
		"tab\tseparated":                      "",
		"":                                    "is required",
		"one\r\nX-Injected: yes":              "must be one line of printable ASCII text",
		"line\nbreak":                         "must be one line of printable ASCII text",
		"não-ascii":                           "must be one line of printable ASCII text",
		strings.Repeat("v", MaxHeaderValue+1): "is too long",
	} {
		if got := problem(func(e *errs.ValidationError) { ValidateHeaderValue(e, "headers[0].value", value) }); got != want {
			t.Errorf("value %q: got %q, want %q", value, got, want)
		}
	}
}

func TestValidateSecret(t *testing.T) {
	for secret, want := range map[string]string{
		"k3Y-0f_the.webhook!":            "",
		"short":                          "must have at least 16 characters",
		strings.Repeat("s", MaxSecret+1): "must have at most 256 characters",
		"has a space inside it":          "must be printable ASCII without spaces",
		"acentuação-não-vale":            "must be printable ASCII without spaces",
	} {
		if got := problem(func(e *errs.ValidationError) { ValidateSecret(e, "secret", secret) }); got != want {
			t.Errorf("secret %q: got %q, want %q", secret, got, want)
		}
	}
}
