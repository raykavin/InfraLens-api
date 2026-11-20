package notification

import (
	"strings"
	"testing"

	"github.com/raykavin/infra-lens/internal/domain/errs"
)

func TestValidateToken_RequiresABoundedTokenWithoutSpaces(t *testing.T) {
	for name, tc := range map[string]struct {
		token string
		ok    bool
	}{
		"fcm token": {"cQ3x9:APA91bH-abc_DEF", true},
		"empty":     {"", false},
		"too long":  {strings.Repeat("a", MaxTokenLength+1), false},
		"spaces":    {"abc def", false},
		"newline":   {"abc\ndef", false},
	} {
		v := &errs.ValidationError{}
		ValidateToken(v, "token", tc.token)
		if (v.OrNil() == nil) != tc.ok {
			t.Errorf("%s: valid=%v, want %v", name, v.OrNil() == nil, tc.ok)
		}
	}
}

func TestPushActions_OpenTheAlertAndItsServer(t *testing.T) {
	alert, server := uint(12), uint(7)
	got := PushActions(&alert, &server)
	if len(got) != 2 || got[0].URL != "/alerts?alerta=12" || got[1].URL != "/servers/7" ||
		got[0].Title != "Ver alerta" || got[1].Title != "Ver servidor" {
		t.Fatalf("actions %+v", got)
	}
	if got := PushActions(nil, nil); len(got) != 0 {
		t.Fatalf("actions without an alert or server: %+v", got)
	}
}
