package handler

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/gin-gonic/gin/binding"
	"github.com/go-playground/validator/v10"
	"github.com/raykavin/gobox/httpserver/respond"

	"github.com/raykavin/infra-lens/internal/adapter/outbound/eventbus"
	"github.com/raykavin/infra-lens/internal/domain/errs"
	"github.com/raykavin/infra-lens/internal/port"
	"github.com/raykavin/infra-lens/internal/usecase/account"
	"github.com/raykavin/infra-lens/internal/usecase/audit"
	authuc "github.com/raykavin/infra-lens/internal/usecase/auth"
	"github.com/raykavin/infra-lens/internal/usecase/credential"
	"github.com/raykavin/infra-lens/internal/usecase/delivery"
	"github.com/raykavin/infra-lens/internal/usecase/keyinstall"
	"github.com/raykavin/infra-lens/internal/usecase/platform"
	"github.com/raykavin/infra-lens/internal/usecase/push"
	"github.com/raykavin/infra-lens/internal/usecase/query"
	"github.com/raykavin/infra-lens/internal/usecase/rule"
	"github.com/raykavin/infra-lens/internal/usecase/server"
	settingsuc "github.com/raykavin/infra-lens/internal/usecase/settings"
	"github.com/raykavin/infra-lens/internal/usecase/user"
	"github.com/raykavin/infra-lens/internal/usecase/webhook"
)

// Handlers groups the API handlers and their use cases.
type Handlers struct {
	Servers     *server.Service
	Credentials *credential.Service
	Keys        *keyinstall.Service
	Query       *query.Service
	Audit       *audit.Recorder
	Hub         *eventbus.Hub
	// System returns the read-only operational view (config, collector).
	SystemInfo func(ctx context.Context) any
	// HealthCheck reports the process health and whether it is healthy.
	HealthCheck func(ctx context.Context) (report any, healthy bool)
	// Platform is the operations view of the platform itself.
	Platform *platform.Service
	Log      port.Logger
	Now      func() time.Time
	// Settings administers the operational settings; its collection
	// intervals also flag stale samples.
	Settings *settingsuc.Service
	// Account serves the signed-in user's own preferences.
	Account *account.Service
	// Webhooks manages the webhooks; Push the signed-in user's push devices.
	Webhooks *webhook.Service
	Push     *push.Service
	// Rules manages the notification rules; Deliveries is their history.
	Rules      *rule.Service
	Deliveries *delivery.Service
	// Keepalive is the SSE comment interval; the session is rechecked at each tick.
	Keepalive time.Duration
	// Auth signs users in and resolves their sessions; Users administers the accounts.
	Auth  *authuc.Service
	Users *user.Service
	// Cookies are the session cookie attributes.
	Cookies SessionCookies
}

// SessionCookies configures the session cookie.
type SessionCookies struct {
	Name, Domain, Path string
	Secure             bool
	SameSite           http.SameSite
}

var errorResolver = func() *respond.ErrorResolver {
	r := respond.NewErrorResolver()
	r.MustAddEntries(
		respond.Err{
			Err:     keyinstall.ErrOperationNotFound,
			Status:  404,
			Code:    "ERR_OPERATION_NOT_FOUND",
			Message: keyinstall.ErrOperationNotFound.Error(),
		},
		respond.Err{
			Err:     authuc.ErrInvalidCredentials,
			Status:  401,
			Code:    "ERR_INVALID_CREDENTIALS",
			Message: "Invalid username or password",
		},
		respond.Err{
			Err:     authuc.ErrDisabled,
			Status:  403,
			Code:    "ERR_ACCOUNT_DISABLED",
			Message: "This account is disabled",
		},
		respond.Err{
			Err:     authuc.ErrSetupDone,
			Status:  409,
			Code:    "ERR_SETUP_DONE",
			Message: "The administrator already exists; sign in",
		},
		respond.Err{
			Err:     user.ErrLastAdmin,
			Status:  409,
			Code:    "ERR_LAST_ADMIN",
			Message: user.ErrLastAdmin.Error(),
		},
		respond.Err{
			Err:     user.ErrOwnAccount,
			Status:  409,
			Code:    "ERR_OWN_ACCOUNT",
			Message: user.ErrOwnAccount.Error(),
		},
		respond.Err{
			Err:     errs.ErrNotFound,
			Status:  404,
			Code:    "ERR_NOT_FOUND",
			Message: "Resource not found",
		},
		respond.Err{
			Err:     credential.ErrInUse,
			Status:  409,
			Code:    "ERR_CREDENTIAL_IN_USE",
			Message: "The credential is associated with servers; change them first",
		},
		respond.Err{
			Err:     credential.ErrDisabled,
			Status:  409,
			Code:    "ERR_CREDENTIAL_DISABLED",
			Message: "The credential is disabled",
		},
		respond.Err{
			Err:     server.ErrHostKeyPending,
			Status:  409,
			Code:    "ERR_HOST_KEY_PENDING",
			Message: server.ErrHostKeyPending.Error(),
		},
		respond.Err{
			Err:     keyinstall.ErrHostKeyNotTrusted,
			Status:  409,
			Code:    "ERR_HOST_KEY_NOT_TRUSTED",
			Message: keyinstall.ErrHostKeyNotTrusted.Error(),
		},
		respond.Err{
			Err:     keyinstall.ErrRemovesOwnAccess,
			Status:  409,
			Code:    "ERR_REMOVES_OWN_ACCESS",
			Message: keyinstall.ErrRemovesOwnAccess.Error(),
		},
		respond.Err{
			Err:     settingsuc.ErrChanged,
			Status:  409,
			Code:    "ERR_SETTINGS_CHANGED",
			Message: "The settings were changed by someone else; reload them and apply your change again",
		},
		respond.Err{
			Err:     push.ErrTooManyDevices,
			Status:  409,
			Code:    "ERR_TOO_MANY_DEVICES",
			Message: "The push device limit was reached; revoke a device first",
		},
		respond.Err{
			Err:     push.ErrDisabled,
			Status:  422,
			Code:    "ERR_PUSH_DISABLED",
			Message: "Push notifications are not configured on this platform",
		},
		respond.Err{
			Err:     errs.ErrConflict,
			Status:  409,
			Code:    "ERR_CONFLICT",
			Message: "A record with the same name already exists",
		},
	)
	return r
}()

// fail maps an error to its response. Unknown errors are logged and
// answered with a generic 500, never with their text.
func (h *Handlers) fail(c *gin.Context, err error) {
	var v *errs.ValidationError
	if errors.As(err, &v) {
		out := make([]respond.APIError, 0, len(v.Fields))
		for _, f := range v.Fields {
			out = append(out, fieldError(f.Field, f.Message))
		}
		respond.BadRequest(c, out...)
		return
	}
	if apiErr, status, ok := errorResolver.Resolve(err); ok && status < 500 {
		respond.Error(c, status, apiErr)
		return
	}
	if errors.Is(err, context.Canceled) && c.Request.Context().Err() != nil {
		return // client went away
	}
	h.Log.WithError(err).WithField("path", c.FullPath()).Error("request failed")
	respond.InternalServerError(c)
}

func fieldError(field, msg string) respond.APIError {
	return respond.NewError("invalid_field", msg, map[string]string{"field": field})
}

var registerOnce sync.Once

// RegisterValidation makes validation errors report JSON field names.
func RegisterValidation() {
	registerOnce.Do(func() {
		v, ok := binding.Validator.Engine().(*validator.Validate)
		if !ok {
			return
		}
		v.RegisterTagNameFunc(func(f reflect.StructField) string {
			for _, tag := range []string{"json", "form"} {
				if name, _, _ := strings.Cut(f.Tag.Get(tag), ","); name != "" && name != "-" {
					return name
				}
			}
			return f.Name
		})
	})
}

// bind decodes and validates the body (or the query for GET); it answers
// 400 itself and returns false on failure.
func bind(c *gin.Context, dst any) bool {
	var err error
	if c.Request.Method == "GET" {
		err = c.ShouldBindQuery(dst)
	} else {
		err = c.ShouldBindJSON(dst)
	}
	if err == nil {
		return true
	}
	var ve validator.ValidationErrors
	if !errors.As(err, &ve) {
		respond.BadRequest(c, respond.NewError("invalid_body", "The request body is malformed or has a field of the wrong type"))
		return false
	}
	out := make([]respond.APIError, 0, len(ve))
	for _, fe := range ve {
		_, field, _ := strings.Cut(fe.Namespace(), ".")
		out = append(out, fieldError(field, validationMessage(fe)))
	}
	respond.BadRequest(c, out...)
	return false
}

func validationMessage(fe validator.FieldError) string {
	list := fe.Kind() == reflect.Slice || fe.Kind() == reflect.Map
	switch fe.Tag() {
	case "required":
		return "is required"
	case "max":
		if list {
			return "must have at most " + fe.Param() + " items"
		}
		if fe.Kind() == reflect.String {
			return "must have at most " + fe.Param() + " characters"
		}
		return "must be at most " + fe.Param()
	case "min":
		if list {
			return "must have at least " + fe.Param() + " items"
		}
		return "must be at least " + fe.Param()
	case "oneof":
		return "must be one of: " + strings.ReplaceAll(fe.Param(), " ", ", ")
	default:
		return "is invalid"
	}
}

// id parses the :id parameter; it answers 404 itself on failure.
func id(c *gin.Context) (uint, bool) {
	n, err := strconv.ParseUint(c.Param("id"), 10, 32)
	if err != nil || n == 0 {
		respond.NotFound(c, respond.NewError("ERR_NOT_FOUND", fmt.Sprintf("Invalid identifier %q", c.Param("id"))))
		return 0, false
	}
	return uint(n), true
}

func (h *Handlers) interval() time.Duration { return h.Settings.Current().Monitoring.CollectInterval }

func (h *Handlers) dockerInterval() time.Duration { return h.Settings.Current().Docker.CollectInterval }
