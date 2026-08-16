package errs

import "errors"

// Cross-cutting domain sentinels mapped to HTTP statuses by the handlers.
var (
	ErrNotFound   = errors.New("record not found")
	ErrConflict   = errors.New("record already exists")
	ErrValidation = errors.New("invalid input")
)
