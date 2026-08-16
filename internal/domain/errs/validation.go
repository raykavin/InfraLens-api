package errs

import "strings"

// FieldError is one invalid input field (JSON field name).
type FieldError struct {
	Field   string
	Message string
}

// ValidationError collects field errors; errors.Is(err, ErrValidation)
// matches it.
type ValidationError struct {
	Fields []FieldError
}

// Add records an invalid field.
func (e *ValidationError) Add(field, message string) {
	e.Fields = append(e.Fields, FieldError{
		Field:   field,
		Message: message,
	})
}

// OrNil returns e when it has fields, nil otherwise.
func (e *ValidationError) OrNil() error {
	if len(e.Fields) == 0 {
		return nil
	}
	return e
}

func (e *ValidationError) Error() string {
	parts := make([]string, len(e.Fields))
	for i, f := range e.Fields {
		parts[i] = f.Field + ": " + f.Message
	}
	return "invalid input: " + strings.Join(parts, "; ")
}

// Is makes errors.Is(err, ErrValidation) true.
func (e *ValidationError) Is(target error) bool { return target == ErrValidation }

// Invalid builds a single-field validation error.
func Invalid(field, message string) error {
	return &ValidationError{Fields: []FieldError{{
		Field:   field,
		Message: message,
	}}}
}
