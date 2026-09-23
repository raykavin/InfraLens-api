package monitoring

import "github.com/raykavin/infra-lens/internal/port"

// nopLogger is a hand-written port.Logger double.
type nopLogger struct{}

func (l nopLogger) WithField(string, any) port.Logger     { return l }
func (l nopLogger) WithFields(map[string]any) port.Logger { return l }
func (l nopLogger) WithError(error) port.Logger           { return l }
func (nopLogger) Print(...any)                            {}
func (nopLogger) Debug(...any)                            {}
func (nopLogger) Info(...any)                             {}
func (nopLogger) Warn(...any)                             {}
func (nopLogger) Error(...any)                            {}
func (nopLogger) Fatal(...any)                            {}
func (nopLogger) Panic(...any)                            {}
func (nopLogger) Printf(string, ...any)                   {}
func (nopLogger) Debugf(string, ...any)                   {}
func (nopLogger) Infof(string, ...any)                    {}
func (nopLogger) Warnf(string, ...any)                    {}
func (nopLogger) Errorf(string, ...any)                   {}
func (nopLogger) Fatalf(string, ...any)                   {}
func (nopLogger) Panicf(string, ...any)                   {}
