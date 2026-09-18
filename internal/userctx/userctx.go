package userctx

import "context"

type ctxKey struct{}

// Actor is the authenticated user behind a request.
type Actor struct {
	UserID uint
	Name   string
}

// WithActor returns a copy of ctx carrying the actor.
func WithActor(ctx context.Context, a Actor) context.Context {
	return context.WithValue(ctx, ctxKey{}, a)
}

// ActorFrom returns the actor carried by ctx, if any (none for background work).
func ActorFrom(ctx context.Context) (Actor, bool) {
	a, ok := ctx.Value(ctxKey{}).(Actor)
	return a, ok
}
