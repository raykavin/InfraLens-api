package delivery

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/raykavin/infra-lens/internal/domain/access"
	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/domain/errs"
	"github.com/raykavin/infra-lens/internal/domain/notification"
	vo "github.com/raykavin/infra-lens/internal/domain/valueobject"
	"github.com/raykavin/infra-lens/internal/port"
)

// message is one notification to fan out: an alert event or a reminder.
type message struct {
	typ        string // notification.Event*
	key        string // unique per notification; also the envelope id
	alert      *entity.Alert
	eventID    *uint64
	severity   vo.Severity
	previous   vo.Severity // escalated and lowered only
	value      float64
	threshold  float64
	resolvedAt *time.Time
	trigger    notification.Trigger
	at         time.Time
}

// Dispatch turns the queued alert transitions into deliveries, one
// transaction per transition: its deliveries and the removal of its outbox
// row commit together. A crash repeats the transition, and the delivery
// keys keep the repetition from creating anything twice.
func (s *Service) Dispatch(ctx context.Context) (int, error) {
	rules, err := s.Rules.ListEnabled(ctx)
	if err != nil {
		return 0, err
	}
	created := 0
	defer func() {
		if created > 0 {
			s.changed(s.Now())
		}
	}()
	for {
		found, n := false, 0
		err := s.Tx.RunInTransaction(ctx, func(ctx context.Context) error {
			items, err := s.Repo.ClaimOutbox(ctx, 1)
			if err != nil || len(items) == 0 {
				return err
			}
			found = true
			ds, err := s.plan(ctx, items[0].AlertEventID, rules)
			if err != nil {
				return err
			}
			if n, err = s.Repo.Insert(ctx, ds); err != nil {
				return err
			}
			return s.Repo.DeleteOutbox(ctx, []uint64{items[0].ID})
		})
		if err != nil || !found {
			return created, err
		}
		created += n
	}
}

// plan builds the deliveries of one alert event.
func (s *Service) plan(ctx context.Context, eventID uint64, rules []entity.NotificationRule) ([]entity.NotificationDelivery, error) {
	if len(rules) == 0 {
		return nil, nil
	}
	ev, err := s.Alerts.GetEvent(ctx, eventID)
	if err != nil {
		return nil, ignoreNotFound(err)
	}
	a, err := s.Alerts.GetByID(ctx, ev.AlertID)
	if err != nil {
		return nil, ignoreNotFound(err)
	}
	typ, ok := notification.EventType(ev.Event, a.Resolution)
	if !ok {
		return nil, nil
	}
	history, err := s.Alerts.Events(ctx, a.ID)
	if err != nil {
		return nil, err
	}
	peak, previous := ev.Severity, vo.SeverityNone
	for _, h := range history {
		if h.ID == ev.ID {
			break
		}
		previous = h.Severity
		if !notification.AtLeast(peak, h.Severity) {
			peak = h.Severity
		}
	}
	t, err := s.trigger(ctx, a, typ, ev.Severity, peak)
	if err != nil {
		return nil, err
	}
	t.Previous = previous
	m := message{
		typ:       typ,
		key:       fmt.Sprintf("event:%d", ev.ID),
		alert:     a,
		eventID:   &ev.ID,
		severity:  ev.Severity,
		value:     ev.Value,
		threshold: ev.Threshold,
		trigger:   t,
		at:        ev.OccurredAt,
	}
	var only map[string]bool
	switch typ {
	case notification.EventAlertEscalated:
		m.previous = previous
	case notification.EventAlertLowered, notification.EventAlertResolved:
		if typ == notification.EventAlertLowered {
			m.previous = previous
		} else {
			m.resolvedAt = &ev.OccurredAt
		}
		// Good news goes only where the bad news went.
		targets, err := s.Repo.NotifiedTargets(ctx, a.ID)
		if err != nil {
			return nil, err
		}
		only = make(map[string]bool, len(targets))
		for _, target := range targets {
			only[target] = true
		}
	}
	var matched []entity.NotificationRule
	for _, r := range rules {
		if !notification.Matches(r, t) {
			continue
		}
		if r.CooldownSeconds > 0 && notification.Opens(r, t) {
			since := s.Now().Add(-time.Duration(r.CooldownSeconds) * time.Second)
			recent, err := s.Repo.RecentForRule(ctx, r.ID, a.ServerID, a.Kind, a.Resource, since)
			if err != nil {
				return nil, err
			}
			if recent {
				continue // the same condition opened again too soon (flapping)
			}
		}
		matched = append(matched, r)
	}
	return s.fanOut(ctx, m, matched, only)
}

// trigger describes an alert transition as rules see it.
func (s *Service) trigger(ctx context.Context, a *entity.Alert, typ string, severity, peak vo.Severity) (notification.Trigger, error) {
	t := notification.Trigger{
		Type:     typ,
		Kind:     a.Kind,
		Severity: severity,
		Peak:     peak,
		ServerID: a.ServerID,
	}
	if a.Server != nil {
		t.Tags = a.Server.Tags
	}
	if !a.Kind.IsDocker() {
		return t, nil
	}
	t.Container = notification.ContainerOf(a.Resource, "")
	if t.Container.Project == "" {
		return t, nil
	}
	// A Compose container's name is in the inventory, not in the alert.
	ref := port.IdentityRef{
		ServerID: a.ServerID,
		Key:      a.Resource,
	}
	latest, err := s.Containers.LatestByIdentity(ctx, []port.IdentityRef{ref})
	if err != nil {
		return t, err
	}
	if id, ok := latest[ref]; ok {
		c, err := s.Containers.GetByID(ctx, id)
		if err != nil {
			return t, ignoreNotFound(err)
		}
		t.Container.Name = c.Name
	}
	return t, nil
}

// dest is one destination of a notification and the rules sending there.
type dest struct {
	d     entity.NotificationDelivery
	rules entity.JSONList[entity.RuleRef]
}

// fanOut creates one delivery per destination of the rules: a destination
// several rules share gets one delivery naming them all, and a user gets
// one per browser. only, when set, limits the destinations to those
// listed. Past the storm limit of a destination, deliveries are recorded
// as suppressed and one notice of the suppression is queued instead.
func (s *Service) fanOut(ctx context.Context, m message, rules []entity.NotificationRule,
	only map[string]bool) ([]entity.NotificationDelivery, error) {
	dests := map[string]*dest{}
	var order []string
	use := func(target string, ref entity.RuleRef) bool {
		if only != nil && !only[target] {
			return false
		}
		if d, ok := dests[target]; ok {
			d.rules = append(d.rules, ref)
			return false
		}
		return true
	}
	webhooks := map[uint]*entity.Webhook{}
	users := map[uint]*recipient{}
	for _, r := range rules {
		ref := entity.RuleRef{
			ID:   r.ID,
			Name: r.Name,
		}
		for _, id := range r.WebhookIDs {
			target := webhookTarget(id)
			if !use(target, ref) {
				continue
			}
			w, err := s.webhook(ctx, webhooks, id)
			if err != nil {
				return nil, err
			}
			if w == nil || !w.Enabled {
				continue
			}
			dests[target] = &dest{
				rules: entity.JSONList[entity.RuleRef]{ref},
				d: entity.NotificationDelivery{
					Channel:     entity.ChannelWebhook,
					WebhookID:   &w.ID,
					Destination: w.Name,
					MaxAttempts: min(w.MaxAttempts, s.Settings.Current().Notifications.MaxAttempts),
				},
			}
			order = append(order, target)
		}
		for _, id := range r.UserIDs {
			u, err := s.recipient(ctx, users, id)
			if err != nil {
				return nil, err
			}
			if u == nil || !u.accepts(m.trigger) {
				continue
			}
			for _, sub := range u.subs {
				target := pushTarget(sub.ID)
				if !use(target, ref) {
					continue
				}
				label := sub.Label
				if label == "" {
					label = "navegador"
				}
				dests[target] = &dest{
					rules: entity.JSONList[entity.RuleRef]{ref},
					d: entity.NotificationDelivery{
						Channel:        entity.ChannelPush,
						SubscriptionID: &sub.ID,
						UserID:         &u.user.ID,
						Destination:    u.user.DisplayName() + " · " + label,
						MaxAttempts:    s.Settings.Current().Notifications.MaxAttempts,
					},
				}
				order = append(order, target)
			}
		}
	}

	now := s.Now()
	window := now.Truncate(notification.StormWindow)
	out := make([]entity.NotificationDelivery, 0, len(order))
	for _, target := range order {
		x := dests[target]
		d := x.d
		d.Target, d.Rules, d.EventType = target, x.rules, m.typ
		d.DeliveryKey, d.PublicID = m.key+"|"+target, rand.Text()
		d.AlertID, d.AlertEventID, d.ServerID = &m.alert.ID, m.eventID, &m.alert.ServerID
		d.ServerName, d.Kind, d.Resource, d.Severity = serverName(m.alert), m.alert.Kind, m.alert.Resource, m.severity
		d.Status, d.NextAttemptAt, d.CreatedAt, d.UpdatedAt = entity.DeliveryPending, now, now, now
		var err error
		if d.Payload, err = payload(m, d); err != nil {
			return nil, err
		}
		if only != nil {
			// Good news is owed to a destination that got the problem: never
			// held back, and not counted against its window.
			out = append(out, d)
			continue
		}
		n, err := s.Repo.CountForTarget(ctx, target, window, window.Add(notification.StormWindow))
		if err != nil {
			return nil, err
		}
		if n < notification.StormLimit {
			out = append(out, d)
			continue
		}
		d.Status, d.CompletedAt = entity.DeliverySuppressed, &now
		notice, err := stormNotice(d, window, now)
		if err != nil {
			return nil, err
		}
		out = append(out, d, notice)
	}
	return out, nil
}

// payload is what every attempt of d sends: the webhook envelope, or the
// generic push notice (it may show on a locked screen).
func payload(m message, d entity.NotificationDelivery) ([]byte, error) {
	a := m.alert
	if d.Channel == entity.ChannelPush {
		return json.Marshal(notification.AlertNotice(m.typ, m.severity, a.ID))
	}
	tags := []string{}
	if a.Server != nil {
		tags = append(tags, a.Server.Tags...)
	}
	data := notification.AlertData{
		CorrelationID: notification.CorrelationID(a.ID),
		Alert: notification.AlertInfo{
			ID:               a.ID,
			Kind:             a.Kind,
			Resource:         a.Resource,
			Severity:         m.severity,
			PreviousSeverity: m.previous,
			Status:           entity.AlertOpen,
			Value:            m.value,
			Threshold:        m.threshold,
			Message:          a.Message,
			OpenedAt:         a.OpenedAt,
			ResolvedAt:       m.resolvedAt,
		},
		Server: notification.ServerInfo{
			ID:   a.ServerID,
			Name: serverName(a),
			Tags: tags,
		},
		Rules: d.Rules,
	}
	if m.resolvedAt != nil {
		data.Alert.Status = entity.AlertResolved
	}
	if a.Kind.IsDocker() && m.trigger.Container != (notification.ContainerRef{}) {
		c := m.trigger.Container
		data.Container = &c
	}
	return json.Marshal(notification.Envelope{
		Version:    notification.PayloadVersion,
		ID:         m.key,
		Type:       m.typ,
		OccurredAt: m.at,
		Data:       data,
	})
}

// stormNotice is the one notice of the window telling d's destination
// that notifications were held back.
func stormNotice(d entity.NotificationDelivery, window, now time.Time) (entity.NotificationDelivery, error) {
	n := d
	n.DeliveryKey = fmt.Sprintf("storm:%d|%s", window.Unix(), d.Target)
	n.PublicID, n.EventType = rand.Text(), notification.EventSuppressed
	n.AlertID, n.AlertEventID, n.ServerID = nil, nil, nil
	n.ServerName, n.Kind, n.Resource, n.Severity = "", "", "", ""
	n.Status, n.CompletedAt = entity.DeliveryPending, nil
	var err error
	if d.Channel == entity.ChannelPush {
		n.Payload, err = json.Marshal(notification.SuppressedNotice)
		return n, err
	}
	n.Payload, err = json.Marshal(notification.Envelope{
		Version:    notification.PayloadVersion,
		ID:         fmt.Sprintf("storm:%d", window.Unix()),
		Type:       notification.EventSuppressed,
		OccurredAt: now,
		Data: notification.SuppressedData{
			Message:     "Too many alert notifications for this destination: the rest of this window was held back. Check the platform for the current state.",
			WindowStart: window,
			WindowEnd:   window.Add(notification.StormWindow),
			Limit:       notification.StormLimit,
		},
	})
	return n, err
}

// recipient is a rule's user with what deciding their deliveries needs.
type recipient struct {
	user  *entity.User
	prefs notification.PushPreferences
	subs  []entity.PushSubscription
}

// accepts reports whether the user may and wants to receive t: an enabled
// account whose profile may see the alert (alerts:read, and
// containers:read for a container alert), with preferences asking for it.
func (r *recipient) accepts(t notification.Trigger) bool {
	profile, _ := access.ParseProfile(r.user.Profile)
	if r.user.Disabled() || !profile.Grants(access.AlertsRead) || (t.Kind.IsDocker() && !profile.Grants(access.ContainersRead)) {
		return false
	}
	return r.prefs.Wants(t)
}

// recipient loads a user once per notification; nil when unknown.
func (s *Service) recipient(ctx context.Context, cache map[uint]*recipient, id uint) (*recipient, error) {
	if r, ok := cache[id]; ok {
		return r, nil
	}
	u, err := s.Users.Get(ctx, id)
	if err != nil {
		cache[id] = nil
		return nil, ignoreNotFound(err)
	}
	doc, _, err := s.Preferences.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	subs, err := s.Push.ListByUser(ctx, id)
	if err != nil {
		return nil, err
	}
	r := &recipient{
		user:  u,
		prefs: pushPreferences(doc),
		subs:  subs,
	}
	cache[id] = r
	return r, nil
}

// webhook loads a webhook once per notification; nil when deleted.
func (s *Service) webhook(ctx context.Context, cache map[uint]*entity.Webhook, id uint) (*entity.Webhook, error) {
	if w, ok := cache[id]; ok {
		return w, nil
	}
	w, err := s.Webhooks.GetByID(ctx, id)
	if err != nil {
		cache[id] = nil
		return nil, ignoreNotFound(err)
	}
	cache[id] = w
	return w, nil
}

// pushPreferences reads the user's push choices from Minha conta.
func pushPreferences(doc port.Preferences) notification.PushPreferences {
	p := notification.DefaultPushPreferences
	var severity, recoveries string
	if json.Unmarshal(doc[notification.PrefPushMinSeverity], &severity) == nil && severity == string(vo.SeverityCritical) {
		p.MinSeverity = vo.SeverityCritical
	}
	if json.Unmarshal(doc[notification.PrefPushRecoveries], &recoveries) == nil && recoveries == "off" {
		p.Recoveries = false
	}
	return p
}

func serverName(a *entity.Alert) string {
	if a.Server != nil {
		return a.Server.Name
	}
	return ""
}

func ignoreNotFound(err error) error {
	if errors.Is(err, errs.ErrNotFound) {
		return nil
	}
	return err
}
