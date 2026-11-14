package postgres

import (
	"context"

	"github.com/raykavin/gobox/pagination"

	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/port"
)

// NotificationRuleRepository implements port.NotificationRuleRepository.
type NotificationRuleRepository struct{ *DB }

var _ port.NotificationRuleRepository = NotificationRuleRepository{}

type ruleWebhook struct {
	RuleID    uint `gorm:"primaryKey;autoIncrement:false"`
	WebhookID uint `gorm:"primaryKey;autoIncrement:false"`
}

func (ruleWebhook) TableName() string { return "notification_rule_webhooks" }

type ruleUser struct {
	RuleID uint `gorm:"primaryKey;autoIncrement:false"`
	UserID uint `gorm:"primaryKey;autoIncrement:false"`
}

func (ruleUser) TableName() string { return "notification_rule_users" }

func (r NotificationRuleRepository) Create(ctx context.Context, rule *entity.NotificationRule) error {
	return r.RunInTransaction(ctx, func(ctx context.Context) error {
		if err := r.conn(ctx).Create(rule).Error; err != nil {
			return mapErr(err)
		}
		return r.saveLinks(ctx, rule)
	})
}

func (r NotificationRuleRepository) Update(ctx context.Context, rule *entity.NotificationRule) error {
	return r.RunInTransaction(ctx, func(ctx context.Context) error {
		if err := r.conn(ctx).Save(rule).Error; err != nil {
			return mapErr(err)
		}
		if err := r.conn(ctx).Where("rule_id = ?", rule.ID).Delete(&ruleWebhook{}).Error; err != nil {
			return mapErr(err)
		}
		if err := r.conn(ctx).Where("rule_id = ?", rule.ID).Delete(&ruleUser{}).Error; err != nil {
			return mapErr(err)
		}
		return r.saveLinks(ctx, rule)
	})
}

func (r NotificationRuleRepository) saveLinks(ctx context.Context, rule *entity.NotificationRule) error {
	if len(rule.WebhookIDs) > 0 {
		rows := make([]ruleWebhook, len(rule.WebhookIDs))
		for i, id := range rule.WebhookIDs {
			rows[i] = ruleWebhook{
				RuleID:    rule.ID,
				WebhookID: id,
			}
		}
		if err := r.conn(ctx).Create(&rows).Error; err != nil {
			return mapErr(err)
		}
	}
	if len(rule.UserIDs) > 0 {
		rows := make([]ruleUser, len(rule.UserIDs))
		for i, id := range rule.UserIDs {
			rows[i] = ruleUser{
				RuleID: rule.ID,
				UserID: id,
			}
		}
		if err := r.conn(ctx).Create(&rows).Error; err != nil {
			return mapErr(err)
		}
	}
	return nil
}

// withLinks loads the associations of the rules.
func (r NotificationRuleRepository) withLinks(ctx context.Context, rules []entity.NotificationRule) error {
	if len(rules) == 0 {
		return nil
	}
	ids := make([]uint, len(rules))
	byID := make(map[uint]*entity.NotificationRule, len(rules))
	for i := range rules {
		ids[i] = rules[i].ID
		byID[rules[i].ID] = &rules[i]
	}
	var ws []ruleWebhook
	if err := r.conn(ctx).Where("rule_id IN ?", ids).Order("webhook_id").Find(&ws).Error; err != nil {
		return mapErr(err)
	}
	for _, w := range ws {
		byID[w.RuleID].WebhookIDs = append(byID[w.RuleID].WebhookIDs, w.WebhookID)
	}
	var us []ruleUser
	if err := r.conn(ctx).Where("rule_id IN ?", ids).Order("user_id").Find(&us).Error; err != nil {
		return mapErr(err)
	}
	for _, u := range us {
		byID[u.RuleID].UserIDs = append(byID[u.RuleID].UserIDs, u.UserID)
	}
	return nil
}

func (r NotificationRuleRepository) GetByID(ctx context.Context, id uint) (*entity.NotificationRule, error) {
	var rule entity.NotificationRule
	if err := r.conn(ctx).First(&rule, id).Error; err != nil {
		return nil, mapErr(err)
	}
	list := []entity.NotificationRule{rule}
	if err := r.withLinks(ctx, list); err != nil {
		return nil, err
	}
	return &list[0], nil
}

func (r NotificationRuleRepository) Search(ctx context.Context, query string, page pagination.Page) (pagination.Result[entity.NotificationRule], error) {
	page = normalize(page)
	q := r.conn(ctx).Model(&entity.NotificationRule{})
	if query != "" {
		t := likeTerm(query)
		q = q.Where("(name ILIKE ?"+likeEscape+" OR description ILIKE ?"+likeEscape+")", t, t)
	}
	var list []entity.NotificationRule
	var total int64
	sorts := []pagination.Sort{{
		Field:     "lower(name)",
		Direction: pagination.Asc,
	}, {
		Field:     "id",
		Direction: pagination.Asc,
	}}
	if err := q.Scopes(pagination.Scope(pagination.NewQuery(page, nil, sorts), &total)).Find(&list).Error; err != nil {
		return pagination.Result[entity.NotificationRule]{}, mapErr(err)
	}
	if err := r.withLinks(ctx, list); err != nil {
		return pagination.Result[entity.NotificationRule]{}, err
	}
	return pagination.NewResult(list, int(total), page), nil
}

func (r NotificationRuleRepository) Delete(ctx context.Context, id uint) error {
	res := r.conn(ctx).Delete(&entity.NotificationRule{}, id)
	if res.Error == nil && res.RowsAffected == 0 {
		return mapErr(gormNotFound)
	}
	return mapErr(res.Error)
}

func (r NotificationRuleRepository) ListEnabled(ctx context.Context) ([]entity.NotificationRule, error) {
	var list []entity.NotificationRule
	if err := r.conn(ctx).Where("enabled").Order("id").Find(&list).Error; err != nil {
		return nil, mapErr(err)
	}
	return list, r.withLinks(ctx, list)
}
