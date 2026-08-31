package postgres

import (
	"context"

	"github.com/raykavin/gobox/pagination"

	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/port"
)

// CredentialRepository implements port.CredentialRepository.
type CredentialRepository struct{ *DB }

var _ port.CredentialRepository = CredentialRepository{}

func (r CredentialRepository) Create(ctx context.Context, c *entity.Credential) error {
	return mapErr(r.conn(ctx).Create(c).Error)
}

func (r CredentialRepository) Update(ctx context.Context, c *entity.Credential) error {
	return mapErr(r.conn(ctx).Save(c).Error)
}

func (r CredentialRepository) GetByID(ctx context.Context, id uint) (*entity.Credential, error) {
	var c entity.Credential
	if err := r.conn(ctx).First(&c, id).Error; err != nil {
		return nil, mapErr(err)
	}
	return &c, nil
}

func (r CredentialRepository) Search(ctx context.Context, f port.CredentialFilter, page pagination.Page) (pagination.Result[port.CredentialListItem], error) {
	page = normalize(page)
	q := r.conn(ctx).Model(&entity.Credential{})
	if f.Query != "" {
		t := likeTerm(f.Query)
		q = q.Where("(name ILIKE ?"+likeEscape+" OR description ILIKE ?"+likeEscape+" OR fingerprint ILIKE ?"+likeEscape+")", t, t, t)
	}
	if f.Status != "" {
		q = q.Where("status = ?", f.Status)
	}
	var creds []entity.Credential
	var total int64
	sorts := []pagination.Sort{{
		Field:     "lower(name)",
		Direction: pagination.Asc,
	}, {
		Field:     "id",
		Direction: pagination.Asc,
	}}
	if err := q.Scopes(pagination.Scope(pagination.NewQuery(page, nil, sorts), &total)).Find(&creds).Error; err != nil {
		return pagination.Result[port.CredentialListItem]{}, mapErr(err)
	}
	ids := make([]uint, len(creds))
	for i, c := range creds {
		ids[i] = c.ID
	}
	var counts []struct {
		CredentialID uint
		N            int
	}
	err := r.conn(ctx).Model(&entity.Server{}).Select("credential_id, count(*) AS n").
		Where("credential_id IN ?", ids).Group("credential_id").Scan(&counts).Error
	if err != nil {
		return pagination.Result[port.CredentialListItem]{}, mapErr(err)
	}
	byID := map[uint]int{}
	for _, c := range counts {
		byID[c.CredentialID] = c.N
	}
	items := make([]port.CredentialListItem, len(creds))
	for i, c := range creds {
		items[i] = port.CredentialListItem{
			Credential:  c,
			ServerCount: byID[c.ID],
		}
	}
	return pagination.NewResult(items, int(total), page), nil
}

// Delete soft-deletes the credential; the encrypted key stays until the
// row is purged, but the platform can no longer load it.
func (r CredentialRepository) Delete(ctx context.Context, id uint) error {
	res := r.conn(ctx).Delete(&entity.Credential{}, id)
	if res.Error == nil && res.RowsAffected == 0 {
		return mapErr(gormNotFound)
	}
	return mapErr(res.Error)
}
