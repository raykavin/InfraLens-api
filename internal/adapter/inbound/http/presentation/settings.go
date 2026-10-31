package presentation

import (
	"time"

	"github.com/raykavin/infra-lens/internal/domain/access"
	"github.com/raykavin/infra-lens/internal/dto"
	"github.com/raykavin/infra-lens/internal/port"
	"github.com/raykavin/infra-lens/internal/usecase/account"
	settingsuc "github.com/raykavin/infra-lens/internal/usecase/settings"
)

// Settings maps a set of operational settings.
func Settings(v settingsuc.View) dto.Settings {
	return dto.Settings{
		Fields: Map(v.Fields, func(f settingsuc.FieldView) dto.SettingField {
			return dto.SettingField{
				Key:       f.Key,
				Unit:      string(f.Unit),
				PerServer: f.PerServer,
				Value:     f.Value,
				Inherited: f.Inherited,
				Override:  f.Override,
			}
		}),
		UpdatedAt: v.UpdatedAt,
		UpdatedBy: v.UpdatedBy,
		Problem:   v.Problem,
	}
}

// Preferences maps a user's preference document.
func Preferences(p account.Preferences) dto.Preferences {
	values := p.Values
	if values == nil {
		values = port.Preferences{}
	}
	return dto.Preferences{
		Values:    values,
		UpdatedAt: p.UpdatedAt,
	}
}

// AccessCatalog lists the built-in profiles, their permissions and the SSO
// roles mapped to each one.
func AccessCatalog(issuer, rolesClaim string, revalidate time.Duration, m access.Mapping) dto.AccessCatalog {
	out := dto.AccessCatalog{
		Issuer:            issuer,
		RolesClaim:        rolesClaim,
		RevalidateSeconds: revalidate.Seconds(),
	}
	for _, p := range access.Profiles {
		out.Profiles = append(out.Profiles, dto.AccessProfile{
			ID:          string(p),
			Permissions: Map(access.PermissionsOf(p), func(x access.Permission) string { return string(x) }),
			SSORoles:    append([]string{}, m[p]...),
		})
	}
	return out
}
