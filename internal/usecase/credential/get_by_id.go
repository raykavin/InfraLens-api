package credential

import "context"

// Get returns a credential with the servers using it and its
// installations.
func (s *Service) Get(ctx context.Context, id uint) (*Detail, error) {
	c, err := s.Repo.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}
	servers, err := s.Servers.ListByCredential(ctx, id)
	if err != nil {
		return nil, err
	}
	installs, err := s.Installs.ListByCredential(ctx, id)
	if err != nil {
		return nil, err
	}
	return &Detail{
		Credential:    *c,
		Servers:       servers,
		Installations: installs,
	}, nil
}
