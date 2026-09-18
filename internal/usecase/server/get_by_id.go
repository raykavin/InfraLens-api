package server

import (
	"context"

	"github.com/raykavin/infra-lens/internal/domain/entity"
)

// Detail is everything the server page shows, without secrets.
type Detail struct {
	Server        entity.Server
	Status        *entity.ServerStatus
	Stale         bool
	Filesystems   []entity.FilesystemSample
	Disks         []entity.DiskIOSample
	Interfaces    []entity.NetSample
	Installations []entity.KeyInstallation
	Recent        []entity.Collection
}

// Get returns a server with its current state. Reading it never triggers
// an SSH connection.
func (s *Service) Get(ctx context.Context, id uint) (*Detail, error) {
	srv, err := s.Servers.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}
	st, err := s.Statuses.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	fs, err := s.Collections.LatestFilesystems(ctx, id)
	if err != nil {
		return nil, err
	}
	disks, nets, err := s.Collections.LatestIO(ctx, id)
	if err != nil {
		return nil, err
	}
	installs, err := s.Installs.ListByServer(ctx, id)
	if err != nil {
		return nil, err
	}
	recent, err := s.Collections.Recent(ctx, id, 20)
	if err != nil {
		return nil, err
	}
	return &Detail{
		Server:        *srv,
		Status:        st,
		Stale:         IsStale(st, s.Now(), s.Settings.Current().Monitoring.CollectInterval),
		Filesystems:   fs,
		Disks:         disks,
		Interfaces:    nets,
		Installations: installs,
		Recent:        recent,
	}, nil
}
