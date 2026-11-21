package bridge

import (
	"errors"
	"regexp"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

var abiVersionIDPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)

type RuntimeABIState struct {
	InstanceID string
	Epoch      uint64
	Revision   uint64
	GeoVersion string
}

func ValidateRuntimeABIGeoVersion(id string) error {
	if !abiVersionIDPattern.MatchString(id) {
		return status.Error(codes.InvalidArgument, "invalid Geo version identifier")
	}
	return nil
}

func (s *Runtime) StateForABI() (RuntimeABIState, error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return RuntimeABIState{}, status.Error(codes.Unavailable, "runtime closed")
	}
	router := s.router
	instance := s.instance
	s.mu.Unlock()
	if router == nil || instance == "" {
		return RuntimeABIState{}, errors.New("runtime state unavailable")
	}
	epoch, revision, geoVersion, live := router.RouteGeoState()
	if !live {
		return RuntimeABIState{}, status.Error(codes.Unavailable, "router closed")
	}
	if err := ValidateRuntimeABIGeoVersion(geoVersion); err != nil {
		return RuntimeABIState{}, err
	}
	return RuntimeABIState{
		InstanceID: instance,
		Epoch:      epoch,
		Revision:   revision,
		GeoVersion: geoVersion,
	}, nil
}
