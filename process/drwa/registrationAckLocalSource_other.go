//go:build !linux

package drwa

func (s *registrationLocalSource) authorizeRole(uint32, bool) (privateRegistrationRole, error) {
	return privateRegistrationRole{}, ErrRegistrationAckUnavailable
}

func (s *registrationLocalSource) authorizeOwningShard(uint32) error {
	return ErrRegistrationAckUnavailable
}
