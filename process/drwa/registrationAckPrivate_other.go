//go:build !linux

package drwa

type RegistrationAckPrivateListener struct{}

func (s *RegistrationAckWitnessService) StartPrivateRegistrationAckListener() (*RegistrationAckPrivateListener, error) {
	return nil, nil
}

func (s *RegistrationAckPrivateListener) Close() error { return nil }
