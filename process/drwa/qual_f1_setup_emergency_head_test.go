package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

type f1EmergencyReader struct {
	head *CurrentEmergencyHead
	err  error
	got  []byte
}

func (r *f1EmergencyReader) IsInterfaceNil() bool { return r == nil }
func (r *f1EmergencyReader) CurrentTokenEmergencyHead(token []byte) (*CurrentEmergencyHead, error) {
	r.got = bytes.Clone(token)
	token[0] = 0 // detached from the caller
	return r.head, r.err
}

func TestQualF1SetupEmergencyGuardRequiresExplicitCurrentInactiveTokenHead(t *testing.T) {
	token := []byte("TOKEN-abcdef")
	for _, name := range []string{"inactive", "active even with empty mask", "active with mask", "nonempty inactive",
		"holder scope", "unknown scope", "another token", "another subject", "missing", "unavailable"} {
		t.Run(name, func(t *testing.T) {
			r := &f1EmergencyReader{head: &CurrentEmergencyHead{Token: bytes.Clone(token), Subject: bytes.Clone(token),
				Scope: "TOKEN", MaskEmpty: true}}
			switch name {
			case "active even with empty mask":
				r.head.Active = true
			case "active with mask":
				r.head.Active, r.head.MaskEmpty = true, false
			case "nonempty inactive":
				r.head.MaskEmpty = false
			case "holder scope":
				r.head.Scope = "HOLDER"
			case "unknown scope":
				r.head.Scope = ""
			case "another token":
				r.head.Token = []byte("OTHER-abcdef")
			case "another subject":
				r.head.Subject = []byte("OTHER-abcdef")
			case "missing":
				r.head = nil
			case "unavailable":
				r.err = errors.New("native read unavailable")
			}
			before := bytes.Clone(token)
			v, err := NewSetupTokenEmergencyVerifier(r)
			require.NoError(t, err)
			require.False(t, v.IsInterfaceNil())
			err = v.VerifyTokenRestrictionInactive(token)
			if name == "inactive" {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, ErrSetupTransition)
			}
			require.Equal(t, before, token)
			require.Equal(t, before, r.got)
		})
	}
	v, err := NewSetupTokenEmergencyVerifier((*f1EmergencyReader)(nil))
	require.ErrorIs(t, err, ErrSetupTransition)
	require.Nil(t, v)
	require.True(t, v.IsInterfaceNil())
	require.ErrorIs(t, v.VerifyTokenRestrictionInactive(token), ErrSetupTransition)
	require.ErrorIs(t, (&SetupTokenEmergencyVerifier{}).VerifyTokenRestrictionInactive(token), ErrSetupTransition)
	v, err = NewSetupTokenEmergencyVerifier(&f1EmergencyReader{})
	require.NoError(t, err)
	require.ErrorIs(t, v.VerifyTokenRestrictionInactive(nil), ErrSetupTransition)
}
