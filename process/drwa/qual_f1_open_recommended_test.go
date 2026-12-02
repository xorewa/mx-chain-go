package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

type f1FenceReader struct {
	binding *SetupCurrentFenceBinding
	root    *SetupCurrentRootFence
	err     error
}

func (r *f1FenceReader) IsInterfaceNil() bool { return r == nil }
func (r *f1FenceReader) CurrentSetupFenceBinding([]byte) (*SetupCurrentFenceBinding, error) {
	return r.binding, r.err
}
func (r *f1FenceReader) CurrentSetupRootFence([]byte) (*SetupCurrentRootFence, error) {
	return r.root, r.err
}

func TestQualF1PendingOpenFence(t *testing.T) {
	token, hash, lineage := []byte("TOKEN-abcdef"), bytes.Repeat([]byte{1}, 32), []byte("lineage")
	good := func() *SetupCurrentFenceBinding {
		return &SetupCurrentFenceBinding{Token: token, CEBHash: hash, CEBEpoch: 1, PreparedOwnerAbsent: true, RecoveryFenceInactive: true, RootLineages: [][]byte{lineage}}
	}
	r := &f1FenceReader{binding: good(), root: &SetupCurrentRootFence{Lineage: lineage, Inactive: true}}
	v, err := NewSetupCurrentFenceVerifier(r, 2, 32)
	require.NoError(t, err)
	require.False(t, v.IsInterfaceNil())
	require.NoError(t, v.VerifyNoProhibitedOwnerOrFence(token, 1, hash))
	for _, change := range []func(*SetupCurrentFenceBinding){
		func(b *SetupCurrentFenceBinding) { b.Token = []byte("OTHER-abcdef") },
		func(b *SetupCurrentFenceBinding) { b.CEBEpoch = 2 },
		func(b *SetupCurrentFenceBinding) { b.CEBHash = make([]byte, 32) },
		func(b *SetupCurrentFenceBinding) { b.PreparedOwnerAbsent = false },
		func(b *SetupCurrentFenceBinding) { b.RecoveryFenceInactive = false },
		func(b *SetupCurrentFenceBinding) { b.RootLineages = nil },
		func(b *SetupCurrentFenceBinding) { b.RootLineages = [][]byte{lineage, lineage} },
		func(b *SetupCurrentFenceBinding) { b.RootLineages = [][]byte{nil} },
		func(b *SetupCurrentFenceBinding) { b.RootLineages = [][]byte{make([]byte, 33)} },
		func(b *SetupCurrentFenceBinding) { b.RootLineages = [][]byte{lineage, lineage, lineage} },
	} {
		r.binding = good()
		change(r.binding)
		require.ErrorIs(t, v.VerifyNoProhibitedOwnerOrFence(token, 1, hash), ErrSetupOpenFence)
	}
	r.binding = good()
	for _, root := range []*SetupCurrentRootFence{nil, {Lineage: lineage}, {Lineage: []byte("other"), Inactive: true}} {
		r.root = root
		require.ErrorIs(t, v.VerifyNoProhibitedOwnerOrFence(token, 1, hash), ErrSetupOpenFence)
	}
	r.binding.RootLineages = [][]byte{}
	require.NoError(t, v.VerifyNoProhibitedOwnerOrFence(token, 1, hash), "explicit, owner-established empty roster")
	r.err = errors.New("unavailable")
	require.Error(t, v.VerifyNoProhibitedOwnerOrFence(token, 1, hash))
	r.err = nil
	r.binding = nil
	require.Error(t, v.VerifyNoProhibitedOwnerOrFence(token, 1, hash))
	require.Error(t, v.VerifyNoProhibitedOwnerOrFence(nil, 1, hash))
	require.Error(t, v.VerifyNoProhibitedOwnerOrFence(token, 0, hash))
	require.Error(t, v.VerifyNoProhibitedOwnerOrFence(token, 1, nil))
	var none *SetupCurrentFenceVerifier
	require.True(t, none.IsInterfaceNil())
	require.Error(t, none.VerifyNoProhibitedOwnerOrFence(token, 1, hash))
	_, err = NewSetupCurrentFenceVerifier(nil, 2, 32)
	require.Error(t, err)
	_, err = NewSetupCurrentFenceVerifier(r, 0, 32)
	require.Error(t, err)
	_, err = NewSetupCurrentFenceVerifier(r, 2, 0)
	require.Error(t, err)
}

type f1EmergencyOwner struct {
	admission *SetupEmergencyInitializationAdmission
	head      *CurrentEmergencyHead
	err       error
	writes    int
}

func (o *f1EmergencyOwner) IsInterfaceNil() bool { return o == nil }
func (o *f1EmergencyOwner) CurrentTokenEmergencyHead([]byte) (*CurrentEmergencyHead, error) {
	return o.head, o.err
}
func (o *f1EmergencyOwner) FirstTokenHeadAdmission([]byte) (*SetupEmergencyInitializationAdmission, error) {
	return o.admission, o.err
}
func (o *f1EmergencyOwner) InitializeFirstTokenHead(token []byte, _ uint64, _ []byte) error {
	if o.head != nil {
		return ErrSetupTransition
	}
	o.head = &CurrentEmergencyHead{Token: bytes.Clone(token), Subject: bytes.Clone(token), Scope: "TOKEN", MaskEmpty: true}
	o.writes++
	return nil
}

func TestQualF1PendingEmergencyInitialization(t *testing.T) {
	token, hash := []byte("TOKEN-abcdef"), bytes.Repeat([]byte{1}, 32)
	o := &f1EmergencyOwner{}
	i, err := NewSetupEmergencyInitializer(o)
	require.NoError(t, err)
	v, err := NewSetupTokenEmergencyVerifier(o)
	require.NoError(t, err)
	require.Error(t, v.VerifyTokenRestrictionInactive(token))
	require.Error(t, i.Initialize(token, 1, hash))
	require.Zero(t, o.writes)
	good := func() *SetupEmergencyInitializationAdmission {
		return &SetupEmergencyInitializationAdmission{Token: token, CEBHash: hash, CEBEpoch: 1, NeverEstablished: true, NoPendingSuccessor: true}
	}
	for _, change := range []func(*SetupEmergencyInitializationAdmission){
		func(a *SetupEmergencyInitializationAdmission) { a.NeverEstablished = false },
		func(a *SetupEmergencyInitializationAdmission) { a.NoPendingSuccessor = false },
		func(a *SetupEmergencyInitializationAdmission) { a.CEBEpoch = 2 },
		func(a *SetupEmergencyInitializationAdmission) { a.CEBHash = make([]byte, 32) },
		func(a *SetupEmergencyInitializationAdmission) { a.Token = []byte("OTHER-abcdef") },
	} {
		o.admission = good()
		change(o.admission)
		require.Error(t, i.Initialize(token, 1, hash))
		require.Zero(t, o.writes)
	}
	o.admission = good()
	o.head = &CurrentEmergencyHead{Token: token, Subject: token, Scope: "TOKEN", Active: true}
	require.Error(t, i.Initialize(token, 1, hash))
	require.True(t, o.head.Active)
	require.Zero(t, o.writes)
	o.head = nil
	require.NoError(t, i.Initialize(token, 1, hash))
	require.Equal(t, 1, o.writes)
	require.NoError(t, v.VerifyTokenRestrictionInactive(token))
	require.Error(t, i.Initialize(token, 1, hash))
	require.Equal(t, 1, o.writes)
	o.err = errors.New("owner unavailable")
	require.Error(t, i.Initialize(token, 1, hash))
	require.Error(t, i.Initialize(token, 2, hash))
	require.Error(t, i.Initialize(nil, 1, hash))
	require.Error(t, i.Initialize(token, 1, nil))
	var none *SetupEmergencyInitializer
	require.Error(t, none.Initialize(token, 1, hash))
	_, err = NewSetupEmergencyInitializer(nil)
	require.Error(t, err)
}
