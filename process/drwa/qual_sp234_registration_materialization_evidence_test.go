package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

type sp234MaterializationReader struct {
	*sp233Roles
	record vm.DRWATokenAdminRecord
	err    error
}

func (r *sp234MaterializationReader) TokenAdminRecord([]byte) (vm.DRWATokenAdminRecord, error) {
	return r.record, r.err
}

// The readiness/ACK/funding owners and their restart use the same real stores
// as the E10 qualification. This case supplies a metachain record reader at
// that owner's interface; the separate factory-built test uses the native
// ESDT record reader for every family.
func TestQualSP234RegistrationMaterializationEvidence(t *testing.T) {
	token := []byte(sp232Token)
	family := []byte(core.FungibleESDT)
	require.ErrorIs(t, (*BurnForAllReadiness)(nil).VerifyRegistrationMaterialization(token, family), ErrInvalidTypeMaterialization)
	require.ErrorIs(t, (&BurnForAllReadiness{}).VerifyRegistrationMaterialization(token, family), ErrInvalidTypeMaterialization)
	w := sp233New(t, true)
	verify := func(want error, id, expected []byte) {
		t.Helper()
		root, journal := w.metaRoot(), w.meta.store.JournalLen()
		err := w.readiness.VerifyRegistrationMaterialization(id, expected)
		if want == nil {
			require.NoError(t, err)
		} else {
			require.ErrorIs(t, err, want)
		}
		require.Equal(t, root, w.metaRoot())
		require.Equal(t, journal, w.meta.store.JournalLen())
	}
	verify(ErrInvalidTypeMaterialization, []byte("not-token"), family)
	verify(ErrInvalidTypeMaterialization, token, []byte("unsupported"))
	verify(ErrBurnForAllNotReady, token, family)
	typeLegs, unsetLegs := w.open(string(family))
	verify(ErrInvalidTypeMaterialization, token, []byte(core.MetaESDT))
	// The role-only E10 reader cannot establish native type or manager.
	verify(ErrInvalidTypeMaterialization, token, family)
	reader := &sp234MaterializationReader{sp233Roles: w.roles,
		record: vm.DRWATokenAdminRecord{Owner: ReservedManagerAddress(), TokenType: bytes.Clone(family), CanAddSpecialRoles: true}}
	bind := func() {
		t.Helper()
		args := w.args()
		args.Roles = reader
		var err error
		w.readiness, err = NewBurnForAllReadiness(args)
		require.NoError(t, err)
	}
	bind()
	verify(ErrReservedManager, token, family)
	qualRecordPut(t, w.meta.store, []byte(reservedManagerKey), ReservedManagerAddress())
	reader.err = errors.New("native record unavailable")
	verify(reader.err, token, family)
	reader.err = nil
	want := reader.record
	reader.record.Owner = bytes.Repeat([]byte{9}, 32)
	verify(ErrInvalidTypeMaterialization, token, family)
	reader.record = want
	reader.record.TokenType = []byte(core.MetaESDT)
	verify(ErrInvalidTypeMaterialization, token, family)
	reader.record = want
	reader.record.CanChangeOwner = true
	verify(ErrInvalidTypeMaterialization, token, family)
	reader.record = want
	verify(ErrBurnForAllNotReady, token, family)
	for shard := uint32(0); shard < 3; shard++ {
		w.apply(shard, typeLegs[shard])
		w.apply(shard, unsetLegs[shard])
		verify(ErrBurnForAllNotReady, token, family)
		w.acknowledge(shard)
		if shard < 2 {
			verify(ErrBurnForAllNotReady, token, family)
		}
	}
	verify(nil, token, family)
	w.roles.granted[sp232Token] = true
	verify(ErrBurnForAllNotReady, token, family)
	w.roles.granted[sp232Token] = false

	// The persisted readiness and native manager parameter survive reconstruction
	// of the metachain owners. No cached successful read is used.
	w.restart()
	bind()
	verify(nil, token, family)
	w.dynamic = false
	bind()
	verify(ErrBurnForAllNotReady, token, family)
	w.dynamic = true
	bind()

	// A failed retained-record decode is never a materialization proof.
	key := append([]byte(burnReadinessPrefix), token...)
	raw := bytes.Clone(qualRegistryValue(t, w.meta.store, string(key)))
	qualRecordPut(t, w.meta.store, key, []byte("invalid-readiness-record"))
	verify(ErrInvalidTypeMaterialization, token, family)
	qualRecordPut(t, w.meta.store, key, raw)
	verify(nil, token, family)
}

// The historical typeless native result is the exact pre-flag result only.
// Even completed old ACKs must not be promoted to typed materialization.
func TestQualSP234RegistrationMaterializationTypeFlagBoundary(t *testing.T) {
	w := sp233New(t, false)
	token, family := []byte(sp232Token), []byte(core.SemiFungibleESDT)
	qualRecordPut(t, w.meta.store, []byte(reservedManagerKey), ReservedManagerAddress())
	reader := &sp234MaterializationReader{sp233Roles: w.roles,
		record: vm.DRWATokenAdminRecord{Owner: ReservedManagerAddress(), TokenType: bytes.Clone(family),
			CanAddSpecialRoles: true, CanTransferNFTCreateRole: true}}
	bind := func() {
		t.Helper()
		args := w.args()
		args.Roles = reader
		var err error
		w.readiness, err = NewBurnForAllReadiness(args)
		require.NoError(t, err)
	}
	bind()
	_, unset := w.open(string(family))
	for shard := uint32(0); shard < 3; shard++ {
		w.apply(shard, unset[shard])
		require.Equal(t, []byte{0, 0}, w.item(shard))
		w.acknowledge(shard)
	}
	require.NoError(t, w.readiness.VerifyRegistrationMaterialization(token, family))
	w.restart()
	bind()
	require.NoError(t, w.readiness.VerifyRegistrationMaterialization(token, family))
	w.dynamic = true
	bind()
	root, journal := w.metaRoot(), w.meta.store.JournalLen()
	require.ErrorIs(t, w.readiness.VerifyRegistrationMaterialization(token, family), ErrBurnForAllNotReady)
	require.Equal(t, root, w.metaRoot())
	require.Equal(t, journal, w.meta.store.JournalLen())
}
