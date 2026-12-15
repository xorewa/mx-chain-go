package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
	"github.com/stretchr/testify/require"
)

// x38P5ActivationSource is the only C7-18 boundary this qualification needs:
// the post-activation current CEB coordinates. The real activation owner is
// not landed yet, so the implementation below is deliberately test-only and
// grants no live activation or all-shard acknowledgement credit.
type x38P5ActivationSource interface {
	ActivatedCEB() (token []byte, epoch uint64, hash []byte)
}

type x38P5SyntheticActivationSource struct {
	token []byte
	epoch uint64
	hash  []byte
}

func (s *x38P5SyntheticActivationSource) ActivatedCEB() ([]byte, uint64, []byte) {
	return bytes.Clone(s.token), s.epoch, bytes.Clone(s.hash)
}

// x38P5VerifiedAdmin retains the installed readers after the in-process
// all-shard path has established its canonical acknowledgement set. It is a
// test-only parameter for later joins; it is not an ACK format or transport.
type x38P5VerifiedAdmin struct {
	codec                   *registrationRecords
	admin                   *SetupAdminState
	origin                  *SetupOrigin
	token                   []byte
	epoch                   uint64
	cebRaw, cebHash         []byte
	d1Preimage, d1StateHash []byte
}

func (v *x38P5VerifiedAdmin) VerifyAllShardAdmin(token []byte, epoch uint64, cebHash, d1Hash []byte) error {
	if v == nil || v.admin == nil || v.origin == nil || !bytes.Equal(token, v.token) || epoch != v.epoch ||
		!bytes.Equal(cebHash, v.cebHash) || !bytes.Equal(d1Hash, v.d1StateHash) {
		return ErrSetupAdminState
	}
	if err := v.admin.VerifySetupAdminState(token, epoch, cebHash); err != nil {
		return err
	}
	for shard := uint32(0); shard < 3; shard++ {
		if err := v.origin.VerifyShardAdminState(token, epoch, cebHash, shard, d1Hash); err != nil {
			return err
		}
	}
	return nil
}

// TestC2JPostActivationAllShardAdminStateAndAck qualifies P5-05-VERIFY over
// the installed native readers. D1 is derived by the accepted producer; the
// shard setup owners read actual native admin state and write the existing
// SETUP_ADMIN_ACK items; PhaseAcknowledgements consumes their canonically
// final witnesses. No test-defined codec or acknowledgement form is used.
func TestC2JPostActivationAllShardAdminStateAndAck(t *testing.T) {
	x38P5VerifyPostActivation(t, nil)
}

func x38P5VerifyPostActivation(t *testing.T, changeCEB func(*cebBody)) *x38P5VerifiedAdmin {
	t.Helper()
	m := &marshal.GogoProtoMarshalizer{}
	d1World := x38D1WorldNew(t, nil)
	d1, err := d1World.codec.produceNativeD1AdminPreimage(d1World.reader, d1World.consent, d1World.body, d1World.selection)
	require.NoError(t, err)
	require.Equal(t, x38D1ClassHeadSeal, "1a346092240f9dfd870a54fc1841848a8520cec326f13913365a4386b40548bd")

	token := bytes.Clone(d1World.body.token)
	epoch := d1World.body.epoch
	origin := bytes.Clone(d1World.body.supplyOrigin)
	roles := [][]byte{[]byte(core.ESDTRoleLocalBurn), []byte(core.ESDTRoleLocalMint)}
	ceb := sp238NewCEB(t, string(token), epoch, "preserve-and-close", func(body *cebBody) {
		body.programID = bytes.Clone(d1World.body.programID)
		body.tokenType = d1World.body.tokenType
		body.supplyOrigin = bytes.Clone(origin)
		body.supplyOriginShard = d1World.body.supplyOriginShard
		body.supplyAuthoritySetID = bytes.Clone(d1World.body.supplyAuthoritySetID)
		body.tokenAdminRoleBindings = bytes.Clone(d1World.body.tokenAdminRoleBindings)
		body.expectedTokenAdminStateHash = bytes.Clone(d1.digest)
		if changeCEB != nil {
			changeCEB(body)
		}
	})
	activation := x38P5ActivationSource(&x38P5SyntheticActivationSource{token: token, epoch: epoch, hash: ceb.hash})
	activeToken, activeEpoch, activeHash := activation.ActivatedCEB()
	require.Equal(t, token, activeToken)
	require.Equal(t, epoch, activeEpoch)
	require.Equal(t, ceb.hash, activeHash)

	w := sp238SSetupMetaWithCEB(t, ceb)
	// The shared setup fixture predates parameterized token IDs and retains
	// its historical token's lifecycle row; install this synthetic activation
	// source's exact current row as C7-18 will do.
	qualRecordPut(t, w.meta.store, sp238SLifecycleKey(string(token)), sp238SLifecycle(string(token), epoch, "SETUP"))
	putAccount := func(store state.AccountsAdapter, address, key, value []byte) {
		t.Helper()
		account, e := store.LoadAccount(address)
		require.NoError(t, e)
		require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue(key, value))
		require.NoError(t, store.SaveAccount(account))
	}
	adminRecord, err := m.Marshal(&systemSmartContracts.ESDTDataV2{
		OwnerAddress:       ReservedManagerAddress(),
		TokenType:          []byte(core.FungibleESDT),
		CanAddSpecialRoles: true,
		SpecialRoles:       []*systemSmartContracts.ESDTRoles{{Address: origin, Roles: roles}},
	})
	require.NoError(t, err)
	putAccount(w.meta.store, core.ESDTSCAddress, token, adminRecord)
	sp238Put(t, w.meta.store, []byte(reservedManagerKey), ReservedManagerAddress())
	openEffects := sp238SEffects2(t, w.meta.store)
	require.NoError(t, openEffects.Initialize(token))
	_, err = w.meta.store.Commit()
	require.NoError(t, err)

	// Bind the native metachain admin reader, pre-seal fence, and the existing
	// setup convergence phase. This is observation only; it opens no token.
	w.origin.RequirePreSealAdminPhase()
	reader, err := systemSmartContracts.NewDRWABurnRoleReader(w.meta.store, m)
	require.NoError(t, err)
	admin, err := NewSetupAdminState(ArgsSetupAdminState{
		Accounts: w.meta.store, Marshaller: m, Hasher: w.meta.hasher, RecordBytes: 4096,
		Shards: 3, Reader: reader, OpenEffects: openEffects.Read,
	})
	require.NoError(t, err)
	_, err = NewSetupNativePreSealFence(w.origin, admin, openEffects)
	require.NoError(t, err)
	phaseSource, phaseCheck, err := w.origin.Phase(SetupPreSealAdminPhase)
	require.NoError(t, err)
	require.NoError(t, w.presenter.SetPhase(ConvergenceFamilySetup, SetupPreSealAdminPhase, phaseSource, phaseCheck))

	// Establish the installed setup-readiness predecessor on every shard.
	readyCalls := w.open(setupReadinessPhase)
	readyBinding := sp238SReady(t, ceb)
	for shard := uint32(0); shard < 3; shard++ {
		s := w.shard(shard, 52, func(s *sp238SSetupShard) {
			s.deliver(s.setup(false).Function(), readyCalls[shard])
		})
		require.NoError(t, w.present(setupReadinessPhase, s, sp238SItemKey(convergenceAckPrefix, readyBinding),
			[][]byte{s.evidence(t, sp238SItemKey(setupReadinessStatePrefix, readyBinding))}))
		_, result, e := w.origin.Outcome(sp237Callback(shard, s.outputs[0]))
		require.NoError(t, e)
		require.True(t, result.Applied)
	}

	adminCalls := w.open(SetupPreSealAdminPhase)
	transition, err := w.origin.transition(token, SetupPreSealAdminPhase)
	require.NoError(t, err)
	_, binding, err := w.records.encode(transition)
	require.NoError(t, err)
	ackKey := sp238SItemKey(convergenceAckPrefix, binding)
	stateKey := sp238SItemKey(setupPreSealAdminPrefix, binding)
	roleKey := append([]byte(adminRolesKeyPrefix), token...)
	var first *sp238SSetupShard

	for shard := uint32(0); shard < 3; shard++ {
		s := w.shard(shard, 53, func(s *sp238SSetupShard) {
			store := s.node.store
			owner := s.setup(false)
			inventory, e := NewSetupRoleInventory(ArgsOpenEffects{
				Accounts: store, Marshaller: m, Hasher: w.meta.hasher, RecordBytes: 4096,
			})
			require.NoError(t, e)
			native, e := NewSetupNativePreSealAdminSource(owner, inventory)
			require.NoError(t, e)
			require.NoError(t, owner.SetPreSealAdminSource(native))

			sp238Put(t, store, append([]byte(adminTokenKeyPrefix), token...), []byte{0, 1})
			empty, e := inventory.initialValue(token, nil)
			require.NoError(t, e)
			sp238Put(t, store, setupRoleHistoryKey(token), empty)
			if shard == d1World.body.supplyOriginShard {
				encodedRoles, marshalErr := m.Marshal(&esdt.ESDTRoles{Roles: roles})
				require.NoError(t, marshalErr)
				putAccount(store, origin, roleKey, encodedRoles)
				require.Error(t, native.VerifyCompletePreSealAdminState(token, epoch, ceb.hash, shard, d1.digest),
					"a real holder absent from the native inventory is not inferred")
				require.NoError(t, inventory.touch(token, origin))
			}
			require.NoError(t, native.VerifyCompletePreSealAdminState(token, epoch, ceb.hash, shard, d1.digest))

			// Hostile readback: a changed applied admin marker is refused and
			// cannot leave an ACK. Revert only the isolated hostile fixture edit.
			snapshot := store.JournalLen()
			sp238Put(t, store, append([]byte(adminTokenKeyPrefix), token...), []byte{0, 2})
			require.Error(t, native.VerifyCompletePreSealAdminState(token, epoch, ceb.hash, shard, d1.digest))
			require.NoError(t, store.RevertToSnapshot(snapshot))

			s.deliver(owner.Function(), readyCalls[shard])
			require.Error(t, owner.Produce(token, epoch+1, SetupPreSealAdminPhase, binding), "wrong version")
			wrongBinding := bytes.Clone(binding)
			wrongBinding[len(wrongBinding)-1] ^= 1
			require.Error(t, owner.Produce(token, epoch, SetupPreSealAdminPhase, wrongBinding), "wrong CEB/hash binding")
			s.deliver(owner.Function(), adminCalls[shard])
			require.NoError(t, owner.Produce(token, epoch, SetupPreSealAdminPhase, binding))
		})
		if first == nil {
			first = s
		}

		beforeCredit := w.credited(transition)
		w.refused("missing shard ACK", func() error { return admin.VerifySetupAdminState(token, epoch, ceb.hash) })
		require.NoError(t, w.present(SetupPreSealAdminPhase, s, ackKey, [][]byte{s.evidence(t, stateKey)}))
		_, result, e := w.origin.Outcome(sp237Callback(shard, s.outputs[1]))
		require.NoError(t, e)
		require.True(t, result.Applied)
		require.Equal(t, beforeCredit+1, w.credited(transition))

		// The installed exact-duplicate contract is idempotent: it must
		// authenticate again but can never be accepted as a second credit.
		root, journal := w.state()
		require.NoError(t, w.present(SetupPreSealAdminPhase, s, ackKey, [][]byte{s.evidence(t, stateKey)}))
		after, afterJournal := w.state()
		require.Equal(t, beforeCredit+1, w.credited(transition))
		require.Equal(t, root, after)
		require.Equal(t, journal, afterJournal)

		if shard == 0 {
			// The same final witness cannot be replayed as another shard's ACK.
			w.meta.block.hash, w.meta.block.header = first.f.bHash, first.f.w.Consumer
			w.refused("cross-shard ACK replay", func() error {
				return w.presenter.Acknowledge(ConvergenceFamilySetup, SetupPreSealAdminPhase, token, 1,
					first.origin, first.evidence(t, ackKey), [][]byte{first.evidence(t, stateKey)})
			})
		}
	}

	require.Equal(t, 3, w.credited(transition))
	root, journal := w.state()
	require.NoError(t, admin.VerifySetupAdminState(token, epoch, ceb.hash))
	after, afterJournal := w.state()
	require.Equal(t, root, after, "verification is read-only")
	require.Equal(t, journal, afterJournal)

	staleHash := bytes.Clone(ceb.hash)
	staleHash[0] ^= 1
	w.refused("stale CEB hash", func() error { return admin.VerifySetupAdminState(token, epoch, staleHash) })
	w.refused("stale CEB version", func() error { return admin.VerifySetupAdminState(token, epoch+1, ceb.hash) })
	w.refused("different D1 hash", func() error {
		return w.origin.VerifyShardAdminState(token, epoch, ceb.hash, 0, bytes.Repeat([]byte{0x5a}, len(d1.digest)))
	})

	return &x38P5VerifiedAdmin{codec: d1World.codec, admin: admin, origin: w.origin,
		token: bytes.Clone(token), epoch: epoch, cebRaw: bytes.Clone(ceb.raw), cebHash: bytes.Clone(ceb.hash),
		d1Preimage: bytes.Clone(d1.bytes), d1StateHash: bytes.Clone(d1.digest)}
}
