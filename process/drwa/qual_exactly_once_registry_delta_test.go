package drwa

import (
	"bytes"
	"encoding/binary"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Exactly-once consumption of a registry delta.
//
// Destination (DRWARegistryDelta built-in on an execution shard): the member
// marker and the ordinal entry are keyed on the token and the ordinal the
// metachain's protected asynchronous call carries; the work limit and the
// call's result hash are not part of it. A member is applied once, in registry
// order.
//
// Metachain (CarrierFunding.AcknowledgeRegistryDelta, the registry delta's
// callback consumer): the outcome bit is keyed on the funded member (token,
// ordinal) and the shard of the callback's native sender.

func eoDelta(shard uint32, token string, ordinal uint64, work uint64, hash string) *vmcommon.ContractCallInput {
	return &vmcommon.ContractCallInput{
		VMInput: vmcommon.VMInput{CallerAddr: core.ESDTSCAddress, CallValue: big.NewInt(0), CallType: vmData.AsynchronousCall,
			CurrentTxHash: []byte(hash), Arguments: [][]byte{[]byte(token), binary.BigEndian.AppendUint64(nil, ordinal),
				binary.BigEndian.AppendUint64(nil, work)}},
		RecipientAddr: registryDeltaSystemAddress(shard), Function: RegistryDeltaFunctionName}
}

// eoDeltaShard is an execution shard whose registry holds sp232Token at
// ordinal 0 (sp232ShardNew applied it from the metachain's delta).
func eoDeltaShard(t *testing.T) *sp232Shard {
	t.Helper()
	return sp232ShardNew(t, 1)
}

func eoMembers(t *testing.T, s *sp232Shard) uint64 {
	t.Helper()
	count, err := shardRegistryCount(eoSystemAccount(t, s))
	require.NoError(t, err)
	return count
}

func eoSystemAccount(t *testing.T, s *sp232Shard) vmcommon.UserAccountHandler {
	t.Helper()
	a, err := s.store.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	return a.(vmcommon.UserAccountHandler)
}

func TestQualExactlyOnceRegistryDeltaDuplicateWritesNothing(t *testing.T) {
	s := eoDeltaShard(t)
	eoUnchanged(t, s.store, "the same member again", func() error {
		_, err := s.call(eoDelta(1, sp232Token, 0, 0, "delta"))
		return err
	})
	require.Equal(t, uint64(1), eoMembers(t, s))
}

func TestQualExactlyOnceRegistryDeltaUnboundFieldsNeverApplyAgain(t *testing.T) {
	s := eoDeltaShard(t)
	for label, input := range map[string]*vmcommon.ContractCallInput{
		"another work limit":  eoDelta(1, sp232Token, 0, 1<<30, "delta"),
		"another result hash": eoDelta(1, sp232Token, 0, 0, "another delta"),
	} {
		eoUnchanged(t, s.store, label, func() error { _, err := s.call(input); return err })
	}
	notCallback := eoDelta(1, sp232Token, 0, 0, "delta")
	notCallback.CallType = vmData.DirectCall
	otherCaller := eoDelta(1, sp232Token, 0, 0, "delta")
	otherCaller.CallerAddr = bytes.Repeat([]byte{1}, 32)
	for label, input := range map[string]*vmcommon.ContractCallInput{
		"the member at a later ordinal":   eoDelta(1, sp232Token, 1, 0, "delta"),
		"another token at the ordinal":    eoDelta(1, "OTHER-abcdef", 0, 0, "delta"),
		"another token skipping ordinals": eoDelta(1, "OTHER-abcdef", 2, 0, "delta"),
		"another shard's destination":     eoDelta(2, sp232Token, 0, 0, "delta"),
		"not an asynchronous call":        notCallback,
		"not the metachain system SC":     otherCaller,
	} {
		eoRefused(t, s.store, label, func() error { _, err := s.call(input); return err })
	}
	require.Equal(t, uint64(1), eoMembers(t, s))
}

func TestQualExactlyOnceRegistryDeltaAfterRestart(t *testing.T) {
	s := eoDeltaShard(t)
	s.restart()
	eoUnchanged(t, s.store, "the same member after restart", func() error {
		_, err := s.call(eoDelta(1, sp232Token, 0, 0, "delta"))
		return err
	})
	eoRefused(t, s.store, "the member at a later ordinal after restart", func() error {
		_, err := s.call(eoDelta(1, sp232Token, 1, 0, "delta"))
		return err
	})
	require.Equal(t, uint64(1), eoMembers(t, s))
}

func TestQualExactlyOnceRegistryDeltaAfterRollback(t *testing.T) {
	s := eoDeltaShard(t)
	root, snapshot := eoState(t, s.store)
	_, err := s.call(eoDelta(1, "OTHER-abcdef", 1, 0, "delta"))
	require.NoError(t, err)
	require.Equal(t, uint64(2), eoMembers(t, s))
	require.NoError(t, s.store.RevertToSnapshot(snapshot))
	after, _ := eoState(t, s.store)
	require.Equal(t, root, after)
	require.Equal(t, uint64(1), eoMembers(t, s))
	_, err = s.call(eoDelta(1, "OTHER-abcdef", 1, 0, "delta"))
	require.NoError(t, err, "exactly one later application")
	eoUnchanged(t, s.store, "again after the later application", func() error {
		_, e := s.call(eoDelta(1, "OTHER-abcdef", 1, 0, "delta"))
		return e
	})
	require.Equal(t, uint64(2), eoMembers(t, s))
	s.commit()
	require.Equal(t, uint64(2), eoMembers(t, s))
}

func TestQualExactlyOnceRegistryDeltaTwiceInOneBlock(t *testing.T) {
	s := eoDeltaShard(t)
	_, err := s.call(eoDelta(1, "OTHER-abcdef", 1, 0, "delta"))
	require.NoError(t, err)
	eoUnchanged(t, s.store, "the second in the same block", func() error {
		_, e := s.call(eoDelta(1, "OTHER-abcdef", 1, 0, "another delta"))
		return e
	})
	s.commit()
	require.Equal(t, uint64(2), eoMembers(t, s))
	regulated, err := s.registry.ClassifyToken([]byte("OTHER-abcdef"))
	require.NoError(t, err)
	require.True(t, regulated)
}

// eoRegistryOutcome is the metachain after a registration funded the delta
// of TOKEN-abcdef at ordinal 0 to three shards.
func eoRegistryOutcome(t *testing.T) (*sp279Registry, uint64) {
	t.Helper()
	r := sp279NewRegistry(t, 3)
	require.NoError(t, r.registration.SetCarrierFunding(r.funding))
	require.NoError(t, r.registration.RegisterToken(sp279Creator("TOKEN-abcdef", sp279Total(sp279Delta, 3))))
	_, _, err := r.boundary.Commit()
	require.NoError(t, err)
	return r, sp279Delta.Success + sp279Delta.Completion
}

func eoOutcome(r *sp279Registry, input *vmcommon.ContractCallInput) (CarrierOutcomeResult, error) {
	_, result, err := r.funding.AcknowledgeRegistryDelta(input, 3)
	return result, err
}

func TestQualExactlyOnceRegistryOutcome(t *testing.T) {
	member := string(registryDeltaEffect([]byte("TOKEN-abcdef"), 0))

	t.Run("duplicate and unbound fields", func(t *testing.T) {
		r, returned := eoRegistryOutcome(t)
		result, err := eoOutcome(r, sp279Callback("TOKEN-abcdef", 0, 1, returned))
		require.NoError(t, err)
		require.True(t, result.Applied)
		_, err = r.store.Commit()
		require.NoError(t, err)
		for label, input := range map[string]*vmcommon.ContractCallInput{
			"the same callback again": sp279Callback("TOKEN-abcdef", 0, 1, returned),
			"more gas":                sp279Callback("TOKEN-abcdef", 0, 1, returned+1000),
			"less gas":                sp279Callback("TOKEN-abcdef", 0, 1, 0),
		} {
			eoUnchanged(t, r.store, label, func() error {
				result, err = eoOutcome(r, input)
				return err
			})
			require.False(t, result.Applied, label)
		}
		for label, input := range map[string]*vmcommon.ContractCallInput{
			"another ordinal":                   sp279Callback("TOKEN-abcdef", 1, 1, returned),
			"another token":                     sp279Callback("OTHER-abcdef", 0, 1, returned),
			"a shard the network does not have": sp279Callback("TOKEN-abcdef", 0, 3, returned),
		} {
			eoRefused(t, r.store, label, func() error { _, e := eoOutcome(r, input); return e })
		}
		require.True(t, r.state(RegistryDeltaCarrierClass, member).HasOutcome(1))
		require.False(t, r.state(RegistryDeltaCarrierClass, member).HasOutcome(0))
	})

	t.Run("restart", func(t *testing.T) {
		r, returned := eoRegistryOutcome(t)
		_, err := eoOutcome(r, sp279Callback("TOKEN-abcdef", 0, 1, returned))
		require.NoError(t, err)
		r.restart()
		var result CarrierOutcomeResult
		eoUnchanged(t, r.store, "after restart", func() error {
			result, err = eoOutcome(r, sp279Callback("TOKEN-abcdef", 0, 1, returned))
			return err
		})
		require.False(t, result.Applied)
	})

	t.Run("rollback", func(t *testing.T) {
		r, returned := eoRegistryOutcome(t)
		_, snapshot := eoState(t, r.store)
		_, err := eoOutcome(r, sp279Callback("TOKEN-abcdef", 0, 1, returned))
		require.NoError(t, err)
		require.NoError(t, r.store.RevertToSnapshot(snapshot))
		require.False(t, r.state(RegistryDeltaCarrierClass, member).HasOutcome(1))
		result, err := eoOutcome(r, sp279Callback("TOKEN-abcdef", 0, 1, returned))
		require.NoError(t, err)
		require.True(t, result.Applied, "exactly one later outcome")
		eoUnchanged(t, r.store, "again", func() error {
			result, err = eoOutcome(r, sp279Callback("TOKEN-abcdef", 0, 1, returned))
			return err
		})
		require.False(t, result.Applied)
	})

	t.Run("twice in one block", func(t *testing.T) {
		r, returned := eoRegistryOutcome(t)
		first, err := eoOutcome(r, sp279Callback("TOKEN-abcdef", 0, 1, returned))
		require.NoError(t, err)
		var second CarrierOutcomeResult
		eoUnchanged(t, r.store, "the second in the same block", func() error {
			second, err = eoOutcome(r, sp279Callback("TOKEN-abcdef", 0, 1, returned))
			return err
		})
		require.True(t, first.Applied)
		require.False(t, second.Applied)
	})
}
