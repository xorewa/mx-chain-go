package drwa

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	statestub "github.com/multiversx/mx-chain-go/testscommon/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).
// The primitive and SupplyState writer are native; the CEB, actors and closure
// identity below are test-scoped. This is an engineering component, not C9.
func TestQualX57F0928NativeSupplyOriginAttestation(t *testing.T) {
	families := []core.ESDTType{core.Fungible, core.NonFungibleV2, core.DynamicNFT, core.SemiFungible, core.MetaFungible, core.DynamicSFT, core.DynamicMeta}
	for _, family := range families {
		t.Run(family.String(), func(t *testing.T) {
			w := qualOwnedSupplyNew(t, family)
			w.begin(t)
			quantity := byte(5)
			var mint = w.input(core.BuiltInFunctionESDTLocalMint, w.origin, w.origin, w.token, []byte{quantity})
			if family != core.Fungible {
				if uniqueNonceFamily(family) {
					quantity = 1
				}
				mint = w.input(core.BuiltInFunctionESDTNFTCreate, w.origin, w.origin, w.token, []byte{quantity}, []byte("name"), nil, nil, nil, []byte("uri"))
			}
			require.NoError(t, w.supply(t, mint, 0, big.NewInt(int64(quantity))))
			w.refresh(t)
			native := w.recordsSupply(t)
			require.Equal(t, big.NewInt(int64(quantity)), native.accounting.cumulativeIssued)
			supplyKey, _ := qualSetupKeys()
			raw := w.read(t, supplyKey)
			codec := w.reader.current.current.codec
			shard := w.args.ShardCoordinator.SelfId()
			writer, err := NewSupplyEvidenceWriter(codec, w.reader.records, shard)
			require.NoError(t, err)
			view := lifecycleReadView{token: bytes.Clone(w.token), cebEpoch: 1, cebHash: bytes.Clone(w.setup.hash),
				supplyOrigin: bytes.Clone(w.origin), supplyOriginShard: shard, tokenType: uint32(family)}
			binding := SupplyEvidenceBinding{Token: bytes.Clone(w.token), CEBEpoch: 1, CEBHash: bytes.Clone(w.setup.hash),
				Action: []byte("SYNTHETIC localnet requalification action"), Closure: 1, OriginShard: shard}
			require.NoError(t, writer.AttestBound(view, binding))
			encoded, err := binding.encode(codec)
			require.NoError(t, err)
			key := append([]byte(supplyEvidencePrefix), codec.hasher.Compute(string(encoded))...)
			item := w.read(t, key)
			got, err := decodeVerifiedSupplyEvidence(codec, codec.hasher.Compute(string(encoded)), item)
			require.NoError(t, err)
			require.Equal(t, native.accounting.cumulativeIssued, got.CumulativeIssued)
			require.Equal(t, codec.hasher.Compute(string(raw)), got.SupplyStateHash)
			root, err := w.db.RootHash()
			require.NoError(t, err)
			root = bytes.Clone(root)
			journal := w.db.JournalLen()
			require.NoError(t, writer.AttestBound(view, binding), "exact replay is read-only")
			actual, err := w.db.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, actual)
			require.Equal(t, journal, w.db.JournalLen())
			for _, changed := range []func(*lifecycleReadView){
				func(v *lifecycleReadView) { v.token = []byte("OTHER-abcdef") },
				func(v *lifecycleReadView) { v.cebHash[0] ^= 1 },
				func(v *lifecycleReadView) { v.supplyOrigin[0] ^= 1 },
				func(v *lifecycleReadView) { v.tokenType = uint32(core.NonFungible) },
			} {
				other := view
				other.token, other.cebHash, other.supplyOrigin = bytes.Clone(view.token), bytes.Clone(view.cebHash), bytes.Clone(view.supplyOrigin)
				changed(&other)
				require.ErrorIs(t, writer.AttestBound(other, binding), errSupplyEvidence)
				actual, e := w.db.RootHash()
				require.NoError(t, e)
				require.Equal(t, root, actual)
				require.Equal(t, journal, w.db.JournalLen())
			}
			for _, changed := range []func(*SupplyEvidenceBinding){
				func(b *SupplyEvidenceBinding) { b.Token = []byte("OTHER-abcdef") },
				func(b *SupplyEvidenceBinding) { b.CEBEpoch++ },
				func(b *SupplyEvidenceBinding) { b.CEBHash[0] ^= 1 },
				func(b *SupplyEvidenceBinding) { b.OriginShard++ },
			} {
				other := cloneSupplyEvidenceBinding(binding)
				changed(&other)
				require.ErrorIs(t, writer.AttestBound(view, other), errSupplyEvidence)
				actual, e := w.db.RootHash()
				require.NoError(t, e)
				require.Equal(t, root, actual)
				require.Equal(t, journal, w.db.JournalLen())
			}
			burn := w.input(core.BuiltInFunctionESDTLocalBurn, w.origin, w.origin, w.token, []byte{quantity})
			if family != core.Fungible {
				burn = w.input(core.BuiltInFunctionESDTNFTBurn, w.origin, w.origin, w.token, []byte{1}, []byte{quantity})
			}
			require.NoError(t, w.supply(t, burn, 1, big.NewInt(int64(quantity))))
			w.refresh(t)
			require.Equal(t, native.accounting.cumulativeIssued, w.recordsSupply(t).accounting.cumulativeIssued,
				"burn retains historical cumulative issuance")
			burnRoot, err := w.db.RootHash()
			require.NoError(t, err)
			burnJournal := w.db.JournalLen()
			require.ErrorIs(t, writer.AttestBound(view, binding), errSupplyEvidence,
				"a later supply write cannot replace the attested item")
			actual, err = w.db.RootHash()
			require.NoError(t, err)
			require.Equal(t, burnRoot, actual)
			require.Equal(t, burnJournal, w.db.JournalLen())
		})
	}
}

func TestQualX57F0928BoundSupplyUnavailable(t *testing.T) {
	origin := qualSP278OriginNew(t, 1)
	b := qualSP278Binding(1)
	view := lifecycleReadView{token: bytes.Clone(b.Token), cebEpoch: b.CEBEpoch, cebHash: bytes.Clone(b.CEBHash),
		supplyOrigin: bytes.Repeat([]byte{0x33}, 32), supplyOriginShard: 1, tokenType: uint32(core.Fungible)}
	invalid := cloneSupplyEvidenceBinding(b)
	invalid.Token, view.token = []byte("invalid token"), []byte("invalid token")
	require.ErrorIs(t, origin.writer.AttestBound(view, invalid), errSupplyEvidence)
	view.token = bytes.Clone(b.Token)
	// A native account-store failure cannot become an inferred zero supply.
	failure := errors.New("synthetic native account unavailable")
	records := *origin.writer.records
	store := *records.state
	store.accounts = &statestub.AccountsStub{GetExistingAccountCalled: func([]byte) (vmcommon.AccountHandler, error) {
		return nil, failure
	}}
	records.state = &store
	leaves := *origin.writer.leaves
	leaves.codec = &records
	writer := &SupplyEvidenceWriter{records: &records, leaves: &leaves, shard: 1}
	require.ErrorIs(t, writer.AttestBound(view, b), failure)
}
