package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// S08/S14: on the preserve profile, a lawful two-nonce ordered local
// movement preserves issuance and total inventory while changing the
// exact holder positions. A later ordinary write preserves all positions.
// The initial lifecycle and route admission are TEST_ONLY suppliers.
func TestQualSP269NominalPositionConservationHistory(t *testing.T) {
	w := qualOwnedSupplyNew(t, core.SemiFungible)
	other := bytes.Repeat([]byte{0x22}, len(w.origin))
	other[len(other)-1] = w.origin[len(w.origin)-1]
	account, err := w.db.LoadAccount(other)
	require.NoError(t, err)
	require.NoError(t, w.db.SaveAccount(account))
	lrc := append([]byte(lifecycleRecordPrefix), qualRecordFrame(w.token)...)
	qualRecordPut(t, &qualNativeStore{AccountsAdapter: w.db}, lrc, qualRecordFrame(w.token, sp228U64(1), []byte("OPEN")))
	require.NoError(t, qualContainmentBalance(&qualNativeStore{AccountsAdapter: w.db}, 100))
	w.begin(t)
	supplyKey, positionKey := qualSetupKeys()
	addresses := [][]byte{w.origin, other}
	tokenPrefix := append([]byte(core.ProtectedKeyPrefix+core.ESDTKeyIdentifier), w.token...)
	// Fixed positive test-supplier amounts. The matrix is independently
	// written in nonce-major order, with holder columns origin, other.
	want := [2][2]int64{}
	total := int64(0)
	var generation, version uint64
	observe := func(label string) (supplyRaw, positionRaw []byte) {
		t.Helper()
		supplyRaw, positionRaw = w.read(t, supplyKey), w.read(t, positionKey)
		s, err := w.reader.records.decodeSupplyRecord(supplyRaw)
		require.NoError(t, err)
		p, err := w.reader.records.decodePositionRecord(positionRaw)
		require.NoError(t, err)
		require.Equal(t, generation, s.accounting.nextSupplyNonce)
		require.Equal(t, version, p.version)
		require.Zero(t, s.accounting.cumulativeIssued.Cmp(big.NewInt(total)))
		require.Zero(t, s.accounting.liveSupply.Cmp(big.NewInt(total)))
		require.Zero(t, p.quantity.Cmp(big.NewInt(total)))
		measured := new(big.Int)
		for i := range want {
			for j, addr := range addresses {
				a, err := w.db.GetExistingAccount(addr)
				require.NoError(t, err)
				user := a.(state.UserAccountHandler)
				raw, _, err := user.RetrieveValue(append(bytes.Clone(tokenPrefix), byte(i+1)))
				if err != nil {
					require.Zero(t, want[i][j])
					require.ErrorIs(t, err, state.ErrNilTrie)
					require.Empty(t, user.GetRootHash())
					require.Empty(t, raw)
				}
				quantity := new(big.Int)
				if len(raw) > 0 {
					record := &esdt.ESDigitalToken{}
					require.NoError(t, w.args.Marshalizer.Unmarshal(record, raw))
					require.NotNil(t, record.Value)
					quantity.Set(record.Value)
				}
				require.Zero(t, quantity.Cmp(big.NewInt(want[i][j])))
				measured.Add(measured, quantity)
				key := qualRecordFrame(w.token, sp228U64(uint64(i+1)), addr)
				if version > 0 {
					leaves, err := w.db.ReadProtectedChildLeaves(core.SystemAccountAddress, positionKey, positionRaw, [][]byte{key})
					require.NoError(t, err)
					require.Len(t, leaves, 1)
					require.Equal(t, key, leaves[0].Key)
					if want[i][j] == 0 {
						require.Empty(t, leaves[0].Value)
					} else {
						require.Equal(t, []core.TrieData{{Key: key, Value: big.NewInt(want[i][j]).Bytes(), Version: core.NotSpecified}}, leaves)
					}
				}
				if j == 0 {
					require.Equal(t, big.NewInt(100), user.GetBalance())
				} else {
					require.Zero(t, user.GetBalance().Sign())
				}
				t.Logf("S08/S14 operation=%s nonce=%d holder=%x quantity=%s egld=%s position_key=%x authority=TEST_ONLY", label, i+1, addr, quantity, user.GetBalance(), key)
			}
		}
		require.Zero(t, measured.Cmp(big.NewInt(total)))
		root, err := w.db.RootHash()
		require.NoError(t, err)
		require.Zero(t, w.db.JournalLen())
		t.Logf("S08/S14 operation=%s issued=%s live=%s aggregate=%s supply_nonce=%d position_version=%d nonce_root=%x position_root=%x root=%x journal=%d ceb=%x authority=TEST_ONLY",
			label, s.accounting.cumulativeIssued, s.accounting.liveSupply, p.quantity, s.accounting.nextSupplyNonce, p.version, s.nonceRoot, p.root, root, w.db.JournalLen(), w.setup.hash)
		return
	}
	commit := func(input *vmcommon.ContractCallInput) {
		t.Helper()
		roots, outputs, err := w.owner.Commit()
		require.NoError(t, err)
		require.Len(t, roots, 1)
		require.Len(t, outputs, 1)
		require.Equal(t, vmcommon.Ok, outputs[0].ReturnCode)
		require.LessOrEqual(t, outputs[0].GasRemaining, input.GasProvided)
		require.NoError(t, w.db.RecreateTrie(holders.NewDefaultRootHashesHolder(roots[0])))
		t.Logf("S08/S14 built_in=%s caller=%x receiver=%x args=%x gas_provided=%d gas_remaining=%d refund=%v outcome=%v authority=TEST_ONLY",
			input.Function, input.CallerAddr, input.RecipientAddr, input.Arguments, input.GasProvided, outputs[0].GasRemaining, outputs[0].GasRefund, outputs[0].ReturnCode)
	}
	observe("initial")
	for i, amount := range []int64{7, 11} {
		if i > 0 {
			w.begin(t)
		}
		input := w.input(core.BuiltInFunctionESDTNFTCreate, w.origin, w.origin, w.token, big.NewInt(amount).Bytes(), []byte("name"), nil, nil, nil, []byte("uri"))
		require.NoError(t, w.supply(t, input, generation, nil))
		want[i][0] = amount
		total += amount
		generation++
		version++
		commit(input)
		observe("create")
	}
	beforeSupply := w.read(t, supplyKey)
	w.begin(t)
	input := w.input(core.BuiltInFunctionMultiESDTNFTTransfer, w.origin, w.origin, other, []byte{2}, w.token, []byte{2}, []byte{4}, w.token, []byte{1}, []byte{3})
	op, err := newRouteNativeOperation(w.args, input.Function, func(vmcommon.AccountsAdapter) (vmcommon.PayableHandler, error) {
		return &routeOperationTestPayable{}, nil
	})
	require.NoError(t, err)
	resolver := &routeOperationTestFixture{args: w.args}
	require.NoError(t, w.owner.executeOwned(func(owner *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		out, parsed, e := op.executeOwnedPositions(owner, w.reader, w.setup.context, input, &routeOperationTestGate{}, resolver.resolve,
			positionTransferBinding{token: w.token, cebHash: w.setup.hash, epoch: 1, maxLegs: 2, maxKeys: 4, leafVersion: &w.leafVersion})
		if e != nil {
			return nil, e
		}
		require.Equal(t, []*vmcommon.ESDTTransfer{
			{ESDTTokenName: w.token, ESDTTokenNonce: 2, ESDTTokenType: uint32(core.SemiFungible), ESDTValue: big.NewInt(4)},
			{ESDTTokenName: w.token, ESDTTokenNonce: 1, ESDTTokenType: uint32(core.SemiFungible), ESDTValue: big.NewInt(3)},
		}, parsed.ESDTTransfers)
		return []*vmcommon.VMOutput{out}, nil
	}))
	want = [2][2]int64{{4, 3}, {7, 4}}
	version++
	commit(input)
	afterSupply, afterPosition := observe("ordered-transfer")
	require.Equal(t, beforeSupply, afterSupply)
	// Ordinary write changes only application storage. The exact four
	// holder quantities are proved independently again after persistence.
	a, err := w.db.GetExistingAccount(other)
	require.NoError(t, err)
	require.NoError(t, a.(state.UserAccountHandler).SaveKeyValue([]byte("inventory/note"), []byte("ordinary")))
	require.NoError(t, w.db.SaveAccount(a))
	root, err := w.db.Commit()
	require.NoError(t, err)
	require.NoError(t, w.db.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
	s, p := observe("ordinary-preservation")
	require.Equal(t, afterSupply, s)
	require.Equal(t, afterPosition, p)

	// The governed metachain retirement transition is not supplied by the
	// fixture. Install its already-authoritative WIND_DOWN local input as a
	// TEST_ONLY supplier without touching any supply or position record.
	// Then drive the *actual* execution-shard terminal seal owner.
	store := &qualNativeStore{AccountsAdapter: w.db}
	qualRecordPut(t, store, shardMemberKey(w.token), []byte{1})
	qualRecordPut(t, store, lrc, sp237Record(string(w.token), 1, "WIND_DOWN"))
	root, err = w.db.Commit()
	require.NoError(t, err)
	require.NoError(t, w.db.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
	s, p = observe("wind-down-supplier")
	require.Equal(t, afterSupply, s)
	require.Equal(t, afterPosition, p)
	hash := blake2b.NewBlake2b()
	gate, _ := sp226Gate(t, store)
	shard := w.args.ShardCoordinator.SelfId()
	seal, err := NewLifecycleSeal(ArgsLifecycleSeal{Accounts: store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: hash, Shard: shard, Shards: 3, RecordBytes: 4096, Dependencies: gate})
	require.NoError(t, err)
	epoch, phase, held, err := seal.Phase(w.token)
	require.NoError(t, err)
	require.True(t, held)
	require.EqualValues(t, 1, epoch)
	require.Equal(t, "WIND_DOWN", phase)
	// All phase coordinates and transport price below are test suppliers;
	// the native owner must apply the exact independently framed successor.
	coordinates := sp237Coordinates{
		action:       hash.Compute("test-only retirement action"),
		digest:       hash.Compute("test-only retirement digest"),
		lineage:      []byte("test-only retirement lineage"),
		predecessor:  hash.Compute(string(sp237Record(string(w.token), 1, "WIND_DOWN"))),
		dependencies: hash.Compute("test-only retirement dependencies"),
	}
	binding := sp237BindingWith(hash, coordinates, ConvergenceFamilyRetirement, "WIND_DOWN_SEALED", string(w.token), 1, "WIND_DOWN_SEALED", 0, 1, 2)
	sealInput := sp237Seal(shard, string(w.token), 1, "WIND_DOWN_SEALED", binding)
	boundary, err := NewRollbackContainment(w.db)
	require.NoError(t, err)
	require.NoError(t, boundary.Execute(func() (*vmcommon.VMOutput, error) {
		return seal.Function().ProcessBuiltinFunction(nil, nil, sealInput)
	}))
	roots, outputs, err := boundary.Commit()
	require.NoError(t, err)
	require.Len(t, roots, 1)
	require.NotEqual(t, root, roots[0])
	require.Len(t, outputs, 1)
	require.Equal(t, vmcommon.Ok, outputs[0].ReturnCode)
	require.EqualValues(t, 77-40, outputs[0].GasRemaining)
	require.Equal(t, [][]byte{[]byte(LifecycleSealFunctionName), w.token, sp228U64(1), []byte("WIND_DOWN_SEALED")}, outputs[0].ReturnData)
	require.NoError(t, w.db.RecreateTrie(holders.NewDefaultRootHashesHolder(roots[0])))
	s, p = observe("native-wind-down-sealed")
	require.Equal(t, afterSupply, s)
	require.Equal(t, afterPosition, p)
	epoch, phase, held, err = seal.Phase(w.token)
	require.NoError(t, err)
	require.True(t, held)
	require.EqualValues(t, 1, epoch)
	require.Equal(t, "WIND_DOWN_SEALED", phase)
	ackKey := append([]byte(lifecycleSealAckPrefix), qualRecordFrame(w.token, []byte("WIND_DOWN_SEALED"))...)
	ack := qualRegistryValue(t, store, string(ackKey))
	require.Equal(t, qualRecordFrame(sp228U64(1), hash.Compute(string(binding))), ack)
	convergenceKey := append([]byte(convergenceAckPrefix), hash.Compute(string(binding))...)
	convergenceAck := qualRegistryValue(t, store, string(convergenceKey))
	require.Equal(t, hash.Compute(string(qualRecordFrame(binding, []byte{0, 0, 0, byte(shard)}))), convergenceAck)
	t.Logf("S14 native_shard_seal shard=%d epoch=%d phase=%s action=%x digest=%x predecessor=%x binding=%x ack=%x convergence_ack=%x gas_provided=%d gas_remaining=%d result=%v root=%x authority=TEST_ONLY",
		shard, epoch, phase, coordinates.action, coordinates.digest, coordinates.predecessor, binding, ack, convergenceAck, sealInput.GasProvided, outputs[0].GasRemaining, outputs[0].ReturnCode, roots[0])
}
