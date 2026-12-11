package drwa

import (
	"bytes"
	"fmt"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/testscommon"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// These are component resource observations, not admissions of a holder,
// authority, payer or price. The ordinary native built-in on a separate
// AccountsDB is the oracle for each effect's exact predecessor and result.
// Global settings cover all three legs; a local role effect is measured
// independently on each execution shard. No S04 result is supplied here.
func TestQualDefectsS11AdminVariants(t *testing.T) {
	token := []byte(sp232Token)
	roleKeys := [][]byte{append([]byte(adminRolesKeyPrefix), token...), append([]byte(adminNonceKeyPrefix), token...)}
	globalKeys := [][]byte{append([]byte(adminTokenKeyPrefix), token...)}
	transferKeys := [][]byte{append([]byte(adminTransferRoleKeyPrefix), token...)}
	address, other := sp232Holder(2, 3), sp232Holder(0, 4)
	type variant struct {
		label, function, family string
		args                    [][]byte
		keys                    [][]byte
		system                  bool
		prepare                 func(*sp232Shard)
	}
	cases := []variant{
		{"grant-mint-burn", core.BuiltInFunctionSetESDTRole, core.FungibleESDT, [][]byte{token, []byte(core.ESDTRoleLocalMint), []byte(core.ESDTRoleLocalBurn)}, roleKeys, false, nil},
		{"grant-multishard-create", core.BuiltInFunctionSetESDTRole, core.NonFungibleESDTv2, [][]byte{token, []byte(core.ESDTRoleNFTCreateMultiShard)}, roleKeys, false, nil},
		{"revoke-burn", core.BuiltInFunctionUnSetESDTRole, core.FungibleESDT, [][]byte{token, []byte(core.ESDTRoleLocalBurn)}, roleKeys, false, func(s *sp232Shard) {
			s.native(core.BuiltInFunctionSetESDTRole, s.holder, token, []byte(core.ESDTRoleLocalMint), []byte(core.ESDTRoleLocalBurn))
		}},
		{"unset-limited-transfer", core.BuiltInFunctionESDTUnSetLimitedTransfer, core.FungibleESDT, [][]byte{token}, globalKeys, true, func(s *sp232Shard) {
			s.native(core.BuiltInFunctionESDTSetLimitedTransfer, core.SystemAccountAddress, token)
		}},
		{"transfer-role-add-one", vmcommon.BuiltInFunctionESDTTransferRoleAddAddress, core.FungibleESDT, [][]byte{token, address}, transferKeys, true, nil},
		{"transfer-role-add-two", vmcommon.BuiltInFunctionESDTTransferRoleAddAddress, core.FungibleESDT, [][]byte{token, address, other}, transferKeys, true, nil},
		{"transfer-role-delete-one", vmcommon.BuiltInFunctionESDTTransferRoleDeleteAddress, core.FungibleESDT, [][]byte{token, address}, transferKeys, true, func(s *sp232Shard) {
			s.native(vmcommon.BuiltInFunctionESDTTransferRoleAddAddress, core.SystemAccountAddress, token, address, other)
		}},
	}
	for _, balanced := range []bool{false, true} {
		for _, c := range cases {
			targets := [][]uint32{{0}, {1}, {2}}
			if c.system {
				targets = [][]uint32{{0, 1, 2}}
			}
			for _, shards := range targets {
				label := fmt.Sprintf("%s/target=%d/fanout=%d", c.label, shards[0], len(shards))
				t.Run(fmt.Sprintf("%s/balanced=%t", label, balanced), func(t *testing.T) {
					geom := &s11Geometry{balanced: balanced, resources: &s11Resources{backings: make(map[*testscommon.MemDbMock]struct{})}}
					s11Geometries.Store(t, geom)
					defer s11Geometries.Delete(t)
					m := s11Measure{t, AdminEffectCarrierClass, label}
					w := sp232New(t)
					request := AdminEffectRequest{Operation: "DRWAApplyTokenAdmin", Origin: w.hash("administrative variant " + label),
						TokenID: token, TokenType: []byte(c.family), Binding: "CURRENT_CEB", Epoch: 2, Payload: sp232Payload(c.function, c.args...)}
					read := func(s *sp232Shard, target []byte) ([]byte, [][]byte) {
						var fields, values [][]byte
						for _, key := range c.keys {
							value := s.value(target, key)
							fields = append(fields, key, value)
							values = append(values, value)
						}
						return w.stateHash(target, fields...), values
					}
					expected := make([][][]byte, len(shards))
					expectedOutputs := make([]*vmcommon.VMOutput, len(shards))
					for i, shard := range shards {
						s, twin := w.shards[shard], sp232ShardNew(t, shard)
						target := s.holder
						if c.system {
							target = core.SystemAccountAddress
						}
						if c.prepare != nil {
							c.prepare(s)
							c.prepare(twin)
						}
						predecessor, before := read(s, target)
						twinBefore, twinValues := read(twin, target)
						require.Equal(t, predecessor, twinBefore)
						require.Equal(t, before, twinValues)
						expectedOutputs[i] = s11AdminNativeOracle(t, twin, c.function, target, sp232Price().Destination, c.args)
						result, values := read(twin, target)
						require.NotEqual(t, predecessor, result)
						require.NotEqual(t, before, values)
						expected[i] = values
						request.Legs = append(request.Legs, AdminEffectLeg{Shard: shard, Target: target, Predecessor: predecessor, Result: result})
						s.commit()
					}
					open, err := NewOpenEffects(ArgsOpenEffects{Accounts: w.meta.store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: w.meta.hasher, RecordBytes: 4096})
					require.NoError(t, err)
					require.NoError(t, w.effects.SetOpenEffects(open))
					require.NoError(t, open.Initialize(token))
					count := func(want uint64) {
						n, _, e := open.Read(token)
						require.NoError(t, e)
						require.EqualValues(t, want, n)
					}
					count(0)
					price := sp232Price()
					required := price.Source + uint64(len(shards))*sp232LegGas
					m.state(w.meta.store, "source-insufficient", "AdminEffects.Open", core.MetachainShardId, true, func() error {
						v := &vmcommon.VMOutput{}
						id, left, e := w.effects.Open(v, request, required-1)
						require.ErrorIs(t, e, ErrCarrierUnderfunded)
						require.Nil(t, id)
						require.Zero(t, left)
						require.Equal(t, &vmcommon.VMOutput{}, v)
						m.gas("insufficient-refusal-not-debit", required-1, left)
						return nil
					})
					count(0)
					id := w.effectID(request)
					out := m.run(w.meta.store, "source", "AdminEffects.Open", core.MetachainShardId, false, func() (*vmcommon.VMOutput, error) {
						v := &vmcommon.VMOutput{}
						opened, left, e := w.effects.Open(v, request, required+5)
						require.NoError(t, e)
						require.Equal(t, id, opened)
						require.EqualValues(t, 5, left)
						m.gas("source-reservation", required+5, left)
						return v, e
					})
					count(1)
					legs := sp232Transfers(out)
					require.Len(t, legs, len(shards))
					require.Len(t, out.OutputAccounts, len(shards))
					funding := w.fundingState(id)
					require.NotNil(t, funding)
					wantFunding := *funding
					// The retained funding bitmap is fixed at 32 bytes (255 legs),
					wantFunding.Outcomes = make([]byte, 32)
					wantFunding.Legs = uint32(len(shards))
					wantFunding.Price = price
					wantFunding.Phase = CarrierOpen
					wantFunding.Redrives = 0
					require.Equal(t, &wantFunding, funding)
					for i, shard := range shards {
						leg := legs[i]
						ordinal := uint32(i)
						env := w.envelope(leg)
						require.Equal(t, request.Legs[i].Target, env.targetKey)
						require.Equal(t, shard, env.targetShard)
						require.Equal(t, id, env.effectID)
						require.Equal(t, []byte(c.family), env.tokenType)
						require.Equal(t, request.Payload, env.payload)
						require.Equal(t, []byte(c.function), env.discriminator)
						require.Equal(t, request.Legs[i].Predecessor, env.predecessor)
						require.Equal(t, request.Legs[i].Result, env.result)
						require.EqualValues(t, sp232LegGas, leg.GasLimit)
						require.Equal(t, price.Destination, env.workLimit)
						require.Equal(t, funding.Identity, env.gasVersion)
						retained, e := w.effects.Leg(id, ordinal)
						require.NoError(t, e)
						require.Equal(t, sp232Frame(sp232Domain, env), retained)
						require.Equal(t, []vmcommon.OutputTransfer{leg}, out.OutputAccounts[string(registryDeltaSystemAddress(shard))].OutputTransfers)

						redrive := m.run(w.meta.store, fmt.Sprintf("redrive/leg-%d", i), "AdminEffects.Redrive", core.MetachainShardId, false, func() (*vmcommon.VMOutput, error) {
							v := &vmcommon.VMOutput{}
							left, e := w.effects.Redrive(v, id, ordinal, price.Source+sp232LegGas+5)
							require.NoError(t, e)
							require.EqualValues(t, 5, left)
							m.gas("source-reservation", price.Source+sp232LegGas+5, left)
							return v, e
						})
						reissued := leg
						reissued.Index = 0
						require.Equal(t, []vmcommon.OutputTransfer{reissued}, sp232Transfers(redrive))
						require.Len(t, redrive.OutputAccounts, 1)
						require.Equal(t, []vmcommon.OutputTransfer{reissued}, redrive.OutputAccounts[string(registryDeltaSystemAddress(shard))].OutputTransfers)
						wantFunding.Redrives++
						require.Equal(t, &wantFunding, w.fundingState(id))

						s := w.shards[shard]
						input := sp232Input(t, registryDeltaSystemAddress(shard), leg, "leg result hash")
						input.GasProvided = price.Destination - 1
						root, entries := qualSP224State(t, s.store)
						refused, e := s.function.ProcessBuiltinFunction(nil, nil, input)
						require.ErrorIs(t, e, ErrInvalidAdminEffect)
						require.ErrorIs(t, e, ErrCarrierUnderfunded)
						require.EqualError(t, e, ErrInvalidAdminEffect.Error())
						require.Nil(t, refused)
						after, afterEntries := qualSP224State(t, s.store)
						require.Equal(t, root, after)
						require.Equal(t, entries, afterEntries)
						actual, _ := read(s, env.targetKey)
						require.Equal(t, env.predecessor, actual)
						require.Empty(t, s.value(core.SystemAccountAddress, w.appliedKey(id, ordinal)))

						call := func() (*vmcommon.VMOutput, error) {
							output, e := s.deliver(reissued)
							if e == nil && output != nil {
								m.gas("destination-input-output", leg.GasLimit, output.GasRemaining)
							}
							return output, e
						}
						a := m.run(s.store, "destination", "AdminEffectFunction.ProcessBuiltinFunction", shard, false, call)
						wantAnswer := [][]byte{[]byte(AdminEffectFunctionName), id, env.legID}
						// The first success retains the exact native log (if any);
						// its response fields are the carrier's specified ACK.
						// The replay is not a second native execution and must
						// not repeat the log. Compare both full outputs.
						wantFirst := *expectedOutputs[i]
						wantFirst.ReturnData = wantAnswer
						wantFirst.GasRemaining = leg.GasLimit - price.Destination
						require.Equal(t, &wantFirst, a)
						replay := m.run(s.store, "destination-replay", "AdminEffectFunction.ProcessBuiltinFunction", shard, true, call)
						require.Equal(t, &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, ReturnData: wantAnswer, GasRemaining: wantFirst.GasRemaining}, replay)
						result, values := read(s, env.targetKey)
						require.Equal(t, env.result, result)
						require.Equal(t, expected[i], values)
						require.Equal(t, retained, s.value(core.SystemAccountAddress, w.appliedKey(id, ordinal)))
						m.state(w.meta.store, fmt.Sprintf("answer/leg-%d", i), "AdminEffects.Answer", core.MetachainShardId, true, func() error {
							used, e := w.effects.Answer(sp238EAnswer(shard, a.GasRemaining, a.ReturnData...))
							require.NoError(t, e)
							require.Equal(t, price.Success, used)
							m.gas("answer-reported-work", a.GasRemaining, a.GasRemaining-used)
							return e
						})
						m.persist(s.store, "destination-batch", shard, func() error { s.settle(); return nil })
						proof := w.evidence(s, id, ordinal)
						m.state(w.meta.store, fmt.Sprintf("completion-insufficient/leg-%d", i), "AdminEffects.Acknowledge", core.MetachainShardId, true, func() error {
							progress, e := w.effects.Acknowledge(id, ordinal, proof, price.Completion-1)
							require.ErrorIs(t, e, ErrCarrierUnderfunded)
							require.Equal(t, AdminEffectProgress{}, progress)
							return nil
						})
						require.Equal(t, &wantFunding, w.fundingState(id))
						closed := i == len(shards)-1
						m.state(w.meta.store, fmt.Sprintf("completion/leg-%d", i), "AdminEffects.Acknowledge", core.MetachainShardId, false, func() error {
							progress, e := w.effects.Acknowledge(id, ordinal, proof, price.Completion+5)
							require.NoError(t, e)
							require.Equal(t, AdminEffectProgress{Applied: true, Closed: closed, Remaining: 5}, progress)
							m.gas("callback-completion", price.Completion+5, progress.Remaining)
							m.proof("canonical-acknowledgement", proof)
							return e
						})
						wantFunding.Outcomes[0] |= 1 << ordinal
						wantFunding.Phase = CarrierOutcome
						if closed {
							wantFunding.Phase = CarrierTerminal
							count(0)
						} else {
							count(1)
						}
						require.Equal(t, &wantFunding, w.fundingState(id))
						m.state(w.meta.store, fmt.Sprintf("completion-replay/leg-%d", i), "AdminEffects.Acknowledge", core.MetachainShardId, true, func() error {
							progress, e := w.effects.Acknowledge(id, ordinal, proof, price.Completion+5)
							if closed {
								require.ErrorIs(t, e, ErrAdminEffectNotOpen)
								require.Equal(t, AdminEffectProgress{}, progress)
							} else {
								require.NoError(t, e)
								require.Equal(t, AdminEffectProgress{Remaining: price.Completion + 5}, progress)
							}
							return nil
						})
						require.Equal(t, &wantFunding, w.fundingState(id))
					}
					m.persist(w.meta.store, "source-effect-batch", core.MetachainShardId, nil)
					record, e := w.effects.Read(id)
					require.NoError(t, e)
					require.Nil(t, record)
					for i, shard := range shards {
						raw, e := w.effects.Leg(id, uint32(i))
						require.ErrorIs(t, e, ErrAdminEffectNotOpen)
						require.Nil(t, raw)
						_, values := read(w.shards[shard], request.Legs[i].Target)
						require.Equal(t, expected[i], values)
					}
					require.GreaterOrEqual(t, geom.builds, 4+len(shards))
					t.Logf("S11_GEOMETRY\t%s\t%t\t%d", label, balanced, geom.builds)
				})
			}
		}
	}
}

// Execute the same ordinary native function on the independent control
// store, preserving its complete output (including event logs). No carrier
// logic is used to derive these expected effect bytes.
func s11AdminNativeOracle(t *testing.T, s *sp232Shard, function string, target []byte, gas uint64, args [][]byte) *vmcommon.VMOutput {
	t.Helper()
	builtIn, err := s.builtIns.Get(function)
	require.NoError(t, err)
	var account vmcommon.UserAccountHandler
	if !bytes.Equal(target, core.SystemAccountAddress) {
		loaded, e := s.store.LoadAccount(target)
		require.NoError(t, e)
		account = loaded.(vmcommon.UserAccountHandler)
	}
	input := &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{
		CallerAddr: core.ESDTSCAddress, CallValue: big.NewInt(0), Arguments: args,
		GasProvided: gas, CurrentTxHash: []byte("leg result hash")},
		RecipientAddr: target, Function: function}
	output, err := builtIn.ProcessBuiltinFunction(nil, account, input)
	require.NoError(t, err)
	require.NotNil(t, output)
	require.Equal(t, vmcommon.Ok, output.ReturnCode)
	if account != nil {
		require.NoError(t, s.store.SaveAccount(account))
	}
	return output
}
