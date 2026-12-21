package processing

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/hashing/keccak"
	"github.com/multiversx/mx-chain-core-go/marshal"
	crypto "github.com/multiversx/mx-chain-crypto-go"
	"github.com/multiversx/mx-chain-crypto-go/signing"
	"github.com/multiversx/mx-chain-crypto-go/signing/ed25519"
	ed25519sig "github.com/multiversx/mx-chain-crypto-go/signing/ed25519/singlesig"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/vm"
)

// SP2-68 I2 (Rev17 F3) under owner entry 331, option E': the two
// PROTECTED_ORIGINAL routes, txProcessor.processDRWAOriginal and
// processDRWAHolderDecisionOriginal (process/transaction/drwaOriginalValidation.go),
// executed with a record naming a registered token on the protobuf WASM
// harness built from the creator's own functions (qualSixEHooks: the
// classified synthetic shard, installDRWAShardRegistry, both classifications,
// newDRWANativeDirectHolderOwner bound into the real transaction processor
// and the real V2 smart-contract processor; the production registry with
// qualCWRegulated registered by the production registration and delta).
// Every transaction is signed with an ed25519 key over the processor's own
// signing inputs and processed by the real transaction processor.
//
// Expected outcomes, fixed from the routes' code before any run (the cases
// and assertions of the SP2-68 factory tests before option E', which no
// longer reach these routes on the JSON-marshaller harness):
//   - an original the route selects whose bytes do not authenticate (another
//     chain, a signature of another message) is refused with UserError and
//     ErrTransactionNotExecutable wrapping ErrLeaseOriginalNotAuthenticated,
//     before any write: journal 0, every account unchanged;
//   - an authenticated original the installed owner does not admit, or one
//     signed with only its move-balance gas, is an ordinary failed
//     transaction (BLOCKABORT H1, H3): UserError and ErrFailedTransaction,
//     the sender's nonce +1, the payer charged exactly the failed
//     transaction's fee, no record written, the receiver unchanged, never
//     vm.ErrDRWAExecution;
//   - a holder decision of a shape that is not the decision original's
//     (relayed, receiver on another shard, nonzero value, guarded; EMSEL E4)
//     is not selected and takes the upstream built-in path: the reserved
//     built-in's public refusal, an ordinary failed transaction with the same
//     nonce, fee and no-effect assertions.

const qualSixEChain = "qualcw"

type qualSixESigner struct {
	key     crypto.PrivateKey
	address []byte
}

func qualSixENewSigner(t *testing.T) qualSixESigner {
	t.Helper()
	private, public := signing.NewKeyGenerator(ed25519.NewEd25519()).GeneratePair()
	address, err := public.ToByteArray()
	require.NoError(t, err)
	return qualSixESigner{key: private, address: address}
}

// qualSixEMessage is the native signing message over the processor's inputs
// (qualCWNode: NewPubkeyConverterMock(32), JsonMarshalizer; the retained
// source's keccak signing hasher).
func qualSixEMessage(t *testing.T, tx *transaction.Transaction) []byte {
	t.Helper()
	message, err := tx.GetDataForSigning(testscommon.NewPubkeyConverterMock(32), &marshal.JsonMarshalizer{}, keccak.NewKeccak())
	require.NoError(t, err)
	return message
}

func (s qualSixESigner) sign(t *testing.T, message []byte) []byte {
	t.Helper()
	signature, err := (&ed25519sig.Ed25519Signer{}).Sign(s.key, message)
	require.NoError(t, err)
	return signature
}

type qualSixEAccount struct {
	Nonce    uint64
	Balance  string
	DataRoot string
}

func qualSixEAccountOf(t *testing.T, n *qualCWShard, address []byte) qualSixEAccount {
	t.Helper()
	account, err := n.store.LoadAccount(address)
	require.NoError(t, err)
	user := account.(state.UserAccountHandler)
	return qualSixEAccount{Nonce: user.GetNonce(), Balance: user.GetBalance().String(), DataRoot: hex.EncodeToString(user.GetRootHash())}
}

func qualSixEFund(t *testing.T, n *qualCWShard, address []byte) {
	t.Helper()
	account, err := n.store.LoadAccount(address)
	require.NoError(t, err)
	require.NoError(t, account.(state.UserAccountHandler).AddToBalance(new(big.Int).Exp(big.NewInt(10), big.NewInt(18), nil)))
	require.NoError(t, n.store.SaveAccount(account))
}

type qualSixECase struct {
	otherChain, otherMessage, relayed, receiverOnOtherShard, guarded bool
	value                                                            int64
	moveGasOnly                                                      bool
	toSelf                                                           bool
}

type qualSixEOriginalOutcome struct {
	code          vmcommon.ReturnCode
	err           error
	journal       int
	fee           *big.Int
	start, root   []byte
	sender, payer []byte
	// before / after of the sender, the payer (the relayer when relayed),
	// the receiver and the system account that holds DRWA records.
	before, after map[string]qualSixEAccount
}

// qualSixERunOriginal signs and processes one original naming a registered
// token's record on a fresh pair node, reading the journal at once.
func qualSixERunOriginal(t *testing.T, n *qualCWShard, name string, c qualSixECase) qualSixEOriginalOutcome {
	t.Helper()
	sender := qualSixENewSigner(t)
	receiver := bytes.Repeat([]byte{0x2c}, 32)
	if c.toSelf {
		receiver = sender.address
	}
	qualSixEFund(t, n, sender.address)
	qualSixEFund(t, n, receiver)
	body := qualSixEBodyFor(t, name, qualCWRegulated, receiver)
	certificates := qualSixEFrame(t, []byte("synthetic certificate set (no authority)"))
	tx := &transaction.Transaction{Nonce: 0, Value: big.NewInt(c.value), SndAddr: sender.address, RcvAddr: bytes.Clone(receiver),
		GasPrice: qualCWGasPrice, GasLimit: 5_000_000, ChainID: []byte(qualSixEChain), Version: 1,
		Data: []byte(name + "@" + hex.EncodeToString(body) + "@" + hex.EncodeToString(certificates))}
	if c.moveGasOnly {
		tx.GasLimit = qualCWFees().ComputeGasLimit(tx)
	}
	var relayer qualSixESigner
	payer := sender.address
	if c.relayed {
		relayer = qualSixENewSigner(t)
		qualSixEFund(t, n, relayer.address)
		tx.RelayerAddr, payer = relayer.address, relayer.address
		tx.GasLimit += 50_000
	}
	var guardian qualSixESigner
	if c.guarded {
		// A guarded sender: the account's guarded flag and its active
		// guardian, and a guarded transaction co-signed by that guardian.
		guardian = qualSixENewSigner(t)
		tx.GuardianAddr, tx.Version, tx.Options = guardian.address, 2, transaction.MaskGuardedTransaction
		loaded, err := n.store.LoadAccount(sender.address)
		require.NoError(t, err)
		account := loaded.(state.UserAccountHandler)
		account.SetCodeMetadata((&vmcommon.CodeMetadata{Guarded: true}).ToBytes())
		require.NoError(t, n.store.SaveAccount(account))
		qualSixEGuardians[string(sender.address)] = guardian.address
		t.Cleanup(func() { delete(qualSixEGuardians, string(sender.address)) })
	}
	if c.receiverOnOtherShard {
		shards := n.pcf.bootstrapComponents.ShardCoordinator().(*testscommon.ShardsCoordinatorMock)
		previous := shards.ComputeIdCalled
		shards.ComputeIdCalled = func(address []byte) uint32 {
			if bytes.Equal(address, receiver) {
				return 1
			}
			return previous(address)
		}
		t.Cleanup(func() { shards.ComputeIdCalled = previous })
	}
	if c.otherChain {
		tx.ChainID = []byte("another chain")
	}
	message := qualSixEMessage(t, tx)
	tx.Signature = sender.sign(t, message)
	if c.otherMessage {
		tx.Signature = sender.sign(t, append([]byte("another message "), message...))
	}
	if c.relayed {
		tx.RelayerSignature = relayer.sign(t, message)
	}
	if c.guarded {
		tx.GuardianSignature = guardian.sign(t, message)
	}
	start, err := n.store.Commit()
	require.NoError(t, err)
	if n.hk.committed != nil {
		n.hk.committed(t)
	}
	watched := map[string][]byte{"sender": sender.address, "payer": payer, "receiver": receiver, "system": qualCWSystemAccount()}
	out := qualSixEOriginalOutcome{start: start, sender: sender.address, payer: payer, fee: qualCWFees().ComputeTxFee(tx),
		before: map[string]qualSixEAccount{}, after: map[string]qualSixEAccount{}}
	for label, address := range watched {
		out.before[label] = qualSixEAccountOf(t, n, address)
	}
	if n.hk.begin != nil {
		n.hk.begin(t)
	}
	// The block's evaluated header, as the block processor begins it.
	_, end, err := qualSP224Evaluate(t, n.hook, qualSP224Header(0, 12, 440, 1234567))
	require.NoError(t, err)
	out.code, out.err = n.txs.ProcessTransaction(tx)
	end()
	out.journal = n.store.JournalLen()
	out.root, err = n.store.Commit()
	require.NoError(t, err)
	if n.hk.committed != nil {
		n.hk.committed(t)
	}
	for label, address := range watched {
		out.after[label] = qualSixEAccountOf(t, n, address)
	}
	return out
}

// qualSixEBodyFor is qualSixEBody with the decision's holder set to the
// transaction's receiver (the supply record has no holder field).
func qualSixEBodyFor(t *testing.T, name, token string, holder []byte) []byte {
	t.Helper()
	if name == drwa.NativeInitialSupplyFunctionName {
		return qualSixEBody(t, name, token)
	}
	commitment := bytes.Repeat([]byte{0x09}, 32)
	if name == drwa.NativeHolderEligibilityFunction {
		return qualSixEFrame(t, []byte(token), bytes.Clone(holder), qualSixEU64(1), qualSixEU64(1), qualSixEU64(1), []byte{1}, []byte{1},
			[]byte{1}, []byte{0}, []byte{0}, qualSixEU64(10), qualSixEU64(20), commitment, qualSixEU64(1))
	}
	return qualSixEFrame(t, []byte(token), bytes.Clone(holder), qualSixEU64(1), qualSixEU64(1), qualSixEU64(1), []byte{1},
		qualSixEU64(30), commitment, qualSixEU64(1))
}

const qualSixENotAuthenticated = "transaction is not executable and gas will not be consumed: DRWA lease-bound original not authenticated at execution"

func (o qualSixEOriginalOutcome) requireNotAuthenticated(t *testing.T, cause string) {
	t.Helper()
	require.EqualError(t, o.err, qualSixENotAuthenticated+cause)
	require.ErrorIs(t, o.err, process.ErrTransactionNotExecutable)
	require.ErrorIs(t, o.err, nativeValidation.ErrLeaseOriginalNotAuthenticated)
	require.False(t, errors.Is(o.err, vm.ErrDRWAExecution), "a property of the transaction's bytes, never an execution fault")
	require.Equal(t, vmcommon.UserError, o.code)
	require.Zero(t, o.journal, "nothing is written at the refusal")
	require.Equal(t, o.start, o.root, "the committed root is unchanged")
	require.Equal(t, o.before, o.after, "sender, payer, receiver and the system account are unchanged")
}

// requireOrdinaryFailure: an ordinary failed transaction, nothing else.
func (o qualSixEOriginalOutcome) requireOrdinaryFailure(t *testing.T) {
	t.Helper()
	require.False(t, errors.Is(o.err, vm.ErrDRWAExecution), "never the block-stopping class (err=%v)", o.err)
	require.Equal(t, vmcommon.UserError, o.code, "err=%v", o.err)
	require.True(t, o.err == process.ErrFailedTransaction, "an ordinary failed transaction (err=%v)", o.err)
	require.Equal(t, o.before["sender"].Nonce+1, o.after["sender"].Nonce, "the sender's nonce is consumed")
	payerBefore, _ := new(big.Int).SetString(o.before["payer"].Balance, 10)
	payerAfter, _ := new(big.Int).SetString(o.after["payer"].Balance, 10)
	require.Equal(t, o.fee, new(big.Int).Sub(payerBefore, payerAfter), "the payer is charged exactly the failed transaction's fee")
	require.Equal(t, o.before["sender"].DataRoot, o.after["sender"].DataRoot, "no record at the sender")
	require.Equal(t, o.before["system"], o.after["system"], "no record at the system account")
	if !bytes.Equal(o.sender, o.payer) {
		require.Equal(t, o.before["sender"].Balance, o.after["sender"].Balance, "the relayed sender pays nothing")
	}
	require.Equal(t, o.before["receiver"], o.after["receiver"], "the receiver is unchanged: no value, no record")
}

// processDRWAOriginal through the supply original, on both DRWA profiles
// that install it: the classified synthetic shard and a DRWA deployment that
// is not the synthetic profile (DRWASupplyChange is installed on every DRWA
// execution shard, drwaShardRegistry.go:63; the SP2-68 base ran these cases
// on the non-synthetic deployed node).
func TestQualClaudeSixEPrimeProtectedOriginalRoute(t *testing.T) {
	name := drwa.NativeInitialSupplyFunctionName
	for _, profile := range []struct {
		label     string
		synthetic bool
	}{{"classified_synthetic", true}, {"deployed", false}} {
		for label, c := range map[string]qualSixECase{
			"another_chain":                          {toSelf: true, otherChain: true},
			"signature_of_another_message":           {toSelf: true, otherMessage: true},
			"authenticated_without_supply_admission": {toSelf: true},
		} {
			c, profile := c, profile
			t.Run(profile.label+"/"+label, func(t *testing.T) {
				_, deployed, _ := qualSixEPairOf(t, 12, profile.synthetic)
				out := qualSixERunOriginal(t, deployed, name, c)
				t.Logf("%s %s: code=%v err=%v journal=%d", profile.label, label, out.code, out.err, out.journal)
				switch label {
				case "another_chain":
					out.requireNotAuthenticated(t, "")
				case "signature_of_another_message":
					out.requireNotAuthenticated(t, ": ed25519: invalid signature")
				default:
					// The executor owns payment and nonce; the owner refuses
					// the unadmitted supply; no token is credited.
					require.Equal(t, vmcommon.UserError, out.code)
					require.True(t, out.err == process.ErrFailedTransaction, "an ordinary failed transaction (err=%v)", out.err)
					require.False(t, errors.Is(out.err, vm.ErrDRWAExecution))
					require.Equal(t, out.before["sender"].Nonce+1, out.after["sender"].Nonce)
					before, _ := new(big.Int).SetString(out.before["sender"].Balance, 10)
					after, _ := new(big.Int).SetString(out.after["sender"].Balance, 10)
					require.Equal(t, out.fee, new(big.Int).Sub(before, after), "the executor's native payment: exactly the fee")
					require.Equal(t, out.before["sender"].DataRoot, out.after["sender"].DataRoot, "no supply is credited")
					require.Equal(t, out.before["system"], out.after["system"])
				}
			})
		}
	}
}

func TestQualClaudeSixEPrimeProtectedHolderDecisionOriginal(t *testing.T) {
	for _, name := range []string{drwa.NativeHolderEligibilityFunction, drwa.NativeHolderFinancialCrimeFunction} {
		for label, c := range map[string]qualSixECase{
			"another_chain":                   {otherChain: true},
			"signature_of_another_message":    {otherMessage: true},
			"authenticated_without_admission": {},
			"move_balance_gas_only":           {moveGasOnly: true},
			"relayed":                         {relayed: true},
			"receiver_on_other_shard":         {receiverOnOtherShard: true},
			"nonzero_value":                   {value: 1},
			"guarded":                         {guarded: true},
		} {
			c := c
			t.Run(fmt.Sprintf("%s/%s", name, label), func(t *testing.T) {
				_, deployed, _ := qualSixEPair(t, 12)
				out := qualSixERunOriginal(t, deployed, name, c)
				t.Logf("%s %s: code=%v err=%v journal=%d", name, label, out.code, out.err, out.journal)
				switch label {
				case "another_chain":
					out.requireNotAuthenticated(t, "")
				case "signature_of_another_message":
					out.requireNotAuthenticated(t, ": ed25519: invalid signature")
				default:
					out.requireOrdinaryFailure(t)
				}
			})
		}
	}
}

// R4 (registration lag across shards). The execution classification reads
// the executing shard's own registry. A cross-shard transaction naming an
// original executes twice, at the source and at the destination
// (shardProcess.go processTransaction on both), so while a registration
// propagates the two shards can classify it differently. Every original's
// own route needs a same-shard shape (supply: sender = receiver,
// nativeInitialSupplyOwner.go selectInitialSetupSupply; decisions: sender
// and receiver in this shard, holderNativeDecisionIngress.go
// SelectHolderDecisionOriginal), so neither shard selects the DRWA route for
// it. Here the destination half runs on a destination that has applied the
// registration and on one that has not.
func TestQualClaudeSixEPrimeCrossShardRegistrationLag(t *testing.T) {
	for _, name := range qualSixEOriginals {
		t.Run(name, func(t *testing.T) {
			outcomes := map[string]qualSixReservedOutcome{}
			for _, registered := range []bool{true, false} {
				var owner *drwa.NativeDirectHolderOwner
				n := qualCWNode(t, qualSixEHooks(&owner))
				if registered {
					n = qualCWRegister(t, n)
				}
				qualSixReservedAt(t, n, 12)
				source := bytes.Repeat([]byte{0x3d}, 32)
				shards := n.pcf.bootstrapComponents.ShardCoordinator().(*testscommon.ShardsCoordinatorMock)
				previous := shards.ComputeIdCalled
				shards.ComputeIdCalled = func(address []byte) uint32 {
					if bytes.Equal(address, source) {
						return 1
					}
					return previous(address)
				}
				body := qualSixEBodyFor(t, name, qualCWRegulated, qualCWUser2)
				tx := &transaction.Transaction{Nonce: 0, Value: big.NewInt(3), SndAddr: source, RcvAddr: bytes.Clone(qualCWUser2),
					GasPrice: qualCWGasPrice, GasLimit: 5_000_000, ChainID: []byte(qualSixEChain), Version: 1,
					Data: []byte(name + "@" + hex.EncodeToString(body) + "@" + hex.EncodeToString(qualSixEFrame(t, []byte("certificate"))))}
				execution := n.pcf.drwaNativeCarrierTypes
				first, second, _ := execution.ComputeTransactionType(tx)
				if registered {
					require.Equal(t, process.BuiltInFunctionCall, first)
					require.Equal(t, process.BuiltInFunctionCall, second)
				} else {
					require.Equal(t, process.MoveBalance, first)
					require.Equal(t, process.MoveBalance, second)
				}
				_, end, err := qualSP224Evaluate(t, n.hook, qualSP224Header(0, 12, 440, 1234567))
				require.NoError(t, err)
				step := n.execute("destination/"+name, tx)
				end()
				out := qualSixReservedObserve(t, n, step, nil)
				label := map[bool]string{true: "applied", false: "lagging"}[registered]
				outcomes[label] = out
				t.Logf("%s destination: %s", label, qualCWJSON(t, out))
				require.NotContains(t, out.Err, vm.ErrDRWAExecution.Error(), "never the block-stopping class")
			}
			// The lagging destination is upstream's destination half: the
			// value is credited.
			require.Equal(t, vmcommon.Ok.String(), outcomes["lagging"].Code)
			require.Equal(t, "100000000000000000003/00", outcomes["lagging"].Other)
			// The applied destination: not the DRWA route (the source is on
			// another shard); the built-in path refuses publicly, an ordinary
			// failure that credits nothing and returns the value to the sender.
			applied := outcomes["applied"]
			require.Equal(t, vmcommon.UserError.String(), applied.Code)
			require.Empty(t, applied.Err, "no error reaches the block processor")
			require.Equal(t, []string{"@" + hex.EncodeToString([]byte("user error")) + "|value=3"}, applied.Returned,
				"one result returns the value to the source with the user error")
			require.Equal(t, "100000000000000000000/00", applied.Other, "nothing is credited")
		})
	}
}
