package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"reflect"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"
)

var sp247Deny = errors.New("fixture deterministic destination denial")
var sp247Unavailable = errors.New("fixture dependency unavailable")
var sp247Reg = []byte("NONFUNG-abcdef")
var sp247Ord = []byte("ORDINARY-abcdef")
var sp247OutcomeKey = []byte("fixture/ordered-batch-outcome")
var sp247OpenKey = []byte("fixture/ordered-batch-open")

const sp247Route = "MultiESDTNFTTransfer"

// Test-only admitted owner. Real native AccountsDB, built-in, metadata,
// funding and accumulator are used; canonical transport and legal policy
// remain fixture premises, not an admitted network carrier.
type sp247Host struct {
	t                                                                                       *testing.T
	store                                                                                   *qualNativeStore
	plan                                                                                    orderedBatch
	delivery                                                                                orderedBatchDelivery
	price                                                                                   CarrierPrice
	funding                                                                                 *CarrierFunding
	effects                                                                                 *OpenEffects
	regulated                                                                               map[string]bool
	deny                                                                                    int
	checkErr, classifyErr, reserveErr, finishErr, verifyErr, readErr, publishErr, outputErr error
	failMode                                                                                string
	legChecks                                                                               []int
	reservations, finishes, publishes                                                       int
	published                                                                               string
	before                                                                                  []byte
}

func (h *sp247Host) IsInterfaceNil() bool { return h == nil }
func (h *sp247Host) ClassifyToken(id []byte) (bool, error) {
	require.NotEqual(h.t, vmcommon.EGLDIdentifier, string(id))
	return h.regulated[string(id)], h.classifyErr
}
func (h *sp247Host) CheckBatch(b orderedBatch) error {
	h.plan = b
	if h.failMode == "mutating policy" {
		qualRecordPut(h.t, h.store, sp247OutcomeKey, []byte("fixture write refused"))
	}
	return h.checkErr
}
func (h *sp247Host) CheckRegulatedLeg(b orderedBatch, i int) error {
	h.legChecks = append(h.legChecks, i)
	if i == h.deny {
		return sp247Deny
	}
	return nil
}
func (h *sp247Host) ReserveSourceBatch(b orderedBatch) error {
	h.reservations++
	if h.reserveErr != nil {
		return h.reserveErr
	}
	hash := blake2b.NewBlake2b()
	h.delivery = orderedBatchDelivery{identity: valueEffectIdentity{sp247Route, b.token, hash.Compute("fixture-effect"), hash.Compute("fixture-context" + string(b.digest))}, expected: b, price: h.price}
	if h.funding != nil {
		_, err := h.funding.Accept(sp247Route, h.delivery.identity.effect, 1, sp279Total(h.price, 1))
		if err != nil {
			return err
		}
		if err = h.effects.Add(b.token, h.delivery.identity.effect, h.delivery.identity.commitment); err != nil {
			return err
		}
		qualRecordPut(h.t, h.store, sp247OpenKey, h.delivery.identity.commitment)
	}
	return nil
}
func (h *sp247Host) FinishSourceBatch(b orderedBatch, o *vmcommon.VMOutput) error {
	h.finishes++
	if h.finishErr != nil {
		return h.finishErr
	}
	if h.failMode == "bad source output" {
		o.ReturnCode = vmcommon.UserError
		return nil
	}
	if h.reservations > 0 {
		if !batchOneOutcome(o) {
			return sp247Unavailable
		}
		a := o.OutputAccounts[string(b.destination)]
		if a == nil {
			return sp247Unavailable
		}
		h.delivery.payload = bytes.Clone(a.OutputTransfers[0].Data)
	}
	return nil
}
func (h *sp247Host) VerifyIncomingBatch(i *vmcommon.ContractCallInput, e []byte) (orderedBatchDelivery, error) {
	if h.verifyErr != nil {
		return orderedBatchDelivery{}, h.verifyErr
	}
	f, args, err := parsers.NewCallArgsParser().ParseData(string(h.delivery.payload))
	if err != nil || !bytes.Equal(e, []byte("fixture canonical proof")) || f != i.Function || !reflect.DeepEqual(args, i.Arguments) {
		return orderedBatchDelivery{}, sp247Unavailable
	}
	return h.delivery, h.verifyErr
}
func (h *sp247Host) ReadBatchOutcome(d orderedBatchDelivery) (string, error) {
	if h.readErr != nil {
		return "", h.readErr
	}
	if h.failMode == "late read unavailable" && h.publishes != 0 {
		return "", sp247Unavailable
	}
	a, err := h.store.GetExistingAccount(core.SystemAccountAddress)
	if err != nil {
		return "", err
	}
	v, _, err := a.(state.UserAccountHandler).RetrieveValue(sp247OutcomeKey)
	return string(v), err
}
func (h *sp247Host) FailureGas(d orderedBatchDelivery, e error) (uint64, error) {
	if !errors.Is(e, sp247Deny) {
		return 0, sp247Unavailable
	}
	if h.failMode == "gas" {
		return d.price.Destination + 1, nil
	}
	return 5, nil
}
func (h *sp247Host) PublishBatchOutcome(d orderedBatchDelivery, b orderedBatch, kind string, remaining uint64, o *vmcommon.VMOutput) error {
	h.publishes++
	if kind == batchRefunded {
		root, err := h.store.RootHash()
		require.NoError(h.t, err)
		require.Equal(h.t, h.before, root, "whole destination restored before refund")
		require.Zero(h.t, h.store.JournalLen())
	}
	require.Equal(h.t, h.delivery.expected.digest, b.digest)
	require.GreaterOrEqual(h.t, remaining, max(d.price.Success, d.price.Refund)+d.price.Completion)
	data := bytes.Clone(d.payload)
	if h.failMode == "partial payload" {
		data = data[:len(data)/2]
	}
	transfer := vmcommon.OutputTransfer{Data: data, Value: new(big.Int), GasLimit: d.price.Completion, SenderAddress: bytes.Clone(b.destination)}
	o.OutputAccounts = map[string]*vmcommon.OutputAccount{string(b.source): {Address: bytes.Clone(b.source), OutputTransfers: []vmcommon.OutputTransfer{transfer}}}
	if h.failMode == "two outcomes" {
		o.OutputAccounts[string(b.source)].OutputTransfers = append(o.OutputAccounts[string(b.source)].OutputTransfers, transfer)
	}
	if h.failMode != "missing record" {
		qualRecordPut(h.t, h.store, sp247OutcomeKey, []byte(kind))
	}
	h.published = kind
	return h.publishErr
}
func (h *sp247Host) VerifyBatchOutcomeOutput(d orderedBatchDelivery, b orderedBatch, kind string, v batchOutcomeView) error {
	if h.outputErr != nil {
		return h.outputErr
	}
	if !bytes.Equal(v.receiver, b.source) || !bytes.Equal(v.transfer.Data, d.payload) {
		return sp247Unavailable
	}
	// A verifier cannot mutate the actual native output by alias.
	v.transfer.Data[0] ^= 1
	return nil
}
func sp247NewHost(t *testing.T, f *routeOperationTestFixture) *sp247Host {
	return &sp247Host{t: t, store: f.store, regulated: map[string]bool{string(sp247Reg): true}, deny: -1, price: sp279Old}
}
func sp247Codec(t *testing.T, s state.AccountsAdapter) *registrationRecords {
	r, e := newRegistrationRecords(s, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096)
	require.NoError(t, e)
	return r
}
func sp247Run(t *testing.T, f *routeOperationTestFixture, s state.AccountsAdapter, h *sp247Host, receive bool, evidence []byte) (*vmcommon.VMOutput, error) {
	t.Helper()
	b, e := NewRollbackContainment(s)
	require.NoError(t, e)
	c := sp247Codec(t, s)
	f.args.Accounts = s
	o := f.operation(t)
	var output *vmcommon.VMOutput
	e = b.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		var err error
		if receive {
			output, err = o.receiveOrderedBatch(op, b, c, h, f.input, evidence, f.resolve, 8, 32)
		} else {
			output, err = o.executeOrderedBatch(op, b, c, h, f.input, f.resolve, 8, 32)
		}
		if err != nil || output == nil {
			return nil, err
		}
		return []*vmcommon.VMOutput{output}, nil
	})
	if e != nil {
		return nil, e
	}
	_, outputs, e := b.Commit()
	require.NoError(t, e)
	if len(outputs) > 0 {
		return outputs[0], nil
	}
	return nil, nil
}

func sp247Key(id []byte, nonce byte) []byte {
	k := append([]byte(core.ProtectedKeyPrefix+core.ESDTKeyIdentifier), id...)
	if nonce != 0 {
		k = append(k, nonce)
	}
	return k
}
func sp247Fixture(t *testing.T, sourceShard, destShard, self uint32) *routeOperationTestFixture {
	t.Helper()
	f := &routeOperationTestFixture{store: qualRegistrationStore(t, 0), source: bytes.Repeat([]byte{1}, 32), destination: bytes.Repeat([]byte{2}, 32)}
	f.source[31], f.destination[31] = byte(sourceShard), byte(destShard)
	c, e := sharding.NewMultiShardCoordinator(3, self)
	require.NoError(t, e)
	f.args = routeBuiltinArgs(f.store, c, f.source)
	for i, a := range [][]byte{f.source, f.destination, core.SystemAccountAddress} {
		u, e := f.store.LoadAccount(a)
		require.NoError(t, e)
		user := u.(vmcommon.UserAccountHandler)
		n := int64(100)
		if i == 1 {
			n = 20
		}
		if i < 2 {
			require.NoError(t, user.AddToBalance(new(big.Int).Sub(big.NewInt(n), user.GetBalance())))
		}
		for _, item := range []struct {
			id     []byte
			nonce  byte
			family core.ESDTType
		}{{sp247Ord, 0, core.Fungible}, {sp247Reg, 1, core.SemiFungible}, {sp247Reg, 2, core.SemiFungible}} {
			if i == 2 && item.nonce == 0 {
				continue
			}
			v := &esdt.ESDigitalToken{Type: uint32(item.family), Value: big.NewInt(n)}
			if item.nonce != 0 {
				v.TokenMetaData = &esdt.MetaData{Nonce: uint64(item.nonce), Name: []byte("fixture metadata"), URIs: [][]byte{[]byte("fixture URI")}}
			}
			raw, e := f.args.Marshalizer.Marshal(v)
			require.NoError(t, e)
			require.NoError(t, user.AccountDataHandler().SaveKeyValue(sp247Key(item.id, item.nonce), raw))
		}
		require.NoError(t, f.store.SaveAccount(user))
	}
	_, e = f.store.Commit()
	require.NoError(t, e)
	f.input = &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: f.source, CallValue: new(big.Int), GasProvided: 20000, Arguments: [][]byte{f.destination, {3}, sp247Ord, {}, {10}, sp247Reg, {1}, {10}, []byte(vmcommon.EGLDIdentifier), {}, {5}}}, RecipientAddr: f.source, Function: sp247Route}
	return f
}

func sp247Incoming(t *testing.T, src *sp247Host, dest *routeOperationTestFixture) *sp247Host {
	t.Helper()
	h := sp247NewHost(t, dest)
	h.delivery = src.delivery
	f, args, e := parsers.NewCallArgsParser().ParseData(string(h.delivery.payload))
	require.NoError(t, e)
	dest.input = &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: dest.source, CallValue: new(big.Int), GasProvided: sp279Leg(h.delivery.price), Arguments: args}, RecipientAddr: dest.destination, Function: f}
	h.before, e = dest.store.RootHash()
	require.NoError(t, e)
	return h
}
func sp247Root(t *testing.T, s state.AccountsAdapter) []byte {
	r, e := s.RootHash()
	require.NoError(t, e)
	return r
}
func sp247AssertBalances(t *testing.T, f *routeOperationTestFixture, address []byte, ordinary, sft, egld int64) {
	require.Equal(t, big.NewInt(ordinary), f.balance(t, address))
	require.Equal(t, big.NewInt(sft), f.sftBalance(t, address))
	a, e := f.store.GetExistingAccount(address)
	require.NoError(t, e)
	require.Equal(t, big.NewInt(egld), a.(vmcommon.UserAccountHandler).GetBalance())
}
func TestSP247MixedThreeShard(t *testing.T) {
	for s := uint32(0); s < 3; s++ {
		t.Run(fmt.Sprint(s), func(t *testing.T) {
			d, other := (s+1)%3, (s+2)%3
			src := sp247Fixture(t, s, d, s)
			h := sp247NewHost(t, src)
			sp247PrepareFunding(t, src, h)
			out, e := sp247Run(t, src, src.store, h, false, nil)
			require.NoError(t, e)
			require.NotNil(t, out)
			require.Equal(t, []int{1}, h.legChecks)
			require.Equal(t, 1, h.reservations)
			require.Equal(t, 1, h.finishes)
			require.Equal(t, []string{batchOrdinary, batchRegulated, batchEGLD}, []string{h.plan.legs[0].kind, h.plan.legs[1].kind, h.plan.legs[2].kind})
			sp247AssertBalances(t, src, src.source, 90, 90, 95)
			dest := sp247Fixture(t, s, d, d)
			dh := sp247Incoming(t, h, dest)
			out, e = sp247Run(t, dest, dest.store, dh, true, []byte("fixture canonical proof"))
			require.NoError(t, e)
			require.True(t, batchOneOutcome(out))
			require.Equal(t, batchSettled, dh.published)
			sp247AssertBalances(t, dest, dest.destination, 30, 30, 25)
			completion := &sp247Completion{f: src, source: h, kind: batchSettled, payload: bytes.Clone(h.delivery.payload)}
			completion.proof = sp247Proof(h.delivery, batchSettled)
			require.NoError(t, sp247Complete(t, completion, completion.proof, h.price.Completion))
			sp247AssertBalances(t, src, src.source, 90, 90, 95)
			terminal := sp247Root(t, src.store)
			require.NoError(t, sp247Complete(t, completion, completion.proof, 0))
			require.Equal(t, terminal, sp247Root(t, src.store))
			require.Equal(t, 1, completion.applications)
			count, _, err := h.effects.Read(h.delivery.identity.token)
			require.NoError(t, err)
			require.Zero(t, count)

			root := sp247Root(t, dest.store)
			out, e = sp247Run(t, dest, dest.store, dh, true, []byte("fixture canonical proof"))
			require.NoError(t, e)
			require.Nil(t, out)
			require.Equal(t, 1, dh.publishes)
			require.Equal(t, root, sp247Root(t, dest.store))
			third := sp247Fixture(t, s, d, other)
			th := sp247Incoming(t, h, third)
			root = sp247Root(t, third.store)
			out, e = sp247Run(t, third, third.store, th, true, []byte("fixture canonical proof"))
			require.Error(t, e)
			require.Nil(t, out)
			require.Equal(t, root, sp247Root(t, third.store))
		})
	}
}

// This wrapper injects one deterministic fixture rejection in the actual
// native destination leg write. Native earlier legs have really run; the
// entire attempt must be reverted before the single return is emitted.
type sp247FaultStore struct {
	*qualNativeStore
	address  []byte
	asset    string
	failRead bool
	failure  error
	hits     int
}
type sp247FaultUser struct {
	vmcommon.UserAccountHandler
	s *sp247FaultStore
}
type sp247FaultData struct {
	vmcommon.AccountDataHandler
	s *sp247FaultStore
}

func (s *sp247FaultStore) wrap(a vmcommon.AccountHandler, e error) (vmcommon.AccountHandler, error) {
	if e != nil {
		return a, e
	}
	if u, ok := a.(vmcommon.UserAccountHandler); ok && bytes.Equal(u.AddressBytes(), s.address) {
		return &sp247FaultUser{u, s}, nil
	}
	return a, nil
}
func (s *sp247FaultStore) LoadAccount(a []byte) (vmcommon.AccountHandler, error) {
	return s.wrap(s.qualNativeStore.LoadAccount(a))
}
func (s *sp247FaultStore) GetExistingAccount(a []byte) (vmcommon.AccountHandler, error) {
	return s.wrap(s.qualNativeStore.GetExistingAccount(a))
}
func (s *sp247FaultStore) SaveAccount(a vmcommon.AccountHandler) error {
	if u, ok := a.(*sp247FaultUser); ok {
		a = u.UserAccountHandler
	}
	return s.qualNativeStore.SaveAccount(a)
}
func (u *sp247FaultUser) AccountDataHandler() vmcommon.AccountDataHandler {
	return &sp247FaultData{u.UserAccountHandler.AccountDataHandler(), u.s}
}
func (u *sp247FaultUser) AddToBalance(v *big.Int) error {
	if u.s.asset == vmcommon.EGLDIdentifier {
		u.s.hits++
		return u.s.failure
	}
	return u.UserAccountHandler.AddToBalance(v)
}
func (d *sp247FaultData) RetrieveValue(k []byte) ([]byte, uint32, error) {
	if d.s.failRead && (d.s.asset == string(sp247Ord) && bytes.Equal(k, sp247Key(sp247Ord, 0)) || d.s.asset == string(sp247Reg) && bytes.Equal(k, sp247Key(sp247Reg, 1))) {
		d.s.hits++
		return nil, 0, d.s.failure
	}
	return d.AccountDataHandler.RetrieveValue(k)
}
func (d *sp247FaultData) SaveKeyValue(k, v []byte) error {
	if d.s.asset == string(sp247Ord) && bytes.Equal(k, sp247Key(sp247Ord, 0)) || d.s.asset == string(sp247Reg) && bytes.Equal(k, sp247Key(sp247Reg, 1)) {
		d.s.hits++
		return d.s.failure
	}
	return d.AccountDataHandler.SaveKeyValue(k, v)
}

func TestSP247EveryNativeLegFailureFullReturn(t *testing.T) {
	for i, asset := range []string{string(sp247Ord), string(sp247Reg), vmcommon.EGLDIdentifier} {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			src := sp247Fixture(t, 1, 2, 1)
			sh := sp247NewHost(t, src)
			sp247PrepareFunding(t, src, sh)
			_, e := sp247Run(t, src, src.store, sh, false, nil)
			require.NoError(t, e)
			dst := sp247Fixture(t, 1, 2, 2)
			h := sp247Incoming(t, sh, dst)
			fault := &sp247FaultStore{qualNativeStore: dst.store, address: dst.destination, asset: asset, failure: sp247Deny}
			out, e := sp247Run(t, dst, fault, h, true, []byte("fixture canonical proof"))
			require.NoError(t, e)
			require.Equal(t, 1, fault.hits)
			require.Equal(t, batchRefunded, h.published)
			require.Equal(t, 1, h.publishes)
			require.True(t, batchOneOutcome(out))
			require.Equal(t, h.delivery.payload, out.OutputAccounts[string(dst.source)].OutputTransfers[0].Data)
			sp247AssertBalances(t, dst, dst.destination, 20, 20, 20)
			r := sp247Root(t, dst.store)
			out, e = sp247Run(t, dst, fault, h, true, []byte("fixture canonical proof"))
			require.NoError(t, e)
			require.Nil(t, out)
			require.Equal(t, r, sp247Root(t, dst.store))
			require.Equal(t, 1, h.publishes)
			require.Equal(t, 1, fault.hits)
			completion := &sp247Completion{f: src, source: sh, kind: batchRefunded, proof: sp247Proof(h.delivery, batchRefunded), payload: bytes.Clone(h.delivery.payload)}
			root := sp247Root(t, src.store)
			require.Error(t, sp247Complete(t, completion, []byte("invalid evidence"), sh.price.Completion))
			require.Equal(t, root, sp247Root(t, src.store))
			require.NoError(t, sp247Complete(t, completion, completion.proof, sh.price.Completion))
			sp247AssertBalances(t, src, src.source, 100, 100, 100)
			require.Equal(t, 1, completion.applications)
			terminal := sp247Root(t, src.store)
			require.NoError(t, sp247Complete(t, completion, completion.proof, 0))
			require.Equal(t, terminal, sp247Root(t, src.store))
			require.Equal(t, 1, completion.applications)
			retained, err := sh.funding.Read(sp247Route, sh.delivery.identity.effect)
			require.NoError(t, err)
			require.Equal(t, CarrierTerminal, retained.Phase)
			count, _, err := sh.effects.Read(sh.delivery.identity.token)
			require.NoError(t, err)
			require.Zero(t, count)
		})
	}
}

func TestSP247RegulatedDenialAtEveryPosition(t *testing.T) {
	for i := 0; i < 3; i++ {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			src := sp247Fixture(t, 1, 2, 1)
			args := src.input.Arguments
			legs := [][][]byte{args[2:5], args[5:8], args[8:11]}
			leg := legs[1]
			legs[1] = legs[i]
			legs[i] = leg
			src.input.Arguments = append(append(append(append([][]byte{}, args[:2]...), legs[0]...), legs[1]...), legs[2]...)
			sh := sp247NewHost(t, src)
			_, e := sp247Run(t, src, src.store, sh, false, nil)
			require.NoError(t, e)
			dst := sp247Fixture(t, 1, 2, 2)
			h := sp247Incoming(t, sh, dst)
			h.deny = i
			out, e := sp247Run(t, dst, dst.store, h, true, []byte("fixture canonical proof"))
			require.NoError(t, e)
			require.Equal(t, batchRefunded, h.published)
			require.Equal(t, []int{i}, h.legChecks)
			require.Equal(t, h.delivery.payload, out.OutputAccounts[string(dst.source)].OutputTransfers[0].Data)
			sp247AssertBalances(t, dst, dst.destination, 20, 20, 20)
		})
	}
}

func TestSP247SourceAndSameShardAtomicDenials(t *testing.T) {
	for name, mutate := range map[string]func(*routeOperationTestFixture, *sp247Host){
		"ambiguous EGLD": func(f *routeOperationTestFixture, h *sp247Host) {
			f.input.Arguments[9] = []byte{1, 0, 0, 0, 0, 0, 0, 0, 0}
		},
		"nonzero EGLD nonce":               func(f *routeOperationTestFixture, h *sp247Host) { f.input.Arguments[9] = []byte{1} },
		"two regulated IDs":                func(f *routeOperationTestFixture, h *sp247Host) { h.regulated[string(sp247Ord)] = true },
		"classification unavailable":       func(f *routeOperationTestFixture, h *sp247Host) { h.classifyErr = sp247Unavailable },
		"no regulated leg":                 func(f *routeOperationTestFixture, h *sp247Host) { h.regulated = map[string]bool{} },
		"source policy refusal":            func(f *routeOperationTestFixture, h *sp247Host) { h.checkErr = sp247Deny },
		"reg leg refusal":                  func(f *routeOperationTestFixture, h *sp247Host) { h.deny = 1 },
		"malformed identifier":             func(f *routeOperationTestFixture, h *sp247Host) { f.input.Arguments[2] = []byte("BAD") },
		"late insufficient native balance": func(f *routeOperationTestFixture, h *sp247Host) { f.input.Arguments[10] = []byte{101} },
		"source funding refusal":           func(f *routeOperationTestFixture, h *sp247Host) { h.reserveErr = sp247Unavailable },
		"native output binding refusal":    func(f *routeOperationTestFixture, h *sp247Host) { h.finishErr = sp247Unavailable },
		"follow-on": func(f *routeOperationTestFixture, h *sp247Host) {
			f.input.Arguments = append(f.input.Arguments, []byte("follow"))
		},
		"refund route not forward": func(f *routeOperationTestFixture, h *sp247Host) { f.input.ReturnCallAfterError = true },
		"zero regulated":           func(f *routeOperationTestFixture, h *sp247Host) { f.input.Arguments[7] = nil },
	} {
		t.Run(name, func(t *testing.T) {
			f := sp247Fixture(t, 1, 2, 1)
			h := sp247NewHost(t, f)
			mutate(f, h)
			root := sp247Root(t, f.store)
			out, e := sp247Run(t, f, f.store, h, false, nil)
			require.Error(t, e)
			require.Nil(t, out)
			require.Equal(t, root, sp247Root(t, f.store))
			require.Zero(t, f.store.JournalLen())
		})
	}
	f := sp247Fixture(t, 1, 1, 1)
	h := sp247NewHost(t, f)
	// Same regulated identifier, distinct nonces, kept as distinct ordered legs.
	f.input.Arguments[1] = []byte{4}
	f.input.Arguments = append(f.input.Arguments, sp247Reg, []byte{2}, []byte{3})
	out, e := sp247Run(t, f, f.store, h, false, nil)
	require.NoError(t, e)
	require.NotNil(t, out)
	require.Equal(t, []int{1, 3}, h.legChecks)
	require.Zero(t, h.reservations)
	sp247AssertBalances(t, f, f.source, 90, 90, 95)
	sp247AssertBalances(t, f, f.destination, 30, 30, 25)
	read := func(addr []byte) *big.Int {
		a, e := f.store.GetExistingAccount(addr)
		require.NoError(t, e)
		raw, _, e := a.(vmcommon.UserAccountHandler).AccountDataHandler().RetrieveValue(sp247Key(sp247Reg, 2))
		require.NoError(t, e)
		v := &esdt.ESDigitalToken{}
		require.NoError(t, f.args.Marshalizer.Unmarshal(v, raw))
		return v.Value
	}
	require.Equal(t, big.NewInt(97), read(f.source))
	require.Equal(t, big.NewInt(23), read(f.destination))
}

func TestSP247OrdinaryMultiDifferential(t *testing.T) {
	for _, shard := range []uint32{1, 2} {
		t.Run(fmt.Sprint(shard), func(t *testing.T) {
			run := func(admit bool) ([]byte, *vmcommon.VMOutput, error) {
				f := sp247Fixture(t, 1, shard, 1)
				instance, e := builtInFunctions.NewBuiltInFunctionsCreator(f.args)
				require.NoError(t, e)
				require.NoError(t, instance.CreateBuiltInFunctionContainer())
				require.NoError(t, instance.SetPayableHandler(&routeOperationTestPayable{}))
				function, e := instance.BuiltInFunctionContainer().Get(sp247Route)
				require.NoError(t, e)
				if admit {
					classifier := &qualSP225Classifier{regulated: map[string]bool{}}
					require.NoError(t, NewBuiltInAdmission(classifier).AdmitBuiltIn(function, f.input))
				}
				a, e := f.store.LoadAccount(f.source)
				require.NoError(t, e)
				u := a.(vmcommon.UserAccountHandler)
				out, e := function.ProcessBuiltinFunction(u, u, f.input)
				if e == nil {
					e = f.store.SaveAccount(u)
				}
				root, ce := f.store.Commit()
				require.NoError(t, ce)
				return root, out, e
			}
			root, output, e := run(false)
			require.NoError(t, e)
			got, actual, e := run(true)
			require.NoError(t, e)
			require.Equal(t, root, got)
			require.Equal(t, output, actual)
		})
	}
}

func sp247PrepareFunding(t *testing.T, f *routeOperationTestFixture, h *sp247Host) {
	t.Helper()
	budget := binary.BigEndian.AppendUint64(nil, 1)
	budget = binary.BigEndian.AppendUint64(budget, uint64(len(sp223BudgetKey)+32))
	budget = binary.BigEndian.AppendUint64(budget, 10)
	budget = binary.BigEndian.AppendUint64(budget, 0)
	qualRecordPut(t, f.store, []byte(sp223BudgetKey), budget)
	notifier := &sp279Notifier{schedule: sp279Schedule(map[string]CarrierPrice{sp247Route: h.price})}
	prices, e := NewGasScheduleCarrierPricing(notifier)
	require.NoError(t, e)
	h.funding, e = NewCarrierFunding(ArgsCarrierFunding{Accounts: f.store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(), Block: &sp223Block{epoch: 10, hash: []byte("fixture block")}, Prices: prices, Limits: sp223Ample(), RecordBytes: 4096})
	require.NoError(t, e)
	h.effects, e = NewOpenEffects(ArgsOpenEffects{Accounts: f.store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(), RecordBytes: 4096})
	require.NoError(t, e)
	require.NoError(t, h.effects.Initialize(sp247Reg))
	_, e = f.store.Commit()
	require.NoError(t, e)
}

// Synthetic canonical verifier for the exact returned full payload. The
// native credit below is the pinned receiver loop in SP2-46's borrowed journal,
// not a sentinel balance change or a second carrier.
type sp247Completion struct {
	f              *routeOperationTestFixture
	source         *sp247Host
	proof, payload []byte
	kind           string
	applications   int
}

func (c *sp247Completion) IsInterfaceNil() bool { return c == nil }
func sp247Proof(d orderedBatchDelivery, kind string) []byte {
	return blake2b.NewBlake2b().Compute(string(qualRecordFrame([]byte(kind), d.identity.effect, d.identity.commitment, d.payload)))
}
func (c *sp247Completion) Verify(i valueEffectIdentity, e []byte) error {
	x := c.source.delivery.identity
	if !reflect.DeepEqual(i, x) || !bytes.Equal(e, c.proof) || !bytes.Equal(e, sp247Proof(c.source.delivery, c.kind)) ||
		(c.kind != batchRefunded && c.kind != batchSettled) || !bytes.Equal(c.payload, c.source.delivery.payload) {
		return sp247Unavailable
	}
	return nil
}
func (c *sp247Completion) Open(i valueEffectIdentity) (bool, error) {
	a, e := c.f.store.GetExistingAccount(core.SystemAccountAddress)
	if e != nil {
		return false, e
	}
	raw, _, e := a.(state.UserAccountHandler).RetrieveValue(sp247OpenKey)
	if e != nil {
		return false, e
	}
	if len(raw) != 0 && !bytes.Equal(raw, i.commitment) {
		return false, sp247Unavailable
	}
	return len(raw) != 0, nil
}
func (c *sp247Completion) Apply(i valueEffectIdentity, evidence []byte, gas uint64) (*vmcommon.VMOutput, error) {
	c.applications++
	out := &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}
	if c.kind == batchRefunded {
		f, args, e := parsers.NewCallArgsParser().ParseData(string(c.payload))
		if e != nil {
			return nil, e
		}
		input := &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: c.f.destination, CallValue: new(big.Int), GasProvided: gas, Arguments: args, ReturnCallAfterError: true}, RecipientAddr: c.f.source, Function: f}
		operation, e := newRouteNativeOperation(c.f.args, f, func(vmcommon.AccountsAdapter) (vmcommon.PayableHandler, error) {
			return &routeOperationTestPayable{}, nil
		})
		if e != nil {
			return nil, e
		}
		out, _, e = operation.execute(input, &routeOperationTestGate{}, c.f.resolve)
		if e != nil {
			return nil, e
		}
	}
	a, e := c.f.store.GetExistingAccount(core.SystemAccountAddress)
	if e != nil {
		return nil, e
	}
	u := a.(state.UserAccountHandler)
	if e = u.SaveKeyValue(sp247OpenKey, nil); e != nil {
		return nil, e
	}
	if e = c.f.store.SaveAccount(u); e != nil {
		return nil, e
	}
	return out, nil
}
func sp247Complete(t *testing.T, c *sp247Completion, proof []byte, provided uint64) error {
	t.Helper()
	b, e := NewRollbackContainment(c.f.store)
	require.NoError(t, e)
	v, e := newValueEffectCompletion(b, c.source.funding, c.source.effects, c)
	require.NoError(t, e)
	e = b.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		out, err := v.complete(op, c.source.delivery.identity, proof, provided)
		if err != nil || out == nil {
			return nil, err
		}
		return []*vmcommon.VMOutput{out}, nil
	})
	if e != nil {
		return e
	}
	_, _, e = b.Commit()
	return e
}

func TestSP247DestinationRefusalsRollbackWholeAttempt(t *testing.T) {
	for name, mutate := range map[string]func(*routeOperationTestFixture, *sp247Host){
		"missing proof": func(f *routeOperationTestFixture, h *sp247Host) {},
		"verification":  func(f *routeOperationTestFixture, h *sp247Host) { h.verifyErr = sp247Unavailable },
		"read outcome":  func(f *routeOperationTestFixture, h *sp247Host) { h.readErr = sp247Unavailable },
		"unknown status": func(f *routeOperationTestFixture, h *sp247Host) {
			qualRecordPut(t, f.store, sp247OutcomeKey, []byte("UNKNOWN"))
			_, e := f.store.Commit()
			require.NoError(t, e)
		},
		"underfunded": func(f *routeOperationTestFixture, h *sp247Host) { f.input.GasProvided-- },
		"digest mismatch": func(f *routeOperationTestFixture, h *sp247Host) {
			h.delivery.expected.digest = bytes.Repeat([]byte{9}, 32)
		},
		"unknown dependency": func(f *routeOperationTestFixture, h *sp247Host) { h.checkErr = sp247Unavailable },
		"mutating policy": func(f *routeOperationTestFixture, h *sp247Host) {
			h.failMode = "mutating policy"
			h.checkErr = sp247Deny
		},
		"failure gas":             func(f *routeOperationTestFixture, h *sp247Host) { h.deny = 1; h.failMode = "gas" },
		"publish failure":         func(f *routeOperationTestFixture, h *sp247Host) { h.publishErr = sp247Unavailable },
		"duplicate outcomes":      func(f *routeOperationTestFixture, h *sp247Host) { h.failMode = "two outcomes" },
		"partial refund":          func(f *routeOperationTestFixture, h *sp247Host) { h.deny = 1; h.failMode = "partial payload" },
		"output verify":           func(f *routeOperationTestFixture, h *sp247Host) { h.outputErr = sp247Unavailable },
		"missing durable outcome": func(f *routeOperationTestFixture, h *sp247Host) { h.failMode = "missing record" },
		"late read failure":       func(f *routeOperationTestFixture, h *sp247Host) { h.failMode = "late read unavailable" },
	} {
		t.Run(name, func(t *testing.T) {
			src := sp247Fixture(t, 1, 2, 1)
			sh := sp247NewHost(t, src)
			_, e := sp247Run(t, src, src.store, sh, false, nil)
			require.NoError(t, e)
			f := sp247Fixture(t, 1, 2, 2)
			h := sp247Incoming(t, sh, f)
			mutate(f, h)
			root := sp247Root(t, f.store)
			proof := []byte("fixture canonical proof")
			if name == "missing proof" {
				proof = nil
			}
			out, e := sp247Run(t, f, f.store, h, true, proof)
			require.Error(t, e)
			require.Nil(t, out)
			require.Equal(t, root, sp247Root(t, f.store))
			require.Zero(t, f.store.JournalLen())
			sp247AssertBalances(t, f, f.destination, 20, 20, 20)
		})
	}
	// Source method cannot accidentally consume a foreign source at the
	// receiver. The native source-owned predicate refuses before mutation.
	src := sp247Fixture(t, 1, 2, 1)
	sh := sp247NewHost(t, src)
	_, e := sp247Run(t, src, src.store, sh, false, nil)
	require.NoError(t, e)
	f := sp247Fixture(t, 1, 2, 2)
	h := sp247Incoming(t, sh, f)
	root := sp247Root(t, f.store)
	out, e := sp247Run(t, f, f.store, h, false, nil)
	require.Error(t, e)
	require.Nil(t, out)
	require.Equal(t, root, sp247Root(t, f.store))
	f = sp247Fixture(t, 1, 2, 1)
	h = sp247NewHost(t, f)
	h.failMode = "bad source output"
	root = sp247Root(t, f.store)
	out, e = sp247Run(t, f, f.store, h, false, nil)
	require.Error(t, e)
	require.Nil(t, out)
	require.Equal(t, root, sp247Root(t, f.store))
}

func TestSP247SeamShapeAndDetachedViews(t *testing.T) {
	f := sp247Fixture(t, 1, 2, 1)
	h := sp247NewHost(t, f)
	b, e := NewRollbackContainment(f.store)
	require.NoError(t, e)
	c := sp247Codec(t, f.store)
	o := f.operation(t)
	_, e = newOrderedBatchGate(nil, c, b, h, 8, 32)
	require.Error(t, e)
	_, e = o.executeOrderedBatch(nil, b, nil, h, f.input, f.resolve, 8, 32)
	require.Error(t, e)
	_, e = o.receiveOrderedBatch(nil, b, nil, h, f.input, nil, f.resolve, 8, 32)
	require.Error(t, e)
	g, e := newOrderedBatchGate(o, c, b, h, 8, 32)
	require.NoError(t, e)
	ids := [][]byte{sp247Ord, sp247Reg, []byte(vmcommon.EGLDIdentifier)}
	g.egldEnabled = false
	_, e = g.Classify(sp247Route, ids)
	require.Error(t, e)
	_, e = g.Classify(sp247Route, ids)
	require.Error(t, e)
	g, e = newOrderedBatchGate(o, c, b, h, 8, 32)
	require.NoError(t, e)
	ok, e := g.Classify(sp247Route, ids)
	require.NoError(t, e)
	require.True(t, ok)
	p := &vmcommon.ParsedESDTTransfers{RcvAddr: f.destination, ESDTTransfers: []*vmcommon.ESDTTransfer{
		{ESDTTokenName: sp247Ord, ESDTValue: big.NewInt(10), ESDTTokenType: uint32(core.Fungible)},
		{ESDTTokenName: sp247Reg, ESDTValue: big.NewInt(10), ESDTTokenNonce: 1, ESDTTokenType: uint32(core.SemiFungible)},
		{ESDTTokenName: []byte(vmcommon.EGLDIdentifier), ESDTValue: big.NewInt(5), ESDTTokenType: uint32(core.Fungible)},
	}}
	plan, e := g.normalize(f.source, p, f.input)
	require.NoError(t, e)
	dupe := plan.detached()
	dupe.legs[0].quantity.SetInt64(1)
	dupe.legs[0].identifier[0] = 'X'
	require.Equal(t, big.NewInt(10), plan.legs[0].quantity)
	require.Equal(t, sp247Ord, plan.legs[0].identifier)
	require.Error(t, g.CheckTransfer("not multi", f.source, p, f.input))
	short := detachedBatchInput(f.input)
	short.Arguments = short.Arguments[:len(short.Arguments)-1]
	_, e = g.normalize(f.source, p, short)
	require.Error(t, e)
	bad := *p
	bad.ESDTTransfers = append([]*vmcommon.ESDTTransfer{}, p.ESDTTransfers...)
	bad.ESDTTransfers[1] = nil
	_, e = g.normalize(f.source, &bad, f.input)
	require.Error(t, e)
	ambiguous := detachedBatchInput(f.input)
	ambiguous.Arguments[9] = []byte{1}
	_, e = g.normalize(f.source, p, ambiguous)
	require.Error(t, e)
	small := *c
	small.maxBytes = 12
	g.codec = &small
	_, e = g.normalize(f.source, p, f.input)
	require.Error(t, e)
	small.maxBytes = 100 // every leg fits, but not the whole vector
	_, e = g.normalize(f.source, p, f.input)
	require.Error(t, e)
	require.False(t, allZeroBatchBytes([]byte{0, 1}))
	require.True(t, allZeroBatchBytes([]byte{0}))
	g.codec = c
	// Change one ordinary amount and compare independent ordered digest.
	p.ESDTTransfers[0].ESDTValue = big.NewInt(11)
	changed, e := g.normalize(f.source, p, f.input)
	require.NoError(t, e)
	require.NotEqual(t, plan.digest, changed.digest)
	g.expected = &plan
	require.Error(t, g.CheckTransfer(sp247Route, f.source, p, f.input))
	require.False(t, g.verified)
	// Complete detached native input (including unsupported SC context) is
	// copied before the actual canonical owner sees it.
	input := detachedBatchInput(f.input)
	input.AsyncArguments = &vmcommon.AsyncArguments{CallID: []byte("a"), CallerCallID: []byte("b"), CallbackAsyncInitiatorCallID: []byte("c")}
	input.ESDTTransfers = []*vmcommon.ESDTTransfer{nil, {ESDTTokenName: []byte("token")}, {ESDTTokenName: []byte("token2"), ESDTValue: big.NewInt(2)}}
	copy := detachedBatchInput(input)
	copy.AsyncArguments.CallID[0] = 'z'
	copy.ESDTTransfers[2].ESDTValue.SetInt64(1)
	copy.ESDTTransfers[1].ESDTTokenName[0] = 'X'
	require.Equal(t, []byte("a"), input.AsyncArguments.CallID)
	require.Equal(t, big.NewInt(2), input.ESDTTransfers[2].ESDTValue)
	require.Equal(t, []byte("token"), input.ESDTTransfers[1].ESDTTokenName)
	require.False(t, batchOneOutcome(nil))
	require.False(t, batchOneOutcome(&vmcommon.VMOutput{ReturnCode: vmcommon.Ok, OutputAccounts: map[string]*vmcommon.OutputAccount{"nil": nil}}))
}

type sp247RootFault struct {
	state.AccountsAdapter
	fail bool
}

func (s *sp247RootFault) RootHash() ([]byte, error) {
	if s.fail {
		return nil, sp247Unavailable
	}
	return s.AccountsAdapter.RootHash()
}
func TestSP247SavepointRequiresExactRestoration(t *testing.T) {
	f := sp247Fixture(t, 1, 2, 1)
	s := &sp247RootFault{AccountsAdapter: f.store, fail: true}
	_, e := snapshotBatchAttempt([]state.AccountsAdapter{s})
	require.ErrorIs(t, e, sp247Unavailable)
	s.fail = false
	p, e := snapshotBatchAttempt([]state.AccountsAdapter{s})
	require.NoError(t, e)
	f.store.revertErr = sp247Unavailable
	require.ErrorIs(t, p.restore([]state.AccountsAdapter{s}), sp247Unavailable)
	f.store.revertErr = nil
	s.fail = true
	require.ErrorIs(t, p.restore([]state.AccountsAdapter{s}), sp247Unavailable)
	s.fail = false
	wrong := p
	wrong.roots = [][]byte{[]byte("unavailable root")}
	require.Error(t, wrong.restore([]state.AccountsAdapter{s}))
	require.NoError(t, p.restore([]state.AccountsAdapter{s}))
}

func TestSP247NativeReadFailureRemainsPending(t *testing.T) {
	for _, asset := range []string{string(sp247Ord), string(sp247Reg)} {
		t.Run(asset, func(t *testing.T) {
			src := sp247Fixture(t, 1, 2, 1)
			sh := sp247NewHost(t, src)
			_, e := sp247Run(t, src, src.store, sh, false, nil)
			require.NoError(t, e)
			dst := sp247Fixture(t, 1, 2, 2)
			h := sp247Incoming(t, sh, dst)
			fault := &sp247FaultStore{qualNativeStore: dst.store, address: dst.destination, asset: asset, failure: sp247Unavailable, failRead: true}
			root := sp247Root(t, dst.store)
			out, e := sp247Run(t, dst, fault, h, true, []byte("fixture canonical proof"))
			require.Error(t, e)
			require.Nil(t, out)
			require.Greater(t, fault.hits, 0)
			require.Zero(t, h.publishes)
			require.Equal(t, root, sp247Root(t, dst.store))
			require.Zero(t, dst.store.JournalLen())
			sp247AssertBalances(t, dst, dst.destination, 20, 20, 20)
		})
	}
}

func TestSP247RegulatedFamilyAndNonceBinding(t *testing.T) {
	f := sp247Fixture(t, 1, 1, 1)
	h := sp247NewHost(t, f)
	// The same identifier has distinct native nonces but one admitted family.
	a, e := f.store.GetExistingAccount(f.source)
	require.NoError(t, e)
	u := a.(vmcommon.UserAccountHandler)
	raw, e := f.args.Marshalizer.Marshal(&esdt.ESDigitalToken{Type: uint32(core.MetaFungible), Value: big.NewInt(100), TokenMetaData: &esdt.MetaData{Nonce: 2, Name: []byte("fixture family mismatch")}})
	require.NoError(t, e)
	require.NoError(t, u.AccountDataHandler().SaveKeyValue(sp247Key(sp247Reg, 2), raw))
	require.NoError(t, f.store.SaveAccount(u))
	_, e = f.store.Commit()
	require.NoError(t, e)
	f.input.Arguments[1] = []byte{4}
	f.input.Arguments = append(f.input.Arguments, sp247Reg, []byte{2}, []byte{3})
	root := sp247Root(t, f.store)
	out, e := sp247Run(t, f, f.store, h, false, nil)
	require.Error(t, e)
	require.Nil(t, out)
	require.Equal(t, root, sp247Root(t, f.store))
}

func TestSP247OutcomeViewExactAndDetached(t *testing.T) {
	_, err := observeBatchOutcome(nil)
	require.Error(t, err)
	a := []byte("receiver")
	o := &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRefund: big.NewInt(1), OutputAccounts: map[string]*vmcommon.OutputAccount{"wrong": {Address: a, OutputTransfers: []vmcommon.OutputTransfer{{Value: big.NewInt(2), Data: []byte("full ordered carrier")}}}}}
	_, err = observeBatchOutcome(o)
	require.Error(t, err)
	o.OutputAccounts[string(a)] = o.OutputAccounts["wrong"]
	delete(o.OutputAccounts, "wrong")
	o.OutputAccounts["unrelated"] = &vmcommon.OutputAccount{Address: []byte("unrelated")}
	view, err := observeBatchOutcome(o)
	require.NoError(t, err)
	view.receiver[0] = 'X'
	view.transfer.Data[0] = 'X'
	view.transfer.Value.SetInt64(0)
	view.gasRefund.SetInt64(0)
	require.Equal(t, []byte("receiver"), o.OutputAccounts[string(a)].Address)
	require.Equal(t, []byte("full ordered carrier"), o.OutputAccounts[string(a)].OutputTransfers[0].Data)
	require.Equal(t, big.NewInt(2), o.OutputAccounts[string(a)].OutputTransfers[0].Value)
	require.Equal(t, big.NewInt(1), o.GasRefund)
}
