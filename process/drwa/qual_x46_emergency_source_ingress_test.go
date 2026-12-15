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

// TEST ONLY selected tariff: its values are not a programme selection.
type x46EmergencyTestPrice struct {
	source, destination, completion uint64
	zeroOutcome                     bool
}

func (*x46EmergencyTestPrice) IsInterfaceNil() bool { return false }
func (p *x46EmergencyTestPrice) CarrierPrice(class string) (CarrierPrice, error) {
	if class != emergencyHeadCarrierClass {
		return CarrierPrice{}, ErrCarrierFunding
	}
	destination := p.destination
	if destination == 0 {
		destination = 500
	}
	source := p.source
	if source == 0 {
		source = 400
	}
	completion := p.completion
	if completion == 0 {
		completion = 5
	}
	if p.zeroOutcome {
		return CarrierPrice{Source: source, Destination: destination, Completion: completion}, nil
	}
	return CarrierPrice{Source: source, Destination: destination, Success: 4, Refund: 2, Completion: completion}, nil
}

// This is an ingress component check. The joined C2-J processor test must
// still prove registration, native delivery and finality-gated callback.
func TestX46EmergencyPaidSourceIngress(t *testing.T) {
	w := f1EmergencyNew(t, core.MetachainShardId, nil, qualSP227Rosters(t))
	selectedPrice := &x46EmergencyTestPrice{}
	w.funding.args.Prices = selectedPrice
	r := &emergencyReplication{owner: w.o, funding: w.funding}
	require.NoError(t, r.bindHistory())
	payer := bytes.Repeat([]byte{0x46}, len(core.SystemAccountAddress))
	ingress, err := NewEmergencySourceIngress(r, payer, EmergencyIngressWork{Base: 1, PerByte: 1, MaxInput: 300})
	require.NoError(t, err)
	s := EmergencyHeadSubject{Token: []byte("RWA-abcdef"), Subject: []byte("RWA-abcdef"), Scope: EmergencyTokenScope}
	p := w.proposal(s, EmergencyInitialize, 0)
	makeInput := func() *vmcommon.ContractCallInput {
		return &vmcommon.ContractCallInput{Function: EmergencyStageFunctionName, RecipientAddr: bytes.Clone(core.ESDTSCAddress),
			VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(payer), CallValue: big.NewInt(0), CallType: vmData.DirectCall,
				GasPrice: 1, GasProvided: 5000, CurrentTxHash: w.o.codec.hasher.Compute("TEST ONLY X46 paid original"),
				OriginalCallerAddr: bytes.Clone(payer),
				Arguments: [][]byte{bytes.Clone(p.Token), []byte(p.Operation), binary.BigEndian.AppendUint64(nil, p.PreviousVersion),
					bytes.Clone(p.PreviousID), bytes.Clone(p.AuthorityVersion), bytes.Clone(p.Authorization),
					binary.BigEndian.AppendUint64(nil, p.Mask)}}}
	}
	b := w.n.next(false)
	require.NoError(t, w.n.begin(b))
	input := makeInput()
	root, journal := w.n.root(), w.n.store.JournalLen()
	input.CallerAddr[0] ^= 1
	_, _, err = ingress.Drive(input, input.GasProvided)
	require.ErrorIs(t, err, ErrEmergencyHead)
	require.Equal(t, root, w.n.root())
	require.Equal(t, journal, w.n.store.JournalLen())
	input = makeInput()
	input.RelayerAddr = bytes.Repeat([]byte{0x47}, len(payer))
	_, _, err = ingress.Drive(input, input.GasProvided)
	require.ErrorIs(t, err, ErrEmergencyHead)
	require.Equal(t, root, w.n.root())
	require.Equal(t, journal, w.n.store.JournalLen())
	input = makeInput()
	input.OriginalCallerAddr[0] ^= 1
	_, _, err = ingress.Drive(input, input.GasProvided)
	require.ErrorIs(t, err, ErrEmergencyHead)
	require.Equal(t, root, w.n.root())
	require.Equal(t, journal, w.n.store.JournalLen())
	input = makeInput()
	input.Arguments[5] = make([]byte, 301)
	_, _, err = ingress.Drive(input, input.GasProvided)
	require.ErrorIs(t, err, ErrEmergencyHead)
	require.Equal(t, root, w.n.root())
	require.Equal(t, journal, w.n.store.JournalLen())
	input = makeInput()
	selectedPrice.completion = 6
	_, _, err = ingress.Drive(input, input.GasProvided)
	require.ErrorIs(t, err, ErrEmergencyHead, "a changed schedule needs a newly verified source profile")
	require.Equal(t, root, w.n.root())
	require.Equal(t, journal, w.n.store.JournalLen())
	selectedPrice.completion = 0
	input = makeInput()
	out, remaining, err := ingress.Drive(input, input.GasProvided)
	require.NoError(t, err)
	require.Equal(t, out.GasRemaining, remaining)
	require.Len(t, out.OutputAccounts, 3)
	for shard := uint32(0); shard < 3; shard++ {
		require.Equal(t, uint64(509), out.OutputAccounts[string(registryDeltaSystemAddress(shard))].OutputTransfers[0].GasLimit)
	}
	w.finalize(b)
	_, history, err := r.history(s, 1)
	require.NoError(t, err)
	leg, err := r.candidateLeg(&history.candidate)
	require.NoError(t, err)
	custody, err := w.funding.ReadEmergencyReserve(leg.effect)
	require.NoError(t, err)
	require.Equal(t, payer, custody.Payer)
	require.Equal(t, input.CurrentTxHash, custody.OriginalHash)
	require.Equal(t, uint64(1927), custody.Total)
	key, err := w.funding.emergencyReserveKey(leg.effect)
	require.NoError(t, err)
	account, err := w.funding.codec.state.systemAccount()
	require.NoError(t, err)
	raw, _, err := account.RetrieveValue(key)
	require.NoError(t, err)
	fields, err := w.funding.codec.unframe(raw, 14)
	require.NoError(t, err)
	fields[9] = []byte{0}
	truncated, err := w.funding.codec.frame(fields...)
	require.NoError(t, err)
	_, err = w.funding.decodeEmergencyReserve(truncated)
	require.ErrorIs(t, err, ErrCarrierFunding)
	fields[9] = custody.Settled
	fields[10] = []byte{0}
	truncated, err = w.funding.codec.frame(fields...)
	require.NoError(t, err)
	_, err = w.funding.decodeEmergencyReserve(truncated)
	require.ErrorIs(t, err, ErrCarrierFunding)
}
