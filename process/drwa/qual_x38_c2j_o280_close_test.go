package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

var errX38O280Close = errors.New("test-only O280 C01 closure refused")

// These are the narrow join boundaries for the owners that are not landed on
// this candidate. The U10 shape follows X58's staged ce57140823b9; it is not
// imported here. They expose semantic observations only: no C7 encoding, ACK
// encoding, or replacement Q02 codec is selected here.
type x38O280ActivationSource interface {
	CurrentCEB() (token []byte, epoch uint64, raw, hash []byte, err error)
}

type x38O280AllShardAdminSource interface {
	VerifyAllShardAdmin(token []byte, epoch uint64, cebHash, d1Hash []byte) error
}

type x38O280Q02Consumer interface {
	VerifyDerivedHashes(token []byte, epoch uint64, raw, d1Preimage, d2Preimage, d2Profile []byte) error
}

type x38O280SyntheticActivation struct {
	token     []byte
	epoch     uint64
	raw, hash []byte
	err       error
}

func (s *x38O280SyntheticActivation) CurrentCEB() ([]byte, uint64, []byte, []byte, error) {
	if s == nil {
		return nil, 0, nil, nil, errX38O280Close
	}
	return bytes.Clone(s.token), s.epoch, bytes.Clone(s.raw), bytes.Clone(s.hash), s.err
}

// x38O280SyntheticQ02 is an in-process stand-in for X58's staged U10
// consumer. It deliberately uses the installed CEB and native Batch readers;
// it is not production authority and grants no activation or ACK credit.
type x38O280SyntheticQ02 struct {
	codec *registrationRecords
	err   error
}

func (q *x38O280SyntheticQ02) VerifyDerivedHashes(token []byte, epoch uint64, raw, d1Preimage,
	d2Preimage, d2Profile []byte) error {
	if q == nil || q.codec == nil || q.codec.hasher == nil || q.err != nil || len(token) == 0 || epoch == 0 ||
		len(raw) == 0 || len(d1Preimage) == 0 || len(d2Preimage) == 0 || len(d2Profile) == 0 {
		return errX38O280Close
	}
	if _, err := q.codec.unframeBatch(true, raw, cebBodyFields); err != nil {
		return errX38O280Close
	}
	body, err := decodeCEB(q.codec, raw)
	if err != nil || !bytes.Equal(body.token, token) || body.epoch != epoch {
		return errX38O280Close
	}
	d1, err := q.codec.unframeBatch(true, d1Preimage, 9)
	if err != nil || !bytes.Equal(d1[0], []byte(tokenAdminStateTag)) || !bytes.Equal(d1[1], token) ||
		!bytes.Equal(d1[2], binary.BigEndian.AppendUint64(nil, epoch)) ||
		!bytes.Equal(d1[7], body.tokenAdminRoleBindings) {
		return errX38O280Close
	}
	d2, err := q.codec.unframeBatch(true, d2Preimage, 9)
	if err != nil || !bytes.Equal(d2[0], d2Profile) {
		return errX38O280Close
	}
	if !bytes.Equal(q.codec.hasher.Compute(string(d1Preimage)), body.expectedTokenAdminStateHash) ||
		!bytes.Equal(blake2b.NewBlake2b().Compute(string(d2Preimage)), body.terminalSemanticsHash) {
		return errX38O280Close
	}
	return nil
}

func x38O280Refuse(err error) error {
	if err == nil || errors.Is(err, errX38O280Close) {
		return errX38O280Close
	}
	return errors.Join(errX38O280Close, err)
}

// x38O280Close consumes, but cannot manufacture, the three pending owners.
// Success means only that this in-process C01 body is current, its U10
// derivations agree, and the installed P5 readers observe the complete ACK
// set. It gives no live-network, admission, OPEN, or execution credit.
func x38O280Close(codec *registrationRecords, activation x38O280ActivationSource,
	admin x38O280AllShardAdminSource, q02 x38O280Q02Consumer,
	d1Preimage, d2Preimage, d2Profile []byte) error {
	if codec == nil || codec.hasher == nil || activation == nil || admin == nil || q02 == nil ||
		len(d1Preimage) == 0 || len(d2Preimage) == 0 || len(d2Profile) == 0 {
		return errX38O280Close
	}
	token, epoch, raw, hash, err := activation.CurrentCEB()
	if err != nil || len(token) == 0 || epoch == 0 || len(raw) == 0 ||
		!bytes.Equal(codec.hasher.Compute(string(raw)), hash) {
		return x38O280Refuse(err)
	}
	body, err := decodeCEB(codec, raw)
	if err != nil || !bytes.Equal(body.token, token) || body.epoch != epoch {
		return x38O280Refuse(err)
	}
	if err = q02.VerifyDerivedHashes(token, epoch, raw, d1Preimage, d2Preimage, d2Profile); err != nil {
		return x38O280Refuse(err)
	}
	if err = admin.VerifyAllShardAdmin(token, epoch, hash, body.expectedTokenAdminStateHash); err != nil {
		return x38O280Refuse(err)
	}
	return nil
}

func x38O280OuterFieldEnd(t *testing.T, raw []byte) int {
	t.Helper()
	require.NotEmpty(t, raw)
	require.Equal(t, byte(0x0a), raw[0])
	n, width := binary.Uvarint(raw[1:])
	require.Positive(t, width)
	return 1 + width + int(n)
}

func x38O280MutateFramedField(t *testing.T, codec *registrationRecords, raw []byte, field int) []byte {
	t.Helper()
	fields, err := codec.unframeBatch(true, raw, 9)
	require.NoError(t, err)
	for i := range fields {
		fields[i] = bytes.Clone(fields[i])
	}
	fields[field] = append(fields[field], 0xff)
	out, err := codec.frameBatch(true, fields...)
	require.NoError(t, err)
	return out
}

func x38O280Activation(v *x38P5VerifiedAdmin) *x38O280SyntheticActivation {
	return &x38O280SyntheticActivation{token: bytes.Clone(v.token), epoch: v.epoch,
		raw: bytes.Clone(v.cebRaw), hash: bytes.Clone(v.cebHash)}
}

func x38O280FaultProgress(t *testing.T, v *x38P5VerifiedAdmin, fault func(*convergenceProgress)) {
	t.Helper()
	transition, err := v.origin.transition(v.token, SetupPreSealAdminPhase)
	require.NoError(t, err)
	records := &convergenceRecords{codec: v.origin.codec, maxShards: 3, host: v.origin.args.Host}
	key, binding, err := records.encode(transition)
	require.NoError(t, err)
	progress, err := records.load(key, binding, 3)
	require.NoError(t, err)
	fault(progress)
	raw, err := records.value(binding, progress)
	require.NoError(t, err)
	qualRecordPut(t, v.admin.args.Accounts.(*qualNativeStore), key, raw)
}

// TestC2JO280CompleteCurrentC01Package closes only the synthetic in-process
// package defined by ORDER P5-O280-CLOSE. C7-18, transport and X58 U10 remain
// parameters until their signed owners land.
func TestC2JO280CompleteCurrentC01Package(t *testing.T) {
	seed := x38D1WorldNew(t, nil)
	// TEST-ONLY D2 parameter: X57/X58 own its profile and consumer. These
	// bytes select no production interpretation or profile-independent codec.
	d2Profile := []byte("TEST-ONLY-X57-D2-PROFILE")
	d2Fields := [][]byte{d2Profile, []byte("holder-policy"), []byte("supply-origin"), []byte("restrictions"),
		[]byte("closure-behaviour"), []byte("owning-profile"), []byte("authority-recovery"),
		[]byte("technical-safety"), []byte("terminal-effects")}
	d2Preimage, err := seed.codec.frameBatch(true, d2Fields...)
	require.NoError(t, err)
	d2Hash := blake2b.NewBlake2b().Compute(string(d2Preimage))

	verified := x38P5VerifyPostActivation(t, func(body *cebBody) {
		body.terminalSemanticsHash = bytes.Clone(d2Hash)
	})
	require.Equal(t, x38D1ClassHeadSeal, "1a346092240f9dfd870a54fc1841848a8520cec326f13913365a4386b40548bd")
	body, err := decodeCEB(verified.codec, verified.cebRaw)
	require.NoError(t, err)
	require.Equal(t, verified.d1StateHash, body.expectedTokenAdminStateHash)
	require.Equal(t, d2Hash, body.terminalSemanticsHash)
	require.NotEmpty(t, body.authorities)
	require.NotEmpty(t, body.manifest.ID)
	require.NotEmpty(t, body.tokenAdminRoleBindings)

	q02 := &x38O280SyntheticQ02{codec: verified.codec}
	require.NoError(t, x38O280Close(verified.codec, x38O280Activation(verified), verified, q02,
		verified.d1Preimage, d2Preimage, d2Profile))

	// The join itself refuses an absent owner; typed-nil parameters do not
	// turn a staged dependency into positive evidence.
	var noActivation *x38O280SyntheticActivation
	var noAdmin *x38P5VerifiedAdmin
	var noQ02 *x38O280SyntheticQ02
	for name, run := range map[string]func() error{
		"no codec": func() error {
			return x38O280Close(nil, x38O280Activation(verified), verified, q02, verified.d1Preimage, d2Preimage, d2Profile)
		},
		"no activation": func() error {
			return x38O280Close(verified.codec, noActivation, verified, q02, verified.d1Preimage, d2Preimage, d2Profile)
		},
		"no ACK owner": func() error {
			return x38O280Close(verified.codec, x38O280Activation(verified), noAdmin, q02, verified.d1Preimage, d2Preimage, d2Profile)
		},
		"no U10 owner": func() error {
			return x38O280Close(verified.codec, x38O280Activation(verified), verified, noQ02, verified.d1Preimage, d2Preimage, d2Profile)
		},
		"no D1": func() error {
			return x38O280Close(verified.codec, x38O280Activation(verified), verified, q02, nil, d2Preimage, d2Profile)
		},
		"no D2": func() error {
			return x38O280Close(verified.codec, x38O280Activation(verified), verified, q02, verified.d1Preimage, nil, d2Profile)
		},
		"no D2 profile": func() error {
			return x38O280Close(verified.codec, x38O280Activation(verified), verified, q02, verified.d1Preimage, d2Preimage, nil)
		},
	} {
		t.Run(name, func(t *testing.T) { require.ErrorIs(t, run(), errX38O280Close) })
	}

	// C7/current-pointer hostiles are refused before either dependent owner
	// can be credited.
	for name, change := range map[string]func(*x38O280SyntheticActivation){
		"source error": func(a *x38O280SyntheticActivation) { a.err = errors.New("synthetic activation absent") },
		"missing body": func(a *x38O280SyntheticActivation) { a.raw = nil },
		"wrong token":  func(a *x38O280SyntheticActivation) { a.token = []byte("BAD-abcdef") },
		"stale CEB":    func(a *x38O280SyntheticActivation) { a.epoch++ },
		"wrong hash":   func(a *x38O280SyntheticActivation) { a.hash[0] ^= 1 },
		"altered body": func(a *x38O280SyntheticActivation) { a.raw[len(a.raw)-1] ^= 1 },
	} {
		t.Run("activation/"+name, func(t *testing.T) {
			a := x38O280Activation(verified)
			change(a)
			require.ErrorIs(t, x38O280Close(verified.codec, a, verified, q02,
				verified.d1Preimage, d2Preimage, d2Profile), errX38O280Close)
		})
	}

	// Fault persisted native evidence after the positive joined read. These
	// calls supply the unchanged, valid identity to the receipt: refusal must
	// come from its installed readers, not a synthetic parameter error.
	store := verified.admin.args.Accounts.(*qualNativeStore)
	for name, fault := range map[string]func(*testing.T){
		"missing shard ACK": func(t *testing.T) {
			x38O280FaultProgress(t, verified, func(p *convergenceProgress) { p.bitmap[2/8] &^= 1 << (2 % 8); p.acks[2] = nil })
		},
		"missing shard 1 ACK": func(t *testing.T) {
			x38O280FaultProgress(t, verified, func(p *convergenceProgress) {
				p.bitmap[1/8] &^= 1 << (1 % 8)
				p.acks[1] = nil
			})
		},
		"missing shard 0 ACK": func(t *testing.T) {
			x38O280FaultProgress(t, verified, func(p *convergenceProgress) {
				p.bitmap[0] &^= 1
				p.acks[0] = nil
			})
		},
		"different version": func(t *testing.T) {
			identity, err := verified.codec.frame(verified.token)
			require.NoError(t, err)
			pointer, err := verified.codec.frame(binary.BigEndian.AppendUint64(nil, verified.epoch+1), verified.cebHash)
			require.NoError(t, err)
			qualRecordPut(t, store, append([]byte(currentLocalPointerPrefix), identity...), pointer)
		},
		"different CEB hash": func(t *testing.T) {
			identity, err := verified.codec.frame(verified.token)
			require.NoError(t, err)
			wrong := bytes.Clone(verified.cebHash)
			wrong[0] ^= 1
			pointer, err := verified.codec.frame(binary.BigEndian.AppendUint64(nil, verified.epoch), wrong)
			require.NoError(t, err)
			qualRecordPut(t, store, append([]byte(currentLocalPointerPrefix), identity...), pointer)
		},
		"different applied admin state": func(t *testing.T) {
			account, err := store.LoadAccount(core.ESDTSCAddress)
			require.NoError(t, err)
			require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue(verified.token, []byte("hostile-admin-record")))
			require.NoError(t, store.SaveAccount(account))
		},
	} {
		t.Run("native ACK/"+name, func(t *testing.T) {
			snapshot := store.JournalLen()
			defer func() { require.NoError(t, store.RevertToSnapshot(snapshot)) }()
			fault(t)
			require.ErrorIs(t, x38O280Close(verified.codec, x38O280Activation(verified), verified, q02,
				verified.d1Preimage, d2Preimage, d2Profile), errX38O280Close)
			require.Error(t, verified.VerifyAllShardAdmin(verified.token, verified.epoch, verified.cebHash, verified.d1StateHash),
				"the installed readback must see the post-check fault")
		})
	}

	// Every D1 and D2 semantic field participates in the U10 readback.
	for i, name := range []string{"tag", "token", "epoch", "manager", "token type", "admin profile", "manager flags", "role bindings", "shard count"} {
		t.Run("U10 D1/"+name, func(t *testing.T) {
			hostile := x38O280MutateFramedField(t, verified.codec, verified.d1Preimage, i)
			require.ErrorIs(t, x38O280Close(verified.codec, x38O280Activation(verified), verified, q02,
				hostile, d2Preimage, d2Profile), errX38O280Close)
		})
	}
	for i, name := range []string{"owning profile", "holder policy", "supply origin", "restrictions", "closure behaviour",
		"profile meaning", "authority recovery", "technical safety", "terminal effects"} {
		t.Run("U10 D2/"+name, func(t *testing.T) {
			hostile := x38O280MutateFramedField(t, verified.codec, d2Preimage, i)
			require.ErrorIs(t, x38O280Close(verified.codec, x38O280Activation(verified), verified, q02,
				verified.d1Preimage, hostile, d2Profile), errX38O280Close)
		})
	}
	t.Run("U10 D2/wrong profile parameter", func(t *testing.T) {
		require.ErrorIs(t, x38O280Close(verified.codec, x38O280Activation(verified), verified, q02,
			verified.d1Preimage, d2Preimage, []byte("another-profile")), errX38O280Close)
	})
	t.Run("U10/consumer error", func(t *testing.T) {
		refusing := &x38O280SyntheticQ02{codec: verified.codec, err: errors.New("synthetic U10 unavailable")}
		require.ErrorIs(t, x38O280Close(verified.codec, x38O280Activation(verified), verified, refusing,
			verified.d1Preimage, d2Preimage, d2Profile), errX38O280Close)
	})

	// Hostile physical vectors are parsed only by the installed native Batch
	// and CEB codecs. Recomputed matching hashes cannot bless a noncanonical
	// preimage.
	for label, canonical := range map[string][]byte{"D1": verified.d1Preimage, "D2": d2Preimage} {
		first := x38O280OuterFieldEnd(t, canonical)
		second := first + x38O280OuterFieldEnd(t, canonical[first:])
		for name, hostile := range map[string][]byte{
			"unknown field":   append(bytes.Clone(canonical), 0x10, 0),
			"duplicate field": append(bytes.Clone(canonical), canonical[:first]...),
			"reordered":       append(append(bytes.Clone(canonical[first:second]), canonical[:first]...), canonical[second:]...),
			"nonminimal":      append([]byte{canonical[0], canonical[1] | 0x80, 0}, canonical[2:]...),
		} {
			t.Run("U10 "+label+" wire/"+name, func(t *testing.T) {
				a := x38O280Activation(verified)
				if label == "D1" {
					body, decodeErr := decodeCEB(verified.codec, a.raw)
					require.NoError(t, decodeErr)
					body.expectedTokenAdminStateHash = verified.codec.hasher.Compute(string(hostile))
					a.raw, decodeErr = encodeCEB(verified.codec, body)
					require.NoError(t, decodeErr)
					a.hash = verified.codec.hasher.Compute(string(a.raw))
					require.ErrorIs(t, x38O280Close(verified.codec, a, verified, q02,
						hostile, d2Preimage, d2Profile), errX38O280Close)
					return
				}
				body, decodeErr := decodeCEB(verified.codec, a.raw)
				require.NoError(t, decodeErr)
				body.terminalSemanticsHash = blake2b.NewBlake2b().Compute(string(hostile))
				a.raw, decodeErr = encodeCEB(verified.codec, body)
				require.NoError(t, decodeErr)
				a.hash = verified.codec.hasher.Compute(string(a.raw))
				require.ErrorIs(t, x38O280Close(verified.codec, a, verified, q02,
					verified.d1Preimage, hostile, d2Profile), errX38O280Close)
			})
		}
	}

	cebFirst := x38O280OuterFieldEnd(t, verified.cebRaw)
	cebSecond := cebFirst + x38O280OuterFieldEnd(t, verified.cebRaw[cebFirst:])
	for name, raw := range map[string][]byte{
		"unknown field":   append(bytes.Clone(verified.cebRaw), 0x10, 0),
		"duplicate field": append(bytes.Clone(verified.cebRaw), verified.cebRaw[:cebFirst]...),
		"reordered":       append(append(bytes.Clone(verified.cebRaw[cebFirst:cebSecond]), verified.cebRaw[:cebFirst]...), verified.cebRaw[cebSecond:]...),
		"nonminimal":      append([]byte{verified.cebRaw[0], verified.cebRaw[1] | 0x80, 0}, verified.cebRaw[2:]...),
	} {
		t.Run("CEB wire/"+name, func(t *testing.T) {
			a := x38O280Activation(verified)
			a.raw, a.hash = raw, verified.codec.hasher.Compute(string(raw))
			require.ErrorIs(t, x38O280Close(verified.codec, a, verified, q02,
				verified.d1Preimage, d2Preimage, d2Profile), errX38O280Close)
		})
	}
}
