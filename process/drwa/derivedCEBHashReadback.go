package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-go/vm"
)

var errDerivedCEBHashReadback = errors.New("derived CEB hash readback unavailable or inconsistent")

// activatedCEBHashReader is supplied by the C7 activation owner. The reader
// must establish activation and return the exact current body for this token
// and epoch. No production implementation is installed by this component.
type activatedCEBHashReader interface {
	ReadActivatedCEB(token []byte, epoch uint64) ([]byte, error)
	IsInterfaceNil() bool
}

// readDerivedCEBHashes checks captured D1 and D2 preimages against an
// activated CEB. The D2 profile identifier remains a selected input. This
// read-only consumer grants no activation, admin effect, or terminal effect.
func readDerivedCEBHashes(codec *registrationRecords, source activatedCEBHashReader,
	token []byte, epoch uint64, d1Preimage, d2Preimage, d2ProfileID []byte) (*cebBody, error) {
	if codec == nil || codec.hasher == nil || check.IfNil(source) || len(token) == 0 || epoch == 0 ||
		len(d1Preimage) == 0 || len(d2Preimage) == 0 || len(d2ProfileID) == 0 {
		return nil, errDerivedCEBHashReadback
	}
	raw, err := source.ReadActivatedCEB(bytes.Clone(token), epoch)
	if err != nil {
		return nil, errors.Join(errDerivedCEBHashReadback, vm.DRWAKeepClass(err, err))
	}
	// The native exact-wire reader rejects fields that a tolerant protobuf
	// unmarshaller would silently skip, including duplicate and unknown fields.
	if _, err = codec.unframeBatch(true, raw, cebBodyFields); err != nil {
		return nil, errors.Join(errDerivedCEBHashReadback, vm.DRWAKeepClass(err, err))
	}
	body, err := decodeCEB(codec, raw)
	if err != nil {
		return nil, errors.Join(errDerivedCEBHashReadback, vm.DRWAKeepClass(err, err))
	}
	if !bytes.Equal(body.token, token) || body.epoch != epoch {
		return nil, errDerivedCEBHashReadback
	}
	d1, err := codec.unframeBatch(true, d1Preimage, 9)
	if err != nil {
		return nil, errors.Join(errDerivedCEBHashReadback, vm.DRWAKeepClass(err, err))
	}
	if !bytes.Equal(d1[0], []byte(tokenAdminStateTag)) || !bytes.Equal(d1[1], token) ||
		!bytes.Equal(d1[2], binary.BigEndian.AppendUint64(nil, epoch)) ||
		!bytes.Equal(d1[7], body.tokenAdminRoleBindings) {
		return nil, errDerivedCEBHashReadback
	}
	d2, err := codec.unframeBatch(true, d2Preimage, 9)
	if err != nil {
		return nil, errors.Join(errDerivedCEBHashReadback, vm.DRWAKeepClass(err, err))
	}
	if !bytes.Equal(d2[0], d2ProfileID) {
		return nil, errDerivedCEBHashReadback
	}
	if !bytes.Equal(codec.hasher.Compute(string(d1Preimage)), body.expectedTokenAdminStateHash) ||
		!bytes.Equal(blake2b.NewBlake2b().Compute(string(d2Preimage)), body.terminalSemanticsHash) {
		return nil, errDerivedCEBHashReadback
	}
	return body, nil
}
