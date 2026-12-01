package drwa

import (
	"bytes"
	"encoding/binary"
)

// cebDecoder is the one decoder of the CEB body format (CEBFormatTag). Every
// consumer that reads a CEB body reads it through this type: the local
// dependency gate (LocalDependencyDecoder), the lifecycle reader (the fields
// of lifecycleCEBFields) and activation. It holds no state and reads none.
type cebDecoder struct{ codec *registrationRecords }

func newCEBDecoder(codec *registrationRecords) (*cebDecoder, error) {
	if codec == nil {
		return nil, errCEBBody
	}
	return &cebDecoder{codec}, nil
}

// IsInterfaceNil returns true if there is no value under the interface.
func (d *cebDecoder) IsInterfaceNil() bool { return d == nil }

// VerifyCurrent checks that body is a CEB of the format, of this token, and
// that pointer names exactly its epoch and hash.
func (d *cebDecoder) VerifyCurrent(token, pointer, body []byte) error {
	b, err := decodeCEB(d.codec, body)
	if err != nil {
		return err
	}
	f, err := d.codec.unframe(pointer, 2)
	if err != nil || !bytes.Equal(b.token, token) || len(f[0]) != 8 || binary.BigEndian.Uint64(f[0]) != b.epoch ||
		!bytes.Equal(f[1], d.codec.hasher.Compute(string(body))) {
		return errCEBBody
	}
	return nil
}

// Dependencies returns the complete dependency list of the body: its
// authority sets, then its other dependencies.
func (d *cebDecoder) Dependencies(body []byte) ([]LocalDependencyReference, error) {
	b, err := decodeCEB(d.codec, body)
	if err != nil {
		return nil, err
	}
	return b.references(), nil
}

// VerifyDependency checks that material is the content the reference names by
// its hash. It does not read the material's inner form.
func (d *cebDecoder) VerifyDependency(reference LocalDependencyReference, material []byte) error {
	if len(material) == 0 || !bytes.Equal(d.codec.hasher.Compute(string(material)), reference.Hash) {
		return errCEBBody
	}
	return nil
}

// LifecycleFields returns the fields of the body the lifecycle reader uses.
func (d *cebDecoder) LifecycleFields(body []byte) (lifecycleCEBFields, error) {
	b, err := decodeCEB(d.codec, body)
	if err != nil {
		return lifecycleCEBFields{}, err
	}
	return lifecycleCEBFields{closurePlan: bytes.Clone(b.closurePlan), supplyOrigin: bytes.Clone(b.supplyOrigin),
		supplyOriginShard: b.supplyOriginShard, tokenType: b.tokenType}, nil
}

// InstallCEBDecoder installs the one CEB decoder as the gate's decoder. Like
// SetDecoder it succeeds once.
func (g *LocalDependencyGate) InstallCEBDecoder() error {
	return g.SetDecoder(&cebDecoder{g.codec})
}

// cebAdminState is what a CEB says of the token's administration, for the
// check that a shard's and the metachain's token-admin state match it before
// sealing (Part A L2480-2487, L2497): the role bindings and the expected
// token-admin state hash as the body carries them, and the supply origin.
// The role bindings' inner form and the hash's derivation are not this
// decoder's: no row has defined them (CEB_FORMAT.md, fields 16 and 18).
type cebAdminState struct {
	token, roleBindings, expectedStateHash, supplyOrigin []byte
	epoch                                                uint64
	supplyOriginShard, tokenType                         uint32
}

// AdminState returns those fields of a CEB body of the one format.
func (d *cebDecoder) AdminState(body []byte) (cebAdminState, error) {
	b, err := decodeCEB(d.codec, body)
	if err != nil {
		return cebAdminState{}, err
	}
	return cebAdminState{token: bytes.Clone(b.token), epoch: b.epoch, roleBindings: bytes.Clone(b.tokenAdminRoleBindings),
		expectedStateHash: bytes.Clone(b.expectedTokenAdminStateHash), supplyOrigin: bytes.Clone(b.supplyOrigin),
		supplyOriginShard: b.supplyOriginShard, tokenType: b.tokenType}, nil
}
