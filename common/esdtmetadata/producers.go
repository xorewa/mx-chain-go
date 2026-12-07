package esdtmetadata

import "github.com/multiversx/mx-chain-core-go/core"

// NativeProducer names an existing native producer of public metadata fields.
// Fields lists the six catalogue-relevant members the producer can initialize
// or update, not the complete native token record nor an authority or mutation
// admission decision. It makes no claim about a particular operation's effects.
type NativeProducer struct {
	Operation   string
	OwnerSymbol string
	Fields      []Field
}

const nativeProducerPackage = "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions."

// NativeProducers describes existing native source owners using the native
// operation identifiers. The caller receives its own detached catalogue.
// Native field coverage is distinct from a selected public-schema field ID,
// permitted logical encoding, or the applicability of a regulated operation.
func NativeProducers() [8]NativeProducer {
	all := func() []Field { return []Field{Name, Creator, Royalties, Hash, Attributes, URIs} }
	return [8]NativeProducer{
		{core.BuiltInFunctionESDTNFTCreate, nativeProducerPackage + "(*esdtNFTCreate).ProcessBuiltinFunction", all()},
		{core.ESDTMetaDataRecreate, nativeProducerPackage + "(*esdtMetaDataRecreate).ProcessBuiltinFunction", all()},
		{core.ESDTMetaDataUpdate, nativeProducerPackage + "(*esdtMetaDataUpdate).ProcessBuiltinFunction", all()},
		{core.ESDTModifyCreator, nativeProducerPackage + "(*esdtModifyCreator).ProcessBuiltinFunction", []Field{Creator}},
		{core.ESDTModifyRoyalties, nativeProducerPackage + "(*esdtModifyRoyalties).ProcessBuiltinFunction", []Field{Royalties}},
		{core.BuiltInFunctionESDTNFTUpdateAttributes, nativeProducerPackage + "(*esdtNFTupdate).ProcessBuiltinFunction", []Field{Attributes}},
		{core.BuiltInFunctionESDTNFTAddURI, nativeProducerPackage + "(*esdtNFTAddUri).ProcessBuiltinFunction", []Field{URIs}},
		{core.ESDTSetNewURIs, nativeProducerPackage + "(*esdtSetNewURIs).ProcessBuiltinFunction", []Field{URIs}},
	}
}
