package drwa

import "github.com/multiversx/mx-chain-go/common/txpublic"

// M8OrdinaryOutputSelection joins explicitly supplied native field names to
// candidate schema IDs. It does not choose a public event or receipt policy.
type M8OrdinaryOutputSelection struct {
	Source txpublic.Kind
	Fields map[string]string
}

// M8OrdinaryOutputFieldReadback describes one ordinary source representation
// and its optional detached candidate declaration relationship.
type M8OrdinaryOutputFieldReadback struct {
	Native txpublic.Field
	M8SelectedPublicFieldReadback
}

// M8OrdinaryOutputReadback is a source catalogue observation only. It does not
// inspect or expose native log, receipt, transaction, or account values.
type M8OrdinaryOutputReadback struct {
	Schema                              M8PublicReference
	RegistryDigest, CatalogueDigest     [32]byte
	Source                              txpublic.Kind
	NativeDTO, DisplayDTO, DisplayOwner string
	Fields                              []M8OrdinaryOutputFieldReadback
	MetadataEventSources                []txpublic.MetadataEventProducer `json:",omitempty"`
	OrdinaryShardReceiptSources         []txpublic.ReceiptProducer       `json:",omitempty"`
	NativeLogPersistenceOwner           string                           `json:",omitempty"`
}

func (r *M8PublicRegistry) OrdinaryOutputReadback(schema M8PublicReference, selection M8OrdinaryOutputSelection) (M8OrdinaryOutputReadback, bool) {
	var out M8OrdinaryOutputReadback
	descriptor, ok := r.SchemaReadback(schema)
	if !ok {
		return out, false
	}
	for _, source := range txpublic.Representations() {
		if source.Kind != selection.Source {
			continue
		}
		out.Schema = schema
		out.RegistryDigest, out.CatalogueDigest = descriptor.RegistryDigest, descriptor.CatalogueDigest
		out.Source, out.NativeDTO, out.DisplayDTO, out.DisplayOwner = source.Kind, source.NativeDTO, source.DisplayDTO, source.DisplayOwner
		switch source.Kind {
		case txpublic.Log:
			out.NativeLogPersistenceOwner = txpublic.LogPersistenceOwner
		case txpublic.Event:
			out.NativeLogPersistenceOwner = txpublic.LogPersistenceOwner
			producers := txpublic.MetadataEventProducers()
			out.MetadataEventSources = producers[:]
		case txpublic.Receipt:
			producers := txpublic.OrdinaryShardReceiptProducers()
			out.OrdinaryShardReceiptSources = producers[:]
		}
		out.Fields = make([]M8OrdinaryOutputFieldReadback, 0, len(source.Fields))
		matched := 0
		for _, native := range source.Fields {
			id, supplied := selection.Fields[native.Name]
			if supplied {
				matched++
			}
			out.Fields = append(out.Fields, M8OrdinaryOutputFieldReadback{Native: native, M8SelectedPublicFieldReadback: r.selectedPublicFieldReadback(descriptor, id)})
		}
		if matched != len(selection.Fields) {
			return M8OrdinaryOutputReadback{}, false
		}
		return out, true
	}
	return out, false
}
