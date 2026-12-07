//go:build drwa_d16_qualification

package main

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"

	"github.com/multiversx/mx-chain-go/common/esdtmetadata"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
)

const decision238PublicationSHA = "bc833274904262d71b9589da5450d1f1e1c2b707d0d0ba6541c90323c8ef7220"

// These are the exact public synthetic source bytes selected by Decision238.
// Their original proposal status text is intentionally unchanged.
//
//go:embed testdata/decision238/PROPOSED_SP2_PUBLICATION_SOURCE.json
var decision238Publication []byte

//go:embed testdata/decision238/SYNTHETIC_DISCLOSURE_V1.txt
var decision238DocumentV1 []byte

//go:embed testdata/decision238/SYNTHETIC_DISCLOSURE_V2.txt
var decision238DocumentV2 []byte

type sp2PublicationSourceRequest struct {
	EffectiveMaxTokenNameLength *uint32 `json:",omitempty"`
}

type sp2PublicationSourceDeclaration struct {
	Programmes []sp2PublicationProgramme `json:"programmes"`
	Documents  []sp2PublicationDocument  `json:"documents"`
}

type sp2PublicationProgramme struct {
	ID            string `json:"fixture_programme_id"`
	BootstrapName string `json:"bootstrap_native_name"`
	Ticker        string `json:"bootstrap_native_ticker"`
	NonceName     string `json:"nonce_name"`
}

type sp2PublicationDocument struct {
	Identity        string `json:"identity"`
	Version         uint64 `json:"version"`
	Artifact        string `json:"artifact"`
	SHA256          string `json:"sha256"`
	Bytes           uint64 `json:"bytes"`
	NativeReference string `json:"native_reference"`
}

type sp2PublicationProgrammeMaterial struct {
	ProgrammeID         string
	Bootstrap           systemSmartContracts.M8BootstrapPublicLabelsMaterial
	NonceName           []byte
	NonceNameValueBytes uint64
	NonceNameFieldBytes uint64
}

type sp2PublicationDocumentMaterial struct {
	Identity              esdtmetadata.PublicationReferenceID
	PublishedByteIdentity string
	PublishedByteCount    uint64
	NativeRevision        []byte
	NativeReference       esdtmetadata.PublicationReferenceMaterial
}

type sp2PublicationSourceMaterial struct {
	SourceSHA256 string
	Disposition  string
	Programmes   []sp2PublicationProgrammeMaterial
	Documents    []sp2PublicationDocumentMaterial
}

func measureSP2PublicationProgramme(p sp2PublicationProgramme, maximum *uint32) (sp2PublicationProgrammeMaterial, error) {
	out := sp2PublicationProgrammeMaterial{ProgrammeID: p.ID}
	label := func(v string) systemSmartContracts.M8BootstrapLabelInput {
		return systemSmartContracts.M8BootstrapLabelInput{
			Labels: []esdtmetadata.NativeLabelEntry{{ID: v, Value: []byte(v)}}, SelectedID: v,
		}
	}
	out.Bootstrap = systemSmartContracts.MeasureM8BootstrapPublicLabels(systemSmartContracts.M8BootstrapPublicLabelsInput{
		TokenName: label(p.BootstrapName), TickerName: label(p.Ticker), EffectiveMaxTokenNameLength: maximum,
	})
	vocabulary, ok := esdtmetadata.CompileNativeLabelVocabulary([]esdtmetadata.NativeLabelEntry{{ID: p.NonceName, Value: []byte(p.NonceName)}})
	if !ok {
		return sp2PublicationProgrammeMaterial{}, errBinding
	}
	out.NonceName, _ = vocabulary.Encode(p.NonceName)
	out.NonceNameValueBytes = vocabulary.MaximumValueBytes()
	size, _ := esdtmetadata.MeasureNativeMetadataWireBounds(esdtmetadata.NativeMetadataWireBounds{NameBytes: out.NonceNameValueBytes})
	out.NonceNameFieldBytes = size.Name
	return out, nil
}

func measureSP2PublicationDocument(doc sp2PublicationDocument, content []byte, vocabulary esdtmetadata.PublicationReferenceVocabulary) (sp2PublicationDocumentMaterial, error) {
	digest := sha256.Sum256(content)
	if uint64(len(content)) != doc.Bytes || hex.EncodeToString(digest[:]) != doc.SHA256 {
		return sp2PublicationDocumentMaterial{}, errBinding
	}
	id := esdtmetadata.PublicationReferenceID{ID: doc.Identity, Version: doc.Version}
	references, found := vocabulary.EncodeOrdered([]esdtmetadata.PublicationReferenceID{id})
	if !found {
		return sp2PublicationDocumentMaterial{}, errBinding
	}
	revision, err := esdtmetadata.EncodeDisclosureRevision(doc.Version)
	if err != nil {
		return sp2PublicationDocumentMaterial{}, errBinding
	}
	return sp2PublicationDocumentMaterial{
		Identity: id, PublishedByteIdentity: doc.SHA256, PublishedByteCount: doc.Bytes,
		NativeRevision: revision, NativeReference: references,
	}, nil
}

// readSP2PublicationSource binds only the selected immutable synthetic source.
// It does not select a production schema, interpret an M8 rule or read state.
// Document identities are candidate native byte identities, not an admission.
func readSP2PublicationSource(raw []byte, documents map[string][]byte, maximum *uint32) (sp2PublicationSourceMaterial, error) {
	var source sp2PublicationSourceDeclaration
	err := json.Unmarshal(raw, &source)
	digest := sha256.Sum256(raw)
	if err != nil || hex.EncodeToString(digest[:]) != decision238PublicationSHA {
		return sp2PublicationSourceMaterial{}, errBinding
	}
	out, err := compileSP2PublicationSource(source, documents, maximum)
	if err == nil {
		out.SourceSHA256 = decision238PublicationSHA
		out.Disposition = "decision238_sp2_synthetic_source_only"
	}
	return out, err
}

// compileSP2PublicationSource materializes the given detached typed source;
// only the exact selected input reaches it from the command.
func compileSP2PublicationSource(source sp2PublicationSourceDeclaration, documents map[string][]byte, maximum *uint32) (sp2PublicationSourceMaterial, error) {
	out := sp2PublicationSourceMaterial{}
	for _, programme := range source.Programmes {
		material, err := measureSP2PublicationProgramme(programme, maximum)
		if err != nil {
			return sp2PublicationSourceMaterial{}, err
		}
		out.Programmes = append(out.Programmes, material)
	}
	var entries []esdtmetadata.PublicationReferenceEntry
	for _, doc := range source.Documents {
		entries = append(entries, esdtmetadata.PublicationReferenceEntry{
			Reference: esdtmetadata.PublicationReferenceID{ID: doc.Identity, Version: doc.Version}, NativeURI: []byte(doc.NativeReference),
		})
	}
	vocabulary, ok := esdtmetadata.CompilePublicationReferenceVocabulary(entries)
	if !ok {
		return sp2PublicationSourceMaterial{}, errBinding
	}
	for _, doc := range source.Documents {
		material, err := measureSP2PublicationDocument(doc, documents[doc.Artifact], vocabulary)
		if err != nil {
			return sp2PublicationSourceMaterial{}, err
		}
		out.Documents = append(out.Documents, material)
	}
	return out, nil
}
