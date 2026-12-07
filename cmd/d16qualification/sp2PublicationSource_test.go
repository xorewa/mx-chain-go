//go:build drwa_d16_qualification

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"testing"

	"github.com/multiversx/mx-chain-go/common/esdtmetadata"
	"github.com/stretchr/testify/require"
)

func TestQualM8OrdinaryDecision238PublicationSource(t *testing.T) {
	// Reuse, do not replace, the earlier independently locked member fixture.
	input, err := os.ReadFile("testdata/decision230/construction_request.json")
	require.NoError(t, err)
	var request bindingRequest
	require.NoError(t, json.Unmarshal(input, &request))
	var beforeWire bytes.Buffer
	require.NoError(t, bind(bytes.NewReader(input), &beforeWire))
	var before m8RegistryResult
	require.NoError(t, json.Unmarshal(beforeWire.Bytes(), &before))
	require.Nil(t, before.SP2PublicationSource)

	request.M8Registry.SP2PublicationSource = &sp2PublicationSourceRequest{}
	raw, err := json.Marshal(request)
	require.NoError(t, err)
	var resultWire bytes.Buffer
	require.NoError(t, bind(bytes.NewReader(raw), &resultWire))
	var result m8RegistryResult
	require.NoError(t, json.Unmarshal(resultWire.Bytes(), &result))
	require.Equal(t, before.Descriptor, result.Descriptor)
	require.Equal(t, before.ConstructedMembers, result.ConstructedMembers)
	require.Equal(t, before.OrdinaryMetadata, result.OrdinaryMetadata)
	got := result.SP2PublicationSource
	require.NotNil(t, got)
	require.Equal(t, "bc833274904262d71b9589da5450d1f1e1c2b707d0d0ba6541c90323c8ef7220", got.SourceSHA256)
	require.Equal(t, "decision238_sp2_synthetic_source_only", got.Disposition)
	require.Len(t, got.Programmes, 6)
	for i, p := range got.Programmes {
		require.Equal(t, fmt.Sprintf("synthetic-sp2-03-programme-%d", i+1), p.ProgrammeID)
		for _, label := range []struct {
			value       []byte
			nativeBytes uint64
			grammar     bool
		}{
			{p.Bootstrap.TokenName.SelectedValue, p.Bootstrap.TokenName.MaximumNativeFieldBytes, p.Bootstrap.TokenName.NativeGrammarMatches},
			{p.Bootstrap.TickerName.SelectedValue, p.Bootstrap.TickerName.MaximumNativeFieldBytes, p.Bootstrap.TickerName.NativeGrammarMatches},
		} {
			require.Equal(t, []byte("DRWA"), label.value)
			require.Equal(t, uint64(6), label.nativeBytes)
			require.True(t, label.grammar)
		}
		require.Nil(t, p.Bootstrap.EffectiveMaxTokenNameLength)
		require.Nil(t, p.Bootstrap.NameEffectiveMaximumMatches)
		require.Equal(t, []byte("SYNTHETIC_ONLY"), p.NonceName)
		require.Equal(t, uint64(14), p.NonceNameValueBytes)
		require.Equal(t, uint64(16), p.NonceNameFieldBytes)
	}
	require.Len(t, got.Documents, 2)
	for i, doc := range got.Documents {
		v := i + 1
		require.Equal(t, esdtmetadata.PublicationReferenceID{ID: "SYNTHETIC_DISCLOSURE", Version: uint64(v)}, doc.Identity)
		expectedContent := []byte(fmt.Sprintf("Synthetic DRWA publication fixture, revision %d. No real asset, person or legal entitlement.\n", v))
		digest := sha256.Sum256(expectedContent)
		require.Equal(t, hex.EncodeToString(digest[:]), doc.PublishedByteIdentity)
		require.Equal(t, uint64(92), doc.PublishedByteCount)
		require.Equal(t, []byte{0x0a, 0x08, 0, 0, 0, 0, 0, 0, 0, byte(v)}, doc.NativeRevision)
		uri := []byte(fmt.Sprintf("https://example.invalid/drwa/synthetic-disclosure/v%d", v))
		require.Equal(t, [][]byte{uri}, doc.NativeReference.URIs)
		require.Equal(t, uint64(len(uri)), doc.NativeReference.MaximumValueBytes)
		require.Equal(t, uint64(2+len(uri)), doc.NativeReference.SelectedNativeFieldBytes)
	}
	require.NotEqual(t, got.Documents[0].PublishedByteIdentity, got.Documents[1].PublishedByteIdentity)
	// Effective maximum remains an independent supplied observation, never a default.
	maximum := uint32(4)
	gotWithMaximum, err := readSP2PublicationSource(decision238Publication, map[string][]byte{
		"SYNTHETIC_DISCLOSURE_V1.txt": decision238DocumentV1,
		"SYNTHETIC_DISCLOSURE_V2.txt": decision238DocumentV2,
	}, &maximum)
	require.NoError(t, err)
	for _, p := range gotWithMaximum.Programmes {
		require.Equal(t, &maximum, p.Bootstrap.EffectiveMaxTokenNameLength)
		require.NotNil(t, p.Bootstrap.NameEffectiveMaximumMatches)
		require.True(t, *p.Bootstrap.NameEffectiveMaximumMatches)
	}
}

func TestQualM8OrdinaryDecision238SourceAvailability(t *testing.T) {
	// Ordinary detached source availability only; no runtime or policy path.
	empty, err := readSP2PublicationSource(nil, nil, nil)
	require.ErrorIs(t, err, errBinding)
	require.Empty(t, empty.Programmes)
	empty, err = readSP2PublicationSource(decision238Publication, nil, nil)
	require.ErrorIs(t, err, errBinding)
	require.Empty(t, empty.Programmes)
	require.Empty(t, empty.Documents)
	_, err = measureSP2PublicationProgramme(sp2PublicationProgramme{}, nil)
	require.ErrorIs(t, err, errBinding)
	_, err = compileSP2PublicationSource(sp2PublicationSourceDeclaration{Programmes: []sp2PublicationProgramme{{}}}, nil, nil)
	require.ErrorIs(t, err, errBinding)
	_, err = compileSP2PublicationSource(sp2PublicationSourceDeclaration{}, nil, nil)
	require.ErrorIs(t, err, errBinding)
	var declaration sp2PublicationSourceDeclaration
	require.NoError(t, json.Unmarshal(decision238Publication, &declaration))
	vocabulary, ok := esdtmetadata.CompilePublicationReferenceVocabulary([]esdtmetadata.PublicationReferenceEntry{
		{Reference: esdtmetadata.PublicationReferenceID{ID: "SYNTHETIC_DISCLOSURE", Version: 2}, NativeURI: []byte(declaration.Documents[1].NativeReference)},
	})
	require.True(t, ok)
	_, err = measureSP2PublicationDocument(declaration.Documents[0], decision238DocumentV1, vocabulary)
	require.ErrorIs(t, err, errBinding)
}
