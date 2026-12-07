package drwa

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/multiversx/mx-chain-core-go/core"
	"io"
	"net"
	"net/http"
	"strconv"
)

const registrationSystemAccount = "erd1lllllllllllllllllllllllllllllllllllllllllllllllllllsckry7t"

type privateRegistrationRole struct {
	port     int
	identity string
}

type registrationLocalSource struct {
	database string
}

func newRegistrationLocalSource(database string) (registrationSourceOwner, error) {
	if database == "" {
		return nil, ErrRegistrationAckUnavailable
	}
	return &registrationLocalSource{database: database}, nil
}

func (s *registrationLocalSource) authorizeMeta() error {
	_, err := s.authorizeRole(4294967295, true)
	return err
}

type registrationFinalRead struct {
	Value string `json:"value"`
	Info  struct {
		Nonce uint64 `json:"nonce"`
		Hash  string `json:"hash"`
		Root  string `json:"rootHash"`
	} `json:"blockInfo"`
}

// registrationCurrentCoordinates accepts only the native repository's
// current executed-result tuple within the actual finalized height.
func registrationCurrentCoordinates(before registrationFinalRead, height uint64) (nativeRegistrationAppliedSource, error) {
	var out nativeRegistrationAppliedSource
	if before.Info.Nonce == 0 || before.Info.Nonce > height {
		return out, ErrRegistrationAckUnavailable
	}
	hash, err := registrationHex(before.Info.Hash, 32)
	if err != nil {
		return out, err
	}
	root, err := registrationHex(before.Info.Root, 32)
	if err != nil {
		return out, err
	}
	out.hash, out.root, out.nonce = hash, root, before.Info.Nonce
	return out, nil
}

func (s *registrationLocalSource) readCurrent(ctx context.Context, shard uint32, key []byte, limit int) (nativeRegistrationAppliedSource, error) {
	if shard >= 3 {
		return nativeRegistrationAppliedSource{}, ErrRegistrationAckUnavailable
	}
	return s.readCurrentRole(ctx, shard, key, limit)
}

// readHeldTerminal is restricted to the actual owning shard's existing
// registration reference. It reuses the native current-account read; no
// caller supplies a key, root, history selector, or release instruction.
func (s *registrationLocalSource) readHeldTerminal(ctx context.Context, own uint32, ref RegistrationAckReferenceSnapshot, limit int) (nativeRegistrationAppliedSource, error) {
	if s == nil || ctx == nil || ctx.Err() != nil || own >= 3 || ref.Shard != own || ref.Leg != own || len(ref.Effect) != 32 || len(ref.Consumer) != 32 ||
		len(ref.Token) == 0 || len(ref.Outcome) != 32 || s.authorizeOwningShard(own) != nil {
		return nativeRegistrationAppliedSource{}, ErrRegistrationAckUnavailable
	}
	actual, err := s.readCurrentRole(ctx, core.MetachainShardId, adminHistoryEntryKey(ref.Effect), limit)
	if err != nil || s.authorizeOwningShard(own) != nil {
		return nativeRegistrationAppliedSource{}, ErrRegistrationAckUnavailable
	}
	return actual, nil
}

func (s *registrationLocalSource) readCurrentRole(ctx context.Context, shard uint32, key []byte, limit int) (nativeRegistrationAppliedSource, error) {
	var out nativeRegistrationAppliedSource
	if s == nil || ctx == nil || ctx.Err() != nil || (shard >= 3 && shard != core.MetachainShardId) || len(key) == 0 || limit <= 0 || limit > (int(^uint(0)>>1)-4096)/4 {
		return out, ErrRegistrationAckUnavailable
	}
	role, err := s.authorizeRole(shard, false)
	if err != nil {
		return out, err
	}
	base := "http://127.0.0.1:" + strconv.Itoa(role.port)
	// I/O is bounded by the actual private caller connection and native
	// process lifetime. No independent DRWA wall clock is created here.
	transport := &http.Transport{Proxy: nil, DialContext: (&net.Dialer{}).DialContext, DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return ErrRegistrationAckUnavailable }}
	get := func(path string, dest any) error {
		if current, e := s.authorizeRole(shard, false); e != nil || current != role {
			return ErrRegistrationAckUnavailable
		}
		req, e := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
		if e != nil {
			return ErrRegistrationAckUnavailable
		}
		res, e := client.Do(req)
		if e != nil {
			return ErrRegistrationAckUnavailable
		}
		defer res.Body.Close()
		var envelope struct {
			Code  string          `json:"code"`
			Error string          `json:"error"`
			Data  json.RawMessage `json:"data"`
		}
		max := int64(limit)*4 + 4096
		raw, e := io.ReadAll(io.LimitReader(res.Body, max+1))
		if e != nil || int64(len(raw)) > max || res.StatusCode != http.StatusOK ||
			json.Unmarshal(raw, &envelope) != nil || envelope.Code != "successful" || envelope.Error != "" ||
			len(envelope.Data) == 0 || json.Unmarshal(envelope.Data, dest) != nil {
			return ErrRegistrationAckUnavailable
		}
		if current, e := s.authorizeRole(shard, false); e != nil || current != role {
			return ErrRegistrationAckUnavailable
		}
		return nil
	}
	type statusResponse struct {
		Status struct {
			Nonce uint64 `json:"erd_highest_final_nonce"`
		} `json:"status"`
	}
	var height statusResponse
	if err = get("/network/status", &height); err != nil || height.Status.Nonce == 0 {
		return out, ErrRegistrationAckUnavailable
	}
	// Supernova final account coordinates denote the executed result S,
	// while the V3 block DTO exposes the last result carried by that header.
	// They are distinct native identities. Acquire the actual final
	// repository tuple, not a guessed root from the header DTO.
	keyHex := hex.EncodeToString(key)
	finalPath := "/address/" + registrationSystemAccount + "/key/" + keyHex + "?onFinalBlock=true"
	var before registrationFinalRead
	if err = get(finalPath, &before); err != nil {
		return out, ErrRegistrationAckUnavailable
	}
	out, err = registrationCurrentCoordinates(before, height.Status.Nonce)
	if err != nil {
		return out, err
	}
	var block struct {
		Block struct {
			Nonce  uint64  `json:"nonce"`
			Shard  *uint32 `json:"shard"`
			Chain  string  `json:"chainID"`
			Status string  `json:"status"`
			Hash   string  `json:"hash"`
		} `json:"block"`
	}
	if err = get(fmt.Sprintf("/block/by-nonce/%d", out.nonce), &block); err != nil ||
		block.Block.Nonce != out.nonce || block.Block.Shard == nil || *block.Block.Shard != shard ||
		block.Block.Chain != "local-testnet" || block.Block.Status != "on-chain" || block.Block.Hash != before.Info.Hash {
		return nativeRegistrationAppliedSource{}, ErrRegistrationAckUnavailable
	}
	var proof struct {
		Value        string `json:"value"`
		DataTrieRoot string `json:"dataTrieRootHash"`
		Proofs       struct {
			Main []string `json:"mainProof"`
			Data []string `json:"dataTrieProof"`
		} `json:"proofs"`
	}
	if err = get("/proof/root-hash/"+before.Info.Root+"/address/"+registrationSystemAccount+"/key/"+keyHex, &proof); err != nil {
		return nativeRegistrationAppliedSource{}, err
	}
	if _, err = registrationHex(proof.DataTrieRoot, 32); err != nil {
		return nativeRegistrationAppliedSource{}, err
	}
	out.value, err = registrationHex(proof.Value, 0)
	if err != nil || proof.Value != before.Value {
		return nativeRegistrationAppliedSource{}, ErrRegistrationAckUnavailable
	}
	size := len(out.value)
	for _, pair := range []struct {
		raw    []string
		result *[][]byte
	}{{proof.Proofs.Main, &out.accountProof}, {proof.Proofs.Data, &out.dataProof}} {
		if len(pair.raw) == 0 {
			return nativeRegistrationAppliedSource{}, ErrRegistrationAckUnavailable
		}
		for _, encoded := range pair.raw {
			item, e := registrationHex(encoded, 0)
			if e != nil || len(item) > limit-size {
				return nativeRegistrationAppliedSource{}, ErrRegistrationAckUnavailable
			}
			size += len(item)
			*pair.result = append(*pair.result, item)
		}
	}
	var final registrationFinalRead
	if err = get(finalPath, &final); err != nil || final != before {
		return nativeRegistrationAppliedSource{}, ErrRegistrationAckUnavailable
	}
	var after statusResponse
	if err = get("/network/status", &after); err != nil || after.Status.Nonce < out.nonce {
		return nativeRegistrationAppliedSource{}, ErrRegistrationAckUnavailable
	}
	return out, nil
}

func registrationHex(raw string, exact int) ([]byte, error) {
	value, err := hex.DecodeString(raw)
	if err != nil || len(value) == 0 || (exact != 0 && len(value) != exact) || !bytes.Equal([]byte(hex.EncodeToString(value)), []byte(raw)) {
		return nil, ErrRegistrationAckUnavailable
	}
	return value, nil
}
