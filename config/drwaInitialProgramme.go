package config

import (
	"bytes"
	"errors"
	"slices"
	"time"
)

// ErrDRWAInitialProgrammeLimits signals missing or invalid admitted bounds.
var ErrDRWAInitialProgrammeLimits = errors.New("DRWA initial programme limits unavailable or exceeded")

// DRWAInitialProgrammeLimits carries the existing bounded native decoder's
// inputs. It supplies neither defaults nor profile or appointment admission.
type DRWAInitialProgrammeLimits struct {
	Files, FileBytes, AggregateBytes            int
	RecordBytes, FieldBytes, RoleBytes, Members int
	Records, RetainedBytes, NewRecordsPerEpoch  uint64
	AdmissionRole, IndependentRole              []byte
}

func (l *DRWAInitialProgrammeLimits) Clone() *DRWAInitialProgrammeLimits {
	if l == nil {
		return nil
	}
	x := *l
	x.AdmissionRole = bytes.Clone(l.AdmissionRole)
	x.IndependentRole = bytes.Clone(l.IndependentRole)
	return &x
}

func (l *DRWAInitialProgrammeLimits) Validate() error {
	if l == nil || l.Files <= 0 || l.FileBytes <= 0 || l.AggregateBytes < l.FileBytes ||
		l.FileBytes > l.RecordBytes || l.Records == 0 || l.RetainedBytes == 0 || l.NewRecordsPerEpoch == 0 ||
		l.FieldBytes <= 0 || l.RoleBytes <= 0 || l.Members < 5 ||
		len(l.AdmissionRole) == 0 || len(l.AdmissionRole) > l.RoleBytes ||
		len(l.IndependentRole) == 0 || len(l.IndependentRole) > l.RoleBytes || bytes.Equal(l.AdmissionRole, l.IndependentRole) {
		return ErrDRWAInitialProgrammeLimits
	}
	return nil
}

// DRWAMinimumGenesis is the existing experimental genesis layout's input.
// Its digests and bounds come from the qualified immutable interpretation.
type DRWAMinimumGenesis struct {
	ProfileDigest, ReleaseDigest      [32]byte
	MaxEverTokens, RegistryProofBytes uint64
	// ActionClasses is the closed list of governed action classes the
	// metachain genesis commits. EXPERIMENTAL. The independently pinned
	// startup profile may select it; a genesis without it commits no list,
	// and no token can then be activated.
	ActionClasses []DRWAActionClass
}

// DRWAActionClass is one governed action class: its name, the kind of its
// subject (1 token, 2 programme, 3 root, 4 network) and whether it affects a
// token.
type DRWAActionClass struct {
	Name           string
	SubjectKind    uint8
	TokenAffecting bool
}

// DRWAStartupConfiguration is the immutable selection of the sealed startup
// record and the selected role's main configuration. Exclusions are decoded
// from that exact pinned member, never inferred from native defaults.
type DRWAStartupConfiguration struct {
	RecordDigest, MainConfigDigest, RestartConfigDigest [32]byte
	Exclusions                                          []HardforkRoundExclusionConfig
	// This pin is decoded from the existing release member of RecordDigest.
	ReleaseBinary DRWAStartupReleaseBinary
}

func (p *DRWAStartupConfiguration) Clone() *DRWAStartupConfiguration {
	if p == nil {
		return nil
	}
	copy := *p
	copy.Exclusions = append([]HardforkRoundExclusionConfig(nil), p.Exclusions...)
	return &copy
}

// DRWAStartupReleaseBinary is DATA from the existing sealed release member.
// It does not authenticate the running executable or appoint an authority.
type DRWAStartupReleaseBinary struct {
	Digest [32]byte
	Bytes  int64
}

func (p DRWAStartupReleaseBinary) Present() bool {
	return p.Digest != [32]byte{} && p.Bytes > 0
}

// DRWANativeHistoryLimits is a separately selected local certificate-window
// budget. Its zero value carries no history capacity selection.
type DRWANativeHistoryLimits struct {
	Bytes, Entries int
}

// DRWAInitialProgrammeStartup carries the typed inputs of a separately
// admitted fresh-generation construction. The ordinary CLI/TOML paths do not
// populate it. This is not a wire format or a fresh-ownership proof.
type DRWAInitialProgrammeStartup struct {
	OverlaySHA256            [32]byte
	OverlayMaxBytes          int64
	Limits                   DRWAInitialProgrammeLimits
	NativeHistory            DRWANativeHistoryLimits
	Minimum                  DRWAMinimumGenesis
	ReleaseBinary            DRWAStartupReleaseBinary
	OriginalDatabasePath     string
	RecordDigest             [32]byte
	ReleaseWait              time.Duration
	ReleaseMaxBytes          int64
	Persisted                bool
	SelectedConfiguration    *DRWAStartupConfiguration
	PredecessorConfiguration *DRWAStartupConfiguration
}

func (p *DRWAInitialProgrammeStartup) Clone() *DRWAInitialProgrammeStartup {
	if p == nil {
		return nil
	}
	copy := *p
	copy.Limits = *p.Limits.Clone()
	copy.Minimum.ActionClasses = slices.Clone(p.Minimum.ActionClasses)
	copy.SelectedConfiguration = p.SelectedConfiguration.Clone()
	copy.PredecessorConfiguration = p.PredecessorConfiguration.Clone()
	return &copy
}
