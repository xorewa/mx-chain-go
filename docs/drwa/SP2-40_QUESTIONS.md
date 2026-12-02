# SP2-40 — P21 metadata feasibility and owner questions

Round-16 base: `2cdea451f9354a8f87369a8d0b8fd1afe9f878f2`.
The pinned VM-common implementation is `f15e7a9fce70`. Scope: Plan
L437/L580, Architecture §4.5.2, §5.5, L6376–6383, F.2 L11046, E.22, and
the SP2-40 tracker Notes (IA-15, M-09, G19/G20.H). Nothing here changes
a role assignment, the approved architecture, a flag, or ordinary ESDT.

## Baseline and local construction

* Node `process/drwa/nativeClassification.go:584–589,650–668`: ordinary
  native dispatch is preserved and regulated raw operations are refused;
  crawler calls are also token-bearing, not privileged exceptions.
* `process/drwa/adminEffectDestination.go:336–339`: the existing admin
  destination expressly refuses the metadata operation. There is no
  admitted metadata ingress there. F4 owns role assignment, not this
  mutation consumer.
* `process/drwa/currentLifecycle.go:90–107` and
  `rollbackContainment.go:135–176,177–225`: borrow the current CEB/LRC and
  original journal. `routeNativeGuard.go:11–54,213–228` retains native read
  errors and gates writes. No second metadata storage or commit owner.

The new private consumer uses the pinned native factory and the exact
existing account/store; it requires a current lifecycle host with the
metadata-proof/schema contract, checks all touched fields against the
returned mutable-field set, and inspects the actual resulting metadata
and local quantity, family and properties. It retains dependency faults
including serialization faults instead of publishing a native success.
The host must bind the actual authenticated account/PA, CEB role/class,
restrictions and holder factors where applicable, canonical predecessor,
static schema and header/GAS context. The ordinary route is unchanged;
no public dispatch or CEB/schema implementation is manufactured. The
qualification host is explicitly synthetic, not programme authority.

Independent native operation inventory (VM-common paths under
`builtInFunctions/`, with actual role checks in the named function;
node role applicability `vm/systemSmartContracts/esdt.go:1652–1761`):

| Mutation | Native file:line | Existing role | Touched public fields |
|---|---|---|---|
| Update attributes | updateNFTAttributes.go:90–158 | ESDTRoleNFTUpdateAttributes | Attributes |
| Add URI | esdtNFTAddUri.go:90–155 | ESDTRoleNFTAddURI | URIs (append) |
| Set new URIs | esdtSetNewURIs.go:79–130 | ESDTRoleSetNewURI | URIs (replace) |
| Modify creator | esdtModifyCreator.go:75–130 | ESDTRoleModifyCreator | Creator |
| Modify royalties | esdtModifyRoyalties.go:82–140 | ESDTRoleModifyRoyalties | Royalties |
| Metadata update | esdtMetaDataUpdate.go:79–190 | ESDTRoleNFTUpdate | Creator always; nonempty Name, Royalties, Hash, Attributes, URI list |
| Metadata recreate | esdtMetaDataRecreate.go:248–316 | ESDTRoleNFTRecreate | Name, Creator, Royalties, Hash, Attributes, URIs |

NFTv2 and DynamicNFT store metadata in the local user record; SFT,
Meta, DynamicSFT and DynamicMeta use system-account metadata in the
SaveToSystemAccount profile (`esdtDataStorage.go:134–199,345–410`).
The seven mutations are potentially allowed for NFTv2 and the three
dynamic families, subject to admitted flags and exact CEB/schema/role.
Static SFT/Meta do not have those seven roles in the selected native
role inventory; fungible has no nonce metadata mutation. Type conversion
and crawler metadata writes are not DRWAMetadataMutation classes. The
first two mutations require the native sender record; other dynamic
system-account operations need not require a local positive holding
(`esdtMetaDataRecreate.go:131–235`). The local reader refuses absent or
unproved metadata, not a blanket zero-quantity rule. Native dynamic
version and metadata/locus are not a global canonicality certificate.

## Decisions required before dependent P21 promises

1. **M-09 — which concrete schema, exact role/class and PA proof owner
   are admitted for this programme and each mutation?** Option A:
   bind the adopted programme schema/CEB and its independent expected
   outcomes, incl. implicit Creator, before admission. Option B: bind
   an independently reviewed synthetic profile only for qualification,
   without production admission. Recommendation: A for real admission,
   B only for the explicitly scoped qualification and MWD31 where
   applicable. The component returns a denial without the admitted
   verifier; it does not interpret arbitrary metadata as a schema.

2. **Distributed canonical metadata and absence — what is the selected
   authoritative per-family/nonce producer, exact consumer freshness
   proof and required propagation/ack set?** Architecture L6376–6383
   and the tracker explicitly hold the promise where copies can diverge.
   Native `esdtDataStorage.go:464–545` and
   `esdtMetaDataRecreate.go:131–216` give distinct local storage and
   absent-record behavior; successful local execution alone does not
   establish current metadata on all shards or API/index/pool/storage.
   Option A: qualify the unchanged native family/operation on the exact
   admitted flags, including authenticated predecessor and every
   consumer, if that provides the required guarantee. Option B: approve
   a scoped architecture amendment for a canonical propagation and
   acknowledgement mechanism (TQ-002 affected-scope mapping). Option C:
   explicitly amend the capability/product promise for precisely named
   unsupported combinations. Recommendation: A where demonstrated, B
   for required mutations not satisfied by native behavior; C only by
   explicit owner product decision. Hold the affected production
   promises until that decision and evidence. An absent or zero local
   record must be evaluated by authoritative nonce evidence; absence
   alone cannot authorize synthesis, and positive-balance and SETUP-only
   blanket restrictions are not alternatives.

3. **Exact admitted native flags, recovery and ordering profile.** Use
   the accepted profile/manifest including metadata version and
   liquidity flags and canonical native ordering, or explicitly
   approve an amended profile where the required guarantee cannot be
   achieved. Recommendation: first qualify the accepted profile and
   its actual canonical restart/reorg/finality and required-data
   consumers, with agreed independent results (including zero records,
   repeat transfers, existing copies and ordering); no invented
   timeout, arbitrary round choice or best-effort cache as a proof.
   E.22/O11 limits and evidence belong to the exact profile.

The local tests exercise native metadata operations after actual
three-shard native carrier movement from explicit prestate, unique
NFT movement without duplication, multi-unit distribution, per-family
local state/rollback, native roles, explicit mutable-field mask and
ordinary differential. They do not constitute a composed P21 network
or canonical metadata propagation guarantee. No new propagation is
implemented or a capability silently excluded.

## Round 17 — SP2-24 clock and protected-call disposition

The obsolete sampled hook round and comparison were removed. The enclosing
original `currentLifecycleReader.withCurrent` validates the actual evaluated
header capability across the complete native operation and rollback. A raw
header replacement before or during policy verification now has an explicit
stale-operation regression. Upstream native metadata built-ins retain their
native hook internally. No DRWA metadata rule uses an independent round.

The two protected token-call inventories enumerate this exact private
call site, not a public exception or a new dispatcher. There is no
native metadata-gate extension in the selected upstream route; the existing
private guarded path requires current lifecycle, exact native metadata
selector, native account and token/nonce/locus, independent owner proof and
field mask before native writes. The raw regulated calls still refuse via
public classification. `TestQualF2SP240PrivateMetadataGuardedCallSite` pins the
uninstalled status, original owner and guard ordering in addition to the
existing whole-tree inventories; `TestF2SP240RawMetadataDenial` proves all
seven public metadata shapes remain refused. M-09 and canonical propagation
are still separate admission dependencies.
