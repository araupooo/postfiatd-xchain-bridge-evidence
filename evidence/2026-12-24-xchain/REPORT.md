# Postfiatd XChain bridge evidence pack

Pinned postfiatd commit
`0085a1ff885d6a446369cf73a4430f75af22be55`. All citations
are file:line in that pinned tree, verified by reading the
local checkout. Labels: [FAKTA] = directly in cited source;
[ESTIMASI] = modelled number, never a measurement;
[ANALISIS] = interpretation. Harness cases are named in
INDEX.md; the harness is a synthetic offline model and does
not execute postfiatd code or verify real signatures.

Path shorthand: transactors `src/xrpld/app/tx/detail/`,
protocol `include/xrpl/protocol/`, macros
`include/xrpl/protocol/detail/`, protocol sources
`src/libxrpl/protocol/`. `XChainBridge.cpp` below is
`src/xrpld/app/tx/detail/XChainBridge.cpp` (2263 lines)
unless a path is given.

## A1. Types, fields, ledger entries, keylets, gates

[FAKTA] Eight transaction types, all
`Delegation::delegatable` and gated on
`featureXChainBridge` (transactions.macro): CreateClaimID
41 (:528-536), Commit 42 (:539-548), Claim 43 (:551-561),
AccountCreateCommit 44 (:564-573), AddClaimAttestation 45
(:576-593), AddAccountCreateAttestation 46 (:596-615),
ModifyBridge 47 (:618-626), CreateBridge 48 (:629-638).
Privilege is `noPriv` except the two attestation types,
which are `createAcct` (:578, :599): an attestation
transaction may create its submitting account, the others
may not. `sfXChainBridge` is required in all eight.
Required/optional fields are exactly as listed in those
macro blocks; notably Claim requires destination and
amount, Commit's other-chain destination is optional,
AddClaimAttestation's destination is optional while
AddAccountCreateAttestation's destination and signature
reward are required, and ModifyBridge's reward and
min-account-create amount are both optional.

[FAKTA] Consequences factories (XChainBridge.h):
CreateBridge Normal (:36), BridgeModify Normal (:58,
alias XChainModifyBridge :72), Claim Blocker (:87),
Commit Custom with `makeTxConsequences` (:108-111),
CreateClaimID Normal (:131), AddClaimAttestation Blocker
(:155), AddAccountCreateAttestation Blocker (:175),
CreateAccountCommit Normal (:213, alias
XChainAccountCreateCommit :229).
`xbridgeMaxAccountCreateClaims = 128` (XChainBridge.h:29).

[FAKTA] The bridge spec is a four-field object: locking
door, locking issue, issuing door, issuing issue
(STXChainBridge.h:35-38), equality and ordering over all
four (:148-168), `door(chain)` / `issue(chain)` selectors
and `otherChain` / `srcChain(wasLocking)` /
`dstChain(wasLocking)` mapping (STXChainBridge.h:
195-234). Serialisation writes the four fields in that
order (src/libxrpl/protocol/STXChainBridge.cpp:161-168).

[FAKTA] Field types (sfields.macro):
`sfWasLockingChainSend` UINT8 :46, `sfXChainClaimID`
UINT64 :158, `sfXChainAccountCreateCount` UINT64 :159,
`sfXChainAccountClaimCount` UINT64 :160,
`sfSignatureReward` AMOUNT :284, `sfMinAccountCreateAmount`
AMOUNT :285, account fields `sfOtherChainSource` :339,
`sfOtherChainDestination` :340,
`sfAttestationSignerAccount` :341,
`sfAttestationRewardAccount` :342, `sfLockingChainDoor`
:343, `sfIssuingChainDoor` :344, `sfLockingChainIssue`
ISSUE :366, `sfIssuingChainIssue` ISSUE :367,
`sfXChainBridge` XCHAIN_BRIDGE :372, proof-sig objects
:404-407, attestation arrays :438-439.

[FAKTA] Ledger entries (ledger_entries.macro): `ltBRIDGE`
0x0069 (:228-240) with account, signature reward,
optional min-account-create amount, bridge spec, claim-ID
counter, account-create count, account-claim count, owner
node and previous-txn fields, all required except the
min amount; `ltXCHAIN_OWNED_CLAIM_ID` 0x0071 (:277-288)
with account, bridge spec, claim ID, other-chain source,
claim attestations array, signature reward, owner node,
previous-txn fields, all required;
`ltXCHAIN_OWNED_CREATE_ACCOUNT_CLAIM_ID` 0x0074
(:333-342) with account, bridge spec, account-create
count, create-account attestations array, owner node,
previous-txn fields, all required. There is no separate
attestation ledger entry: attestations live inside the
two claim-ID objects as arrays.

[FAKTA] Keylets (src/libxrpl/protocol/Indexes.cpp):
`keylet::bridge(spec, chain)` hashes namespace BRIDGE,
that chain's door and that chain's issue currency only
(:481-492), so one door supports multiple bridges but
only one per currency per chain side;
`keylet::xChainClaimID(spec, seq)` hashes namespace
XCHAIN_CLAIM_ID, all four spec fields and the sequence
(:494-506); `keylet::xChainCreateAccountClaimID` likewise
with its own namespace (:508-521). Declarations
Indexes.h:292-300.

[FAKTA] Feature defaults (features.macro):
XChainBridge Supported::yes, VoteBehavior::DefaultNo
:84; fix XChainRewardRounding Supported::yes,
DefaultNo :75. DefaultNo is the voting default, not
enablement state.

[FAKTA] Flags (TxFlags.h): universal mask from
tfFullyCanonicalSig 0x80000000 and tfInnerBatchTxn
0x40000000 (:60-63); BridgeModify adds
tfClearAccountCreateAmount 0x00010000 and
tfBridgeModifyMask = ~(universal | clear) (:265-267).
Only BridgeModify overrides `getFlagsMask`
(XChainBridge.cpp:1545-1549); the other seven types use
the default tfUniversalMask (Transactor.cpp:303-306), so
any non-universal flag on them is temINVALID_FLAG in
preflight0, while ModifyBridge may also carry the clear
flag.

## A2. Generic transactor order and amendment blocking

[FAKTA] Generic preflight order (Transactor.h:410-434):
transaction feature lookup first — feature present and
not enabled returns temDISABLED before anything else —
then checkExtraFeatures (temDISABLED), preflight1 with
the type's flag mask, the type's own preflight,
preflight2 (signature validity), preflightSigValidated.
So with XChainBridge not enabled, every one of the eight
types fails temDISABLED (-273) regardless of field
content: that is the amendment-blocked path, and it
precedes even malformed-amount checks in the type
preflight. preflight1 (Transactor.cpp:164-245) runs
preflight0 (network ID, zero txid, flag mask :45-96),
zero-account and exclusion checks, fee shape, signing-key
shape, ticket/account-txn-id and inner-batch checks
before the type preflight runs.

[FAKTA] Generic preclaim order (applySteps.cpp:172-234):
for a non-zero account, checkSeqProxy,
checkPriorTxAndLastLedger, checkSign, then checkFee and
checkPermission, then the type's preclaim. All XChain
types name a real account, so none of these are skipped.
Reserve and owner-count effects are not generic: each
type checks `accountReserve(ownerCount + 1)` itself where
it creates an owned object (A3, A6, A8), and adjusts
owner count by +1 on creation and -1 on claim-object
removal (finalizeClaimHelper, XChainBridge.cpp:739-763).

[ANALISIS] Because the feature gate is first, "amendment
blocked" and "bad fields" are indistinguishable from the
result code alone only in one direction: temDISABLED
means the gate (or an extra-feature check) fired, while a
type-specific tem code proves the amendment was enabled
at preflight.

## A3. XChainCreateBridge

[FAKTA] Preflight (XChainBridge.cpp:1373-1446), exact
branch order: equal locking/issuing doors
temXCHAIN_EQUAL_DOOR_ACCOUNTS (:1381-1385, comment:
replay prevention); submitting account is neither door
temXCHAIN_BRIDGE_NONDOOR_OWNER (:1387-1391); exactly one
side XRP temXCHAIN_BRIDGE_BAD_ISSUES (:1393-1399);
signature reward non-XRP or negative
temXCHAIN_BRIDGE_BAD_REWARD_AMOUNT (:1401-1404, zero is
allowed); min-account-create present and (non-XRP,
non-positive, or either issue non-XRP)
temXCHAIN_BRIDGE_BAD_MIN_ACCOUNT_CREATE_AMOUNT
(:1406-1412); issuing issue XRP but issuing door is not
the root account derived from the well-known seed, or
issuing issue IOU but issuing door is not its issuer,
temXCHAIN_BRIDGE_BAD_ISSUES (:1414-1435); locking door
equals locking issue's issuer temXCHAIN_BRIDGE_BAD_ISSUES
(:1437-1442). Note the equal-door check precedes the
non-door-owner check, and the mixed XRP/IOU check
precedes reward validation.

[FAKTA] Preclaim (:1448-1497): a bridge keylet existing
on either chain side is tecDUPLICATE (:1456-1467) — the
check probes both the locking and issuing keylets even
though only one object will be created on this chain.
For a non-XRP issue on the creator's own chain side, a
missing issuer account is tecNO_ISSUER and an issuer
with lsfAllowTrustLineClawback is tecNO_PERMISSION
(:1470-1481, comment: clawback would break the backing
invariant). Reserve: missing account terNO_ACCOUNT,
balance below accountReserve(ownerCount + 1)
tecINSUFFICIENT_RESERVE (:1483-1494).

[FAKTA] doApply (:1499-1543) creates the Bridge object
at the creator-chain keylet with all three counters
zero, inserts it in the owner's directory (tecDIR_FULL
if the insert fails), owner count +1. No signers-list
check at creation: a bridge can exist whose door has no
signer list; that only surfaces later as
tecXCHAIN_NO_SIGNERS_LIST on attestation/claim paths
(A7).

## A4. XChainModifyBridge (BridgeModify)

[FAKTA] Preflight (:1551-1593), exact order: no reward,
no min amount and no clear flag is temMALFORMED
(:1560-1564); min amount plus clear flag together is
temMALFORMED (:1566-1570); both malformed checks precede
the non-door-owner check temXCHAIN_BRIDGE_NONDOOR_OWNER
(:1572-1576); then bad reward
temXCHAIN_BRIDGE_BAD_REWARD_AMOUNT (:1578-1581) and bad
min amount temXCHAIN_BRIDGE_BAD_MIN_ACCOUNT_CREATE_AMOUNT
(:1583-1590) with the same shapes as CreateBridge.
Modify does not re-check equal doors, mixed issues, root
or issuer-door rules: the spec is only used for door
membership, min-amount issue shape and the keylet.

[FAKTA] Preclaim (:1595-1610) reads only the
creator-chain bridge keylet and returns tecNO_ENTRY if
absent — unlike readBridge (:840-850), which tries the
locking keylet then the issuing keylet and additionally
requires the stored spec to equal the supplied spec.
[ANALISIS] A ModifyBridge naming a spec whose bridge
object exists under the other chain's keylet, or whose
stored spec differs in the far door/issue, fails
tecNO_ENTRY even though a bridge for a similar spec
exists; the keylet hashes only this chain's door and
currency (A1), so spec drift on the far side is invisible
to the keylet and only the door-membership preflight
constrains it.

[FAKTA] doApply (:1612-1650) overwrites reward and/or
min amount when present, removes the min amount field
when the clear flag is set and the field is present, and
touches no counters and no owner count. Clearing an
absent min amount is a successful no-op for that field.

## A5. XChainCreateClaimID, XChainCommit

[FAKTA] CreateClaimID preflight (:1986-1995): reward
non-XRP, negative or not legal-net is
temXCHAIN_BRIDGE_BAD_REWARD_AMOUNT; zero is allowed.
Preclaim (:1997-2032): no bridge object (readBridge,
either keylet, spec must match) tecNO_ENTRY; reward not
equal to the bridge object's stored signature reward
tecXCHAIN_REWARD_MISMATCH; then reserve terNO_ACCOUNT /
tecINSUFFICIENT_RESERVE against
accountReserve(ownerCount + 1). doApply (:2034-2096):
claim ID is bridge counter + 1, wrapping to zero is
tecINTERNAL (:2052-2060); an already-existing claim-ID
keylet is tecINTERNAL; the object stores owner, spec,
claim ID, other-chain source, reward and an empty
attestations array; owner directory insert (tecDIR_FULL),
owner count +1, bridge counter updated. Claim IDs are
therefore a per-bridge monotone counter starting at 1 and
are never reused after destruction.

[FAKTA] Commit preflight (:1881-1895): amount
non-positive or not legal-net temBAD_AMOUNT, then amount
issue equal to neither bridge issue temBAD_ISSUER.
Preclaim (:1897-1940): no bridge tecNO_ENTRY; submitting
account equal to this chain's door tecXCHAIN_SELF_COMMIT;
amount issue not this chain's issue
tecXCHAIN_BAD_TRANSFER_ISSUE. There is no claim-ID
existence, ownership or other-chain-destination check in
Commit preclaim or doApply: the claim ID is referenced,
not validated, on the sending chain. doApply
(:1942-1984) transfers the amount from the sender to the
door via transferHelper with canCreate=no and the
fee-dip-into-reserve submitting-account info, and returns
the transfer result unchanged on failure.
makeTxConsequences (:1869-1879): max spend is the amount
only when native and positive, else zero.

[ANALISIS] A Commit can therefore lock funds against a
claim ID that does not exist on the destination chain;
recovery depends on attestations never reaching quorum
for a nonexistent claim object (tecXCHAIN_NO_CLAIM_ID,
A8) and on off-ledger coordination. The sending chain
enforces door, issue and funds, nothing about the claim.

## A6. XChainClaim

[FAKTA] Preflight (:1652-1666): amount non-positive, or
issue equal to neither bridge issue, temBAD_AMOUNT. An
amount in the far chain's issue passes preflight.
Preclaim (:1668-1750): no bridge tecNO_ENTRY; destination
account missing tecNO_DST (checked before issue and
claim-ID checks); door matching neither spec door
tecINTERNAL; amount issue not this chain's issue
tecXCHAIN_BAD_TRANSFER_ISSUE; mixed XRP/IOU spec
tecINTERNAL (defensive, :1717-1724); claim-ID object
missing tecXCHAIN_NO_CLAIM_ID; claim-ID owner not the
submitting account tecXCHAIN_BAD_CLAIM_ID. Quorum is
explicitly not checked in preclaim (:1748).

[FAKTA] doApply (:1752-1867): re-reads account, bridge
and claim-ID objects (any missing tecINTERNAL), derives
source chain as the other chain, gets signers list and
quorum (A7 errors propagate), runs onClaim over the
stored attestations with CheckDst::ignore — destination
need not match what attestations attested to — and
returns tecXCHAIN_CLAIM_NO_QUORUM if weight is short.
On quorum, finalizeClaimHelper pays the destination from
this door (issue rewritten to this chain's issue),
splits the claim object's signature-reward pool among
reward accounts, removes the claim-ID object and
decrements the owner's owner count; OnTransferFail is
keepClaim and deposit-auth may be bypassed when the
destination is the claim owner (:1843-1860). A failed
finalize returns its TER and the claim object survives
for retry with different parameters.

## A7. Witness attestations: signing, keys, quorum

[FAKTA] Signed attestation shape
(XChainAttestations.h:44-99): signer account, public
key, signature, sending account, sending amount, reward
account, wasLockingChainSend; claim attestations add
claim ID and optional destination (:102-160),
create-account attestations add create count, destination
to create and reward amount (:171-241). The signed
message is an STObject serialisation (claim:
XChainAttestations.cpp:219-244; create-account
:364-390) binding claim ID or create count, amount,
destination when present, other-chain source, reward
account (and reward amount for create-account),
wasLockingChainSend as 0/1, and the full bridge spec.
verify() checks the signature over that message
(:102-106). validAmounts is isLegalNet on the sending
amount for claims (:259-262) and on both reward and
sending amounts for create-account (:406-409).
sameEvent ignores signer, key, signature and reward
account (:89-100, :265-270, :412-418).

[FAKTA] Stored attestation shape drops the signature and
sending account: key account, public key, amount, reward
account, wasLockingChainSend, optional destination
(claim, XChainAttestations.h:265-324; create-account adds
reward amount and required destination :326-376).
match() returns nonDstMismatch when amount or
wasLockingChainSend differ (plus reward amount for
create-account), matchExceptDst when only destination
differs, else match (XChainAttestations.cpp:545-555,
:641-651). Collections cap at 256 attestations
(XChainAttestations.h:388; enforced on construction from
array/JSON, XChainAttestations.cpp:711-749).

[FAKTA] Attestation preflight, shared template
(XChainBridge.cpp:1215-1239), exact order: public key
type invalid temMALFORMED; transaction not parseable as
an attestation temMALFORMED; signature verify fails
temXCHAIN_BAD_PROOF; validAmounts fails
temXCHAIN_BAD_PROOF; sending amount non-positive
temXCHAIN_BAD_PROOF; sending amount issue not the source
chain's issue (derived from wasLockingChainSend)
temXCHAIN_BAD_PROOF. Note toClaim rewrites sfAccount to
sfOtherChainSource before parsing (:1195-1210), so the
sending account attested to is the other-chain source
field, not the submitting account.

[FAKTA] Attestation preclaim (:1242-1269): no bridge
tecNO_ENTRY; signers-list errors propagate; then
checkAttestationPublicKey (:111-173): signer account not
in the door's signer list tecNO_PERMISSION; existing
account with master key disabled, or public key matching
neither master nor regular key, or nonexistent account
whose key does not derive the signer account,
tecXCHAIN_BAD_PUBLIC_KEY_ACCOUNT_PAIR. A nonexistent
signer account is acceptable when the key derives it.

[FAKTA] getSignersListAndQuorum (:775-811): door account
missing tecINTERNAL; no signers object on the door
tecXCHAIN_NO_SIGNERS_LIST; signer entries failing to
deserialise tecINTERNAL; otherwise account-to-weight map
and sfSignerQuorum. claimHelper (:191-244) first prunes
stored attestations whose key no longer passes
checkAttestationPublicKey against the current signer
list, then sums weights of matching attestations
(nonDstMismatch never counts; matchExceptDst counts
only under CheckDst::ignore, i.e. explicit Claim, not
attestation-triggered finalize) and returns reward
accounts at weight >= quorum, else
tecXCHAIN_CLAIM_NO_QUORUM. onNewAttestations
(:284-345) skips new attestations failing the key check,
replaces an existing attestation from the same signer
account in place, appends otherwise, then runs
claimHelper with CheckDst::check against the new
attestation's match fields.

[ANALISIS] Quorum is weight-based against the signer
list at evaluation time, not at signing time: rotating
the door's signer list retroactively prunes stored
attestations and can move a claim away from quorum, and
one signer account contributes at most one attestation
(replacement, not accumulation).

## A8. AddClaimAttestation and AddAccountCreateAttestation apply

[FAKTA] Both doApply paths share attestationDoApply
(:1273-1370): no bridge tecNO_ENTRY, door matching
neither spec door tecINTERNAL, signers-list errors
propagate, then dispatch by attestation kind. The
submitting account need not be the witness: anyone may
relay a signed attestation, and the two types are
createAcct (A1).

[FAKTA] Claim path applyClaimAttestations (:854-979),
gate order: claim-ID object missing
tecXCHAIN_NO_CLAIM_ID; no attestation from a listed
signer tecXCHAIN_PROOF_UNKNOWN_KEY; attested sending
account not equal to the claim object's other-chain
source tecXCHAIN_SENDING_ACCOUNT_MISMATCH; attestation
destination chain (from wasLockingChainSend) not this
chain tecXCHAIN_WRONG_CHAIN. Stored attestations are
updated and written back even without quorum. Finalize
runs only when quorum is reached and the attestation
names a destination; a finalize failure is returned only
when the attestation list did not change, or the failure
is tecINTERNAL / tefBAD_LEDGER — otherwise the
transaction succeeds with the updated attestation list
and the claim kept (:946-975).

[FAKTA] Create-account path
applyCreateAccountAttestations (:983-1191), gate order:
create count at or below the bridge claim count
tecXCHAIN_ACCOUNT_CREATE_PAST; create count at or above
claim count + 128 tecXCHAIN_ACCOUNT_CREATE_TOO_MANY;
wrong chain tecXCHAIN_WRONG_CHAIN; then, if the
create-account claim object does not exist yet, door
reserve for ownerCount + 1 or tecINSUFFICIENT_RESERVE,
before the unknown-key check tecXCHAIN_PROOF_UNKNOWN_KEY
(:1056-1097). Finalize runs only at quorum and only when
create count is exactly claim count + 1 (strict order);
the bridge claim count advances past the claim even when
the transfer fails, except tecINTERNAL,
tecUNFUNDED_PAYMENT and tef failures return early
(:1120-1155). Otherwise a new claim object is created
owned by the door (owner count +1, tecDIR_FULL on
directory failure) or the existing object's attestations
are updated. OnTransferFail is removeClaim here, unlike
the claim path.

[FAKTA] AccountCreateCommit preflight (:2138-2154):
amount non-positive or non-native temBAD_AMOUNT; reward
negative or non-native temBAD_AMOUNT. Preclaim
(:2156-2213), exact order: no bridge tecNO_ENTRY; reward
not equal to stored bridge reward
tecXCHAIN_REWARD_MISMATCH; no min-account-create amount
on the bridge tecXCHAIN_CREATE_ACCOUNT_DISABLED; amount
below the minimum tecXCHAIN_INSUFF_CREATE_AMOUNT; min
amount issue not amount issue
tecXCHAIN_BAD_TRANSFER_ISSUE; sender is the door
tecXCHAIN_SELF_COMMIT; amount issue not source-chain
issue tecXCHAIN_BAD_TRANSFER_ISSUE; destination-chain
issue non-XRP tecXCHAIN_CREATE_ACCOUNT_NONXRP_ISSUE.
doApply (:2215-2261) transfers amount + reward to the
door (canCreate=yes, fee-dip allowed) and increments
the bridge account-create count only on transfer
success.

## A9. Transfer and finalize mechanics

[FAKTA] transferHelper (:401-523): destination equal to
source is tesSUCCESS no-op; existing destination with
RequireDestTag and no tag tecDST_TAG_NEEDED; deposit
auth without preauthorization tecNO_PERMISSION unless
the claim-owner bypass applies; missing destination with
non-native amount or canCreate=no tecNO_DST. Native path:
source balance below amount + accountReserve(ownerCount)
tecUNFUNDED_PAYMENT, with the commit fee-dip adjustment
using pre-fee balance when the submitting account is the
source (:450-468); creating a destination below
accountReserve(0) tecNO_DST_INSUF_XRP; new account
sequence is the ledger sequence under
featureDeletableAccounts else 1. Non-native path runs
flow with default path, no partial payment, owner pays
transfer fee, no offer crossing; results that are not
tes/tec-claim/ter-retry map to tecXCHAIN_PAYMENT_FAILED
(:505-522).

[FAKTA] finalizeClaimHelper (:615-763): amount issue is
rewritten to the destination chain's issue; main transfer
door to destination with canCreate=yes; keepClaim returns
early on main-transfer failure, removeClaim continues to
rewards and claim removal. Reward pool split: equal
shares, downward rounding under fixXChainRewardRounding
else ambient Number rounding (:680-689); reward transfer
failures other than tecUNFUNDED_PAYMENT / tecINTERNAL are
tolerated per-account; distributed above pool is
tecINTERNAL. Inner sandbox applies only when main failed
(removeClaim path) or rewards succeeded, so a main
success with reward failure rolls the main transfer back
(:729-736). Claim object removal: owner-directory remove
failure tefBAD_LEDGER, erase, owner count -1
(:739-763). FinalizeClaimHelperResult::ter prefers
tef/tecINTERNAL codes over other tec codes (:537-584).

[ESTIMASI] With downward rounding, a pool of 10 split
among 3 reward accounts pays 3 each and leaves 1
undistributed in the pool source; the harness pins this
arithmetic, it is not a measured ledger outcome.

## A10. Negative-case summary

[FAKTA] Invalid doors: equal doors, non-door creator or
modifier, issuing door not root/issuer, locking door
issuing its own locked asset — all tem codes at
CreateBridge preflight (A3), non-door also at Modify
(A4). Duplicate bridge: tecDUPLICATE when either chain
keylet exists (A3). Bad attestation: temMALFORMED for
key/parse, temXCHAIN_BAD_PROOF for signature, amounts,
sign or issue (A7); unknown signer tecNO_PERMISSION at
preclaim and tecXCHAIN_PROOF_UNKNOWN_KEY at apply when
no listed signer remains; bad key pairing
tecXCHAIN_BAD_PUBLIC_KEY_ACCOUNT_PAIR. Claim without
claim ID: tecXCHAIN_NO_CLAIM_ID in Claim preclaim and
claim-attestation apply; wrong owner tecXCHAIN_BAD_CLAIM_ID.
Insufficient reserve: tecINSUFFICIENT_RESERVE at
CreateBridge, CreateClaimID and create-account
attestation object creation; tecUNFUNDED_PAYMENT when a
transfer would breach the source reserve. Amendment
blocked: temDISABLED from the generic feature gate
before any type check (A2). No signers list:
tecXCHAIN_NO_SIGNERS_LIST. Self-commit:
tecXCHAIN_SELF_COMMIT. Reward mismatch:
tecXCHAIN_REWARD_MISMATCH. Account-create disabled,
insufficient, past and too-many:
tecXCHAIN_CREATE_ACCOUNT_DISABLED,
tecXCHAIN_INSUFF_CREATE_AMOUNT,
tecXCHAIN_ACCOUNT_CREATE_PAST,
tecXCHAIN_ACCOUNT_CREATE_TOO_MANY (128 window).

## A11. Exact result codes

[FAKTA] TER.h: temMALFORMED -299 (:87), temBAD_AMOUNT
-298 (:89), temBAD_ISSUER -294 (:93), temINVALID_FLAG
-276 (:111), temDISABLED -273 (:114),
temXCHAIN_EQUAL_DOOR_ACCOUNTS -260,
temXCHAIN_BAD_PROOF -259, temXCHAIN_BRIDGE_BAD_ISSUES
-258, temXCHAIN_BRIDGE_NONDOOR_OWNER -257,
temXCHAIN_BRIDGE_BAD_MIN_ACCOUNT_CREATE_AMOUNT -256,
temXCHAIN_BRIDGE_BAD_REWARD_AMOUNT -255 (:131-136
sequential), tefBAD_LEDGER -195 (:170), terNO_ACCOUNT
-96 (:217), tesSUCCESS 0 (:244), tecUNFUNDED_PAYMENT
104 (:285), tecDIR_FULL 121 (:287), tecNO_DST 124,
tecNO_DST_INSUF_XRP 125 (:290-291), tecNO_ISSUER 133
(:299), tecNO_PERMISSION 139, tecNO_ENTRY 140,
tecINSUFFICIENT_RESERVE 141 (:305-307),
tecDST_TAG_NEEDED 143, tecINTERNAL 144 (:309-310),
tecDUPLICATE 149 (:315), tecXCHAIN_BAD_TRANSFER_ISSUE
170 through tecXCHAIN_CREATE_ACCOUNT_DISABLED 186
(:336-352 sequential). Harness case exact_result_codes
pins these.

## What this does not prove

- The harness is a synthetic model of the cited branches;
  it does not compile or execute postfiatd, does not
  verify real witness signatures, and does not prove the
  pinned tree builds or that two chains interoperate.
- Witness-server behaviour, signer-list management on the
  door account, and off-ledger attestation relay are
  cited only where the transactors depend on them.
- flow() internals for non-native transfers, reserve
  schedule values, and accountReserve arithmetic are
  documented from call sites, not modelled.
- Root-account derivation, legal-net amount bounds and
  public-key-type checks are treated as inputs.
- Line citations are for the pinned commit only; other
  commits may differ.
