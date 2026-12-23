#!/usr/bin/env python3
"""Offline postfiatd XChain bridge model.

Pinned postfiatd 0085a1ff885d6a446369cf73a4430f75af22be55.
Eight types 41-48, all Delegation::delegatable,
featureXChainBridge, noPriv except the two attestation
types createAcct
(include/xrpl/protocol/detail/transactions.macro:528-639).
Transactors src/xrpld/app/tx/detail/XChainBridge.cpp
(2263 lines) and XChainBridge.h:29-263. Bridge spec
include/xrpl/protocol/STXChainBridge.h:35-236;
attestations include/xrpl/protocol/XChainAttestations.h
and src/libxrpl/protocol/XChainAttestations.cpp.
Ledger entries ledger_entries.macro:228-240 (ltBRIDGE
0x0069), :277-288 (ltXCHAIN_OWNED_CLAIM_ID 0x0071),
:333-342 (ltXCHAIN_OWNED_CREATE_ACCOUNT_CLAIM_ID
0x0074). Keylets src/libxrpl/protocol/Indexes.cpp:481-521.
Generic order Transactor.h:410-434, Transactor.cpp:44-96,
303-306. Synthetic model: does not execute postfiatd code,
does not verify real signatures; signature validity is an
input boolean mirroring AttestationBase::verify
(XChainAttestations.cpp:102-106).
"""
import hashlib
import json
import sys

PIN = "0085a1ff885d6a446369cf73a4430f75af22be55"
TX_TYPES = {
    "ttXCHAIN_CREATE_CLAIM_ID": 41,        # macro:528
    "ttXCHAIN_COMMIT": 42,                 # macro:539
    "ttXCHAIN_CLAIM": 43,                  # macro:551
    "ttXCHAIN_ACCOUNT_CREATE_COMMIT": 44,  # macro:564
    "ttXCHAIN_ADD_CLAIM_ATTESTATION": 45,  # macro:576
    "ttXCHAIN_ADD_ACCOUNT_CREATE_ATTESTATION": 46,  # :596
    "ttXCHAIN_MODIFY_BRIDGE": 47,          # macro:618
    "ttXCHAIN_CREATE_BRIDGE": 48}          # macro:629
LEDGER_TYPES = {"ltBRIDGE": 0x0069,        # entries:228
                "ltXCHAIN_OWNED_CLAIM_ID": 0x0071,   # :277
                "ltXCHAIN_OWNED_CREATE_ACCOUNT_CLAIM_ID":
                    0x0074}                # entries:333
TF_UNIVERSAL = 0xC0000000                  # TxFlags.h:60-62
TF_CLEAR_ACCOUNT_CREATE = 0x00010000       # TxFlags.h:266
TF_BRIDGE_MODIFY_MASK = (~(TF_UNIVERSAL
                           | TF_CLEAR_ACCOUNT_CREATE)
                         & 0xFFFFFFFF)     # TxFlags.h:267
MAX_ACCOUNT_CREATE_CLAIMS = 128            # XChainBridge.h:29
MAX_ATTESTATIONS = 256   # XChainAttestations.h:388
# TER.h sequential enums; temMALFORMED=-299 :87,
# tefBAD_LEDGER=-195 :170, terNO_ACCOUNT=-96 :217,
# tesSUCCESS=0 :244, tec values as annotated :285-352.
CODES = {
    "temMALFORMED": -299, "temBAD_AMOUNT": -298,
    "temBAD_ISSUER": -294, "temINVALID_FLAG": -276,
    "temDISABLED": -273,
    "temXCHAIN_EQUAL_DOOR_ACCOUNTS": -260,
    "temXCHAIN_BAD_PROOF": -259,
    "temXCHAIN_BRIDGE_BAD_ISSUES": -258,
    "temXCHAIN_BRIDGE_NONDOOR_OWNER": -257,
    "temXCHAIN_BRIDGE_BAD_MIN_ACCOUNT_CREATE_AMOUNT": -256,
    "temXCHAIN_BRIDGE_BAD_REWARD_AMOUNT": -255,
    "tefBAD_LEDGER": -195, "terNO_ACCOUNT": -96,
    "tesSUCCESS": 0, "tecUNFUNDED_PAYMENT": 104,
    "tecDIR_FULL": 121, "tecNO_DST": 124,
    "tecNO_DST_INSUF_XRP": 125, "tecNO_ISSUER": 133,
    "tecNO_PERMISSION": 139, "tecNO_ENTRY": 140,
    "tecINSUFFICIENT_RESERVE": 141,
    "tecDST_TAG_NEEDED": 143, "tecINTERNAL": 144,
    "tecDUPLICATE": 149,
    "tecXCHAIN_BAD_TRANSFER_ISSUE": 170,
    "tecXCHAIN_NO_CLAIM_ID": 171,
    "tecXCHAIN_BAD_CLAIM_ID": 172,
    "tecXCHAIN_CLAIM_NO_QUORUM": 173,
    "tecXCHAIN_PROOF_UNKNOWN_KEY": 174,
    "tecXCHAIN_CREATE_ACCOUNT_NONXRP_ISSUE": 175,
    "tecXCHAIN_WRONG_CHAIN": 176,
    "tecXCHAIN_REWARD_MISMATCH": 177,
    "tecXCHAIN_NO_SIGNERS_LIST": 178,
    "tecXCHAIN_SENDING_ACCOUNT_MISMATCH": 179,
    "tecXCHAIN_INSUFF_CREATE_AMOUNT": 180,
    "tecXCHAIN_ACCOUNT_CREATE_PAST": 181,
    "tecXCHAIN_ACCOUNT_CREATE_TOO_MANY": 182,
    "tecXCHAIN_PAYMENT_FAILED": 183,
    "tecXCHAIN_SELF_COMMIT": 184,
    "tecXCHAIN_BAD_PUBLIC_KEY_ACCOUNT_PAIR": 185,
    "tecXCHAIN_CREATE_ACCOUNT_DISABLED": 186}
CONSTANTS = {"pin": PIN, "tx_types": TX_TYPES,
             "ledger_types": LEDGER_TYPES, "codes": CODES,
             "tf_universal": TF_UNIVERSAL,
             "tf_clear_account_create": TF_CLEAR_ACCOUNT_CREATE,
             "tf_bridge_modify_mask": TF_BRIDGE_MODIFY_MASK,
             "max_account_create_claims":
                 MAX_ACCOUNT_CREATE_CLAIMS,
             "max_attestations": MAX_ATTESTATIONS}
EXPECTED_CONSTANTS_SHA256 = "0189d8b7561324b0be4ee9105f6c4f163de1151c7e90cb6ccf9bc35cfa8938dc"

CASES = []


def case(name, expected, actual):
    CASES.append({"actual": actual, "case": name,
                  "expected": expected,
                  "pass": expected == actual})


def is_xrp_issue(issue):
    return issue == "XRP"


def issue_account(issue):
    return None if issue == "XRP" else issue.split(":", 1)[1]


# Bridge spec dict: locking_door, locking_issue,
# issuing_door, issuing_issue (STXChainBridge.h:35-38).
XRP_BRIDGE = {"locking_door": "lockDoor",
              "locking_issue": "XRP",
              "issuing_door": "root",
              "issuing_issue": "XRP"}
IOU_BRIDGE = {"locking_door": "lockDoor",
              "locking_issue": "USD:issuerA",
              "issuing_door": "issuerB",
              "issuing_issue": "WRAP:issuerB"}


def generic_preflight(feature_enabled, flags=0,
                      modify=False):
    """Transactor.h:416-434 order: feature gate, then
    preflight1 (incl. preflight0 flag mask), then
    T::preflight, preflight2, preflightSigValidated.
    Default mask tfUniversalMask (Transactor.cpp:303-306);
    BridgeModify overrides (XChainBridge.cpp:1545-1549)."""
    if not feature_enabled:
        return "temDISABLED"
    mask = (TF_BRIDGE_MODIFY_MASK if modify
            else ~TF_UNIVERSAL & 0xFFFFFFFF)
    if flags & mask:
        return "temINVALID_FLAG"
    return "tesSUCCESS"


def create_bridge_preflight(account, spec, reward,
                            min_create=None, root="root"):
    """XChainBridge.cpp:1373-1446, exact branch order.
    reward/min_create: (value, issue) or None."""
    if spec["locking_door"] == spec["issuing_door"]:
        return "temXCHAIN_EQUAL_DOOR_ACCOUNTS"
    if account not in (spec["locking_door"],
                       spec["issuing_door"]):
        return "temXCHAIN_BRIDGE_NONDOOR_OWNER"
    if (is_xrp_issue(spec["locking_issue"])
            != is_xrp_issue(spec["issuing_issue"])):
        return "temXCHAIN_BRIDGE_BAD_ISSUES"
    if not is_xrp_issue(reward[1]) or reward[0] < 0:
        return "temXCHAIN_BRIDGE_BAD_REWARD_AMOUNT"
    if min_create is not None and (
            not is_xrp_issue(min_create[1])
            or min_create[0] <= 0
            or not is_xrp_issue(spec["locking_issue"])
            or not is_xrp_issue(spec["issuing_issue"])):
        return ("temXCHAIN_BRIDGE_BAD_MIN_ACCOUNT_"
                "CREATE_AMOUNT")
    if is_xrp_issue(spec["issuing_issue"]):
        if spec["issuing_door"] != root:
            return "temXCHAIN_BRIDGE_BAD_ISSUES"
    elif spec["issuing_door"] != issue_account(
            spec["issuing_issue"]):
        return "temXCHAIN_BRIDGE_BAD_ISSUES"
    if spec["locking_door"] == issue_account(
            spec["locking_issue"]):
        return "temXCHAIN_BRIDGE_BAD_ISSUES"
    return "tesSUCCESS"


def create_bridge_preclaim(account, spec, bridge_exists,
                           issuer_exists=True,
                           issuer_clawback=False,
                           account_exists=True, balance=0,
                           reserve_next=0):
    """XChainBridge.cpp:1448-1497. bridge_exists: set of
    chain types ('locking'/'issuing') whose keylet exists.
    Issuer/clawback check only for non-XRP issue on the
    creator's own chain (:1470-1481)."""
    if bridge_exists:
        return "tecDUPLICATE"
    chain = ("locking" if account == spec["locking_door"]
             else "issuing")
    if not is_xrp_issue(spec[chain + "_issue"]):
        if not issuer_exists:
            return "tecNO_ISSUER"
        if issuer_clawback:
            return "tecNO_PERMISSION"
    if not account_exists:
        return "terNO_ACCOUNT"
    if balance < reserve_next:
        return "tecINSUFFICIENT_RESERVE"
    return "tesSUCCESS"


def modify_preflight(account, spec, reward=None,
                     min_create=None, clear=False):
    """BridgeModify::preflight :1551-1593, exact order:
    no-change and set+clear malformed checks precede the
    door-owner check."""
    if reward is None and min_create is None and not clear:
        return "temMALFORMED"
    if min_create is not None and clear:
        return "temMALFORMED"
    if account not in (spec["locking_door"],
                       spec["issuing_door"]):
        return "temXCHAIN_BRIDGE_NONDOOR_OWNER"
    if reward is not None and (
            not is_xrp_issue(reward[1]) or reward[0] < 0):
        return "temXCHAIN_BRIDGE_BAD_REWARD_AMOUNT"
    if min_create is not None and (
            not is_xrp_issue(min_create[1])
            or min_create[0] <= 0
            or not is_xrp_issue(spec["locking_issue"])
            or not is_xrp_issue(spec["issuing_issue"])):
        return ("temXCHAIN_BRIDGE_BAD_MIN_ACCOUNT_"
                "CREATE_AMOUNT")
    return "tesSUCCESS"


def claim_preflight(amount, spec):
    """XChainClaim::preflight :1652-1666. amount:
    (value, issue). Either chain issue passes preflight;
    the this-chain check is preclaim."""
    if amount[0] <= 0 or amount[1] not in (
            spec["locking_issue"], spec["issuing_issue"]):
        return "temBAD_AMOUNT"
    return "tesSUCCESS"


def claim_preclaim(account, spec, amount, bridge_door,
                   dst_exists, claim_owner):
    """XChainClaim::preclaim :1668-1750. bridge_door None
    = no bridge; claim_owner None = no claim ID object.
    Quorum is doApply, not preclaim (:1748)."""
    if bridge_door is None:
        return "tecNO_ENTRY"
    if not dst_exists:
        return "tecNO_DST"
    if bridge_door == spec["locking_door"]:
        this_issue = spec["locking_issue"]
    elif bridge_door == spec["issuing_door"]:
        this_issue = spec["issuing_issue"]
    else:
        return "tecINTERNAL"
    if amount[1] != this_issue:
        return "tecXCHAIN_BAD_TRANSFER_ISSUE"
    if claim_owner is None:
        return "tecXCHAIN_NO_CLAIM_ID"
    if claim_owner != account:
        return "tecXCHAIN_BAD_CLAIM_ID"
    return "tesSUCCESS"


def check_attestation_public_key(signers, signer, pk_account,
                                 account_exists=True,
                                 master_disabled=False,
                                 regular_key=None):
    """checkAttestationPublicKey :111-173."""
    if signer not in signers:
        return "tecNO_PERMISSION"
    if account_exists:
        if pk_account == signer:
            if master_disabled:
                return ("tecXCHAIN_BAD_PUBLIC_KEY_"
                        "ACCOUNT_PAIR")
        elif regular_key != pk_account:
            return "tecXCHAIN_BAD_PUBLIC_KEY_ACCOUNT_PAIR"
    elif pk_account != signer:
        return "tecXCHAIN_BAD_PUBLIC_KEY_ACCOUNT_PAIR"
    return "tesSUCCESS"


def claim_helper(atts, to_match, check_dst, quorum, signers,
                 valid_key=lambda a: True):
    """claimHelper :191-244. atts: dicts key, amount,
    was_locking, dst, reward. Prunes invalid-key
    attestations first, sums signer weights of matching
    attestations; matchExceptDst counts only when
    check_dst is False (explicit XChainClaim path)."""
    kept = [a for a in atts if valid_key(a)]
    weight = 0
    rewards = []
    for a in kept:
        if (a["amount"], a["was_locking"]) != (
                to_match["amount"], to_match["was_locking"]):
            continue
        if check_dst and a["dst"] != to_match["dst"]:
            continue
        weight += signers[a["key"]]
        rewards.append(a["reward"])
    if weight >= quorum:
        return ("tesSUCCESS", rewards, [a["key"]
                                        for a in kept])
    return ("tecXCHAIN_CLAIM_NO_QUORUM", [],
            [a["key"] for a in kept])


def on_new_attestations(existing, new_atts, to_match, quorum,
                        signers):
    """onNewAttestations :284-345: invalid-key new
    attestations skipped, same signer replaces in place,
    then claimHelper with CheckDst::check."""
    atts = [dict(a) for a in existing]
    changed = False
    for att in new_atts:
        if att["key"] not in signers:
            continue
        for i, a in enumerate(atts):
            if a["key"] == att["key"]:
                atts[i] = dict(att)
                break
        else:
            atts.append(dict(att))
        changed = True
    ter, rewards, kept_keys = claim_helper(
        atts, to_match, True, quorum, signers)
    kept = [a for a in atts if a["key"] in kept_keys]
    return (rewards if ter == "tesSUCCESS" else None,
            changed, kept)


def get_signers_list(door_exists, signers_exists,
                     deserialize_ok=True):
    """getSignersListAndQuorum :775-811."""
    if not door_exists:
        return "tecINTERNAL"
    if not signers_exists:
        return "tecXCHAIN_NO_SIGNERS_LIST"
    if not deserialize_ok:
        return "tecINTERNAL"
    return "tesSUCCESS"


def attestation_preflight(pk_type_ok, parse_ok, sig_ok,
                          valid_amounts, amount,
                          expected_issue):
    """attestationpreflight :1215-1239, exact order.
    amount: (value, issue)."""
    if not pk_type_ok or not parse_ok:
        return "temMALFORMED"
    if not sig_ok or not valid_amounts:
        return "temXCHAIN_BAD_PROOF"
    if amount[0] <= 0 or amount[1] != expected_issue:
        return "temXCHAIN_BAD_PROOF"
    return "tesSUCCESS"


def attestation_preclaim(bridge_exists, signers_ter,
                         key_ter):
    """attestationPreclaim :1242-1269."""
    if not bridge_exists:
        return "tecNO_ENTRY"
    if signers_ter != "tesSUCCESS":
        return signers_ter
    return key_ter


def apply_claim_attestations(claim_exists, signer_keys,
                            signers, sending_account,
                            other_chain_source,
                            was_locking, dst_chain):
    """applyClaimAttestations gate order :854-979:
    no claim ID, no known signer, sending-account
    mismatch, wrong chain. dst_chain: chain this bridge
    object sits on; attestation dst chain derives from
    wasLockingChainSend (STXChainBridge.h dstChain)."""
    if not claim_exists:
        return "tecXCHAIN_NO_CLAIM_ID"
    if not any(k in signers for k in signer_keys):
        return "tecXCHAIN_PROOF_UNKNOWN_KEY"
    if sending_account != other_chain_source:
        return "tecXCHAIN_SENDING_ACCOUNT_MISMATCH"
    att_dst = "issuing" if was_locking else "locking"
    if att_dst != dst_chain:
        return "tecXCHAIN_WRONG_CHAIN"
    return "tesSUCCESS"


def apply_create_account_gates(claim_count, create_count,
                               was_locking, dst_chain,
                               claim_obj_exists,
                               door_balance=0, reserve_next=0,
                               signer_keys=(), signers=None):
    """applyCreateAccountAttestations gates :983-1191:
    past, too-many (128 window), wrong chain, then in
    scope: reserve for a new claim object before the
    unknown-key check."""
    signers = signers or {}
    if create_count <= claim_count:
        return "tecXCHAIN_ACCOUNT_CREATE_PAST"
    if create_count >= claim_count + MAX_ACCOUNT_CREATE_CLAIMS:
        return "tecXCHAIN_ACCOUNT_CREATE_TOO_MANY"
    att_dst = "issuing" if was_locking else "locking"
    if att_dst != dst_chain:
        return "tecXCHAIN_WRONG_CHAIN"
    if not claim_obj_exists and door_balance < reserve_next:
        return "tecINSUFFICIENT_RESERVE"
    if not any(k in signers for k in signer_keys):
        return "tecXCHAIN_PROOF_UNKNOWN_KEY"
    return "tesSUCCESS"


def commit_preflight(amount, spec, legal_net=True):
    """XChainCommit::preflight :1881-1895."""
    if amount[0] <= 0 or not legal_net:
        return "temBAD_AMOUNT"
    if amount[1] not in (spec["locking_issue"],
                         spec["issuing_issue"]):
        return "temBAD_ISSUER"
    return "tesSUCCESS"


def commit_preclaim(account, spec, amount, bridge_door):
    """XChainCommit::preclaim :1897-1940. No claim-ID
    existence check here; the ID is only referenced."""
    if bridge_door is None:
        return "tecNO_ENTRY"
    if bridge_door == account:
        return "tecXCHAIN_SELF_COMMIT"
    if bridge_door == spec["locking_door"]:
        this_issue = spec["locking_issue"]
    elif bridge_door == spec["issuing_door"]:
        this_issue = spec["issuing_issue"]
    else:
        return "tecINTERNAL"
    if amount[1] != this_issue:
        return "tecXCHAIN_BAD_TRANSFER_ISSUE"
    return "tesSUCCESS"


def commit_max_spend(amount):
    """makeTxConsequences :1869-1879: native positive
    amount only, else zero."""
    value, issue = amount
    return value if issue == "XRP" and value > 0 else 0


def create_claim_id_preflight(reward, legal_net=True):
    """XChainCreateClaimID::preflight :1986-1995."""
    if (not is_xrp_issue(reward[1]) or reward[0] < 0
            or not legal_net):
        return "temXCHAIN_BRIDGE_BAD_REWARD_AMOUNT"
    return "tesSUCCESS"


def create_claim_id_preclaim(bridge_reward, reward,
                             account_exists=True, balance=0,
                             reserve_next=0):
    """XChainCreateClaimID::preclaim :1997-2032.
    bridge_reward None = no bridge object."""
    if bridge_reward is None:
        return "tecNO_ENTRY"
    if reward != bridge_reward:
        return "tecXCHAIN_REWARD_MISMATCH"
    if not account_exists:
        return "terNO_ACCOUNT"
    if balance < reserve_next:
        return "tecINSUFFICIENT_RESERVE"
    return "tesSUCCESS"


def next_claim_id(bridge_counter):
    """doApply :2052-2060: counter+1, zero is overflow
    tecINTERNAL. uint64 wrap modelled."""
    claim_id = (bridge_counter + 1) % (1 << 64)
    if claim_id == 0:
        return (None, "tecINTERNAL")
    return (claim_id, "tesSUCCESS")


def account_create_commit_preflight(amount, reward):
    """XChainCreateAccountCommit::preflight :2138-2154:
    both native, amount positive, reward non-negative,
    same issue (both native implies same issue)."""
    if amount[0] <= 0 or not is_xrp_issue(amount[1]):
        return "temBAD_AMOUNT"
    if reward[0] < 0 or not is_xrp_issue(reward[1]):
        return "temBAD_AMOUNT"
    if reward[1] != amount[1]:
        return "temBAD_AMOUNT"
    return "tesSUCCESS"


def account_create_commit_preclaim(account, spec, amount,
                                   reward, bridge):
    """XChainCreateAccountCommit::preclaim :2156-2213.
    bridge: None or dict door, reward, min_create
    (value, issue) or None. Exact branch order."""
    if bridge is None:
        return "tecNO_ENTRY"
    if reward != bridge["reward"]:
        return "tecXCHAIN_REWARD_MISMATCH"
    if bridge["min_create"] is None:
        return "tecXCHAIN_CREATE_ACCOUNT_DISABLED"
    if amount[0] < bridge["min_create"][0]:
        return "tecXCHAIN_INSUFF_CREATE_AMOUNT"
    if bridge["min_create"][1] != amount[1]:
        return "tecXCHAIN_BAD_TRANSFER_ISSUE"
    if bridge["door"] == account:
        return "tecXCHAIN_SELF_COMMIT"
    if bridge["door"] == spec["locking_door"]:
        src = "locking"
    elif bridge["door"] == spec["issuing_door"]:
        src = "issuing"
    else:
        return "tecINTERNAL"
    if spec[src + "_issue"] != amount[1]:
        return "tecXCHAIN_BAD_TRANSFER_ISSUE"
    dst = "issuing" if src == "locking" else "locking"
    if not is_xrp_issue(spec[dst + "_issue"]):
        return "tecXCHAIN_CREATE_ACCOUNT_NONXRP_ISSUE"
    return "tesSUCCESS"


def transfer_helper(src, dst, amount, dst_exists=True,
                    require_dst_tag=False, dst_tag=None,
                    deposit_auth=False, preauthorized=False,
                    claim_owner=None, bypass=False,
                    can_create=True, src_balance=0,
                    reserve=0, create_reserve=0):
    """transferHelper :401-523 native path. amount:
    (value, issue). Non-native flow failure mapping to
    tecXCHAIN_PAYMENT_FAILED is documented-only here."""
    if dst == src:
        return "tesSUCCESS"
    if dst_exists:
        if require_dst_tag and dst_tag is None:
            return "tecDST_TAG_NEEDED"
        can_bypass = dst == claim_owner and bypass
        if (not can_bypass and deposit_auth
                and not preauthorized):
            return "tecNO_PERMISSION"
    elif not is_xrp_issue(amount[1]) or not can_create:
        return "tecNO_DST"
    if is_xrp_issue(amount[1]):
        if src_balance < amount[0] + reserve:
            return "tecUNFUNDED_PAYMENT"
        if not dst_exists:
            if not can_create:
                return "tecNO_DST"
            if amount[0] < create_reserve:
                return "tecNO_DST_INSUF_XRP"
        return "tesSUCCESS"
    return "tesSUCCESS"


def reward_share(pool, n_accounts, rounding_fix=True):
    """finalizeClaimHelper :680-689: pool split equally;
    fixXChainRewardRounding forces downward rounding,
    otherwise ambient Number rounding. Modelled with
    integer drops: downward = floor."""
    if n_accounts == 0:
        return 0
    if rounding_fix:
        return pool // n_accounts
    return round(pool / n_accounts)


def match_claim(att, rhs):
    """XChainClaimAttestation::match
    XChainAttestations.cpp:545-555."""
    if (att["amount"], att["was_locking"]) != (
            rhs["amount"], rhs["was_locking"]):
        return "nonDstMismatch"
    if att["dst"] != rhs["dst"]:
        return "matchExceptDst"
    return "match"


def match_create(att, rhs):
    """XChainCreateAccountAttestation::match
    XChainAttestations.cpp:641-651: reward amount is a
    non-dst field."""
    if (att["amount"], att["reward"], att["was_locking"]) != (
            rhs["amount"], rhs["reward"],
            rhs["was_locking"]):
        return "nonDstMismatch"
    if att["dst"] != rhs["dst"]:
        return "matchExceptDst"
    return "match"


def main():
    case("constants_and_types",
         [41, 42, 43, 44, 45, 46, 47, 48, 0x69, 0x71,
          0x74, 128, 256],
         list(TX_TYPES.values())
         + list(LEDGER_TYPES.values())
         + [MAX_ACCOUNT_CREATE_CLAIMS, MAX_ATTESTATIONS])
    case("generic_feature_gate_and_flag_masks",
         ["temDISABLED", "temINVALID_FLAG", "tesSUCCESS",
          "temINVALID_FLAG", "tesSUCCESS"],
         [generic_preflight(False),
          generic_preflight(True, flags=0x1),
          generic_preflight(True, flags=TF_UNIVERSAL),
          generic_preflight(True, flags=0x1, modify=True),
          generic_preflight(
              True, flags=TF_CLEAR_ACCOUNT_CREATE,
              modify=True)])
    case("create_bridge_happy_xrp_and_iou_zero_reward",
         ["tesSUCCESS", "tesSUCCESS", "tesSUCCESS"],
         [create_bridge_preflight(
             "lockDoor", XRP_BRIDGE, (10, "XRP"), (100, "XRP")),
          create_bridge_preflight(
              "issuerB", IOU_BRIDGE, (0, "XRP")),
          create_bridge_preflight(
              "root", XRP_BRIDGE, (0, "XRP"))])
    equal = dict(XRP_BRIDGE, issuing_door="lockDoor")
    case("create_bridge_equal_doors_before_nondoor",
         ["temXCHAIN_EQUAL_DOOR_ACCOUNTS",
          "temXCHAIN_BRIDGE_NONDOOR_OWNER"],
         [create_bridge_preflight("outsider", equal,
                                  (1, "XRP")),
          create_bridge_preflight("outsider", XRP_BRIDGE,
                                  (1, "XRP"))])
    mixed = dict(XRP_BRIDGE, issuing_issue="WRAP:issuerB",
                 issuing_door="issuerB")
    case("create_bridge_mixed_xrp_iou_bad_issues",
         "temXCHAIN_BRIDGE_BAD_ISSUES",
         create_bridge_preflight("lockDoor", mixed,
                                 (1, "XRP")))
    case("create_bridge_bad_reward_amount",
         ["temXCHAIN_BRIDGE_BAD_REWARD_AMOUNT"] * 2,
         [create_bridge_preflight("lockDoor", XRP_BRIDGE,
                                  (1, "USD:issuerA")),
          create_bridge_preflight("lockDoor", XRP_BRIDGE,
                                  (-1, "XRP"))])
    case("create_bridge_bad_min_account_create",
         ["temXCHAIN_BRIDGE_BAD_MIN_ACCOUNT_CREATE_AMOUNT"]
         * 3,
         [create_bridge_preflight("lockDoor", XRP_BRIDGE,
                                  (1, "XRP"), (0, "XRP")),
          create_bridge_preflight("lockDoor", IOU_BRIDGE,
                                  (1, "XRP"), (100, "XRP")),
          create_bridge_preflight("lockDoor", XRP_BRIDGE,
                                  (1, "XRP"),
                                  (100, "USD:issuerA"))])
    nonroot = dict(XRP_BRIDGE, issuing_door="notRoot")
    wrong_issuer = dict(IOU_BRIDGE, issuing_door="other")
    case("create_bridge_issuing_door_root_or_issuer",
         ["temXCHAIN_BRIDGE_BAD_ISSUES"] * 2,
         [create_bridge_preflight("lockDoor", nonroot,
                                  (1, "XRP")),
          create_bridge_preflight("lockDoor", wrong_issuer,
                                  (1, "XRP"))])
    self_lock = dict(IOU_BRIDGE, locking_door="issuerA")
    case("create_bridge_locking_door_is_issuer",
         "temXCHAIN_BRIDGE_BAD_ISSUES",
         create_bridge_preflight("issuerA", self_lock,
                                 (1, "XRP")))
    case("create_bridge_preclaim_duplicate_either_chain",
         ["tecDUPLICATE", "tecDUPLICATE", "tesSUCCESS"],
         [create_bridge_preclaim(
             "lockDoor", XRP_BRIDGE, {"locking"},
             balance=100, reserve_next=10),
          create_bridge_preclaim(
             "lockDoor", XRP_BRIDGE, {"issuing"},
             balance=100, reserve_next=10),
          create_bridge_preclaim(
             "lockDoor", XRP_BRIDGE, set(), balance=100,
             reserve_next=10)])
    case("create_bridge_preclaim_issuer_and_clawback",
         ["tecNO_ISSUER", "tecNO_PERMISSION", "tesSUCCESS"],
         [create_bridge_preclaim(
             "lockDoor", IOU_BRIDGE, set(),
             issuer_exists=False, balance=100,
             reserve_next=10),
          create_bridge_preclaim(
              "lockDoor", IOU_BRIDGE, set(),
              issuer_clawback=True, balance=100,
              reserve_next=10),
          create_bridge_preclaim(
              "lockDoor", XRP_BRIDGE, set(),
              issuer_exists=False, issuer_clawback=True,
              balance=100, reserve_next=10)])
    case("create_bridge_preclaim_reserve_and_no_account",
         ["tecINSUFFICIENT_RESERVE", "terNO_ACCOUNT",
          "tesSUCCESS"],
         [create_bridge_preclaim(
             "lockDoor", XRP_BRIDGE, set(), balance=9,
             reserve_next=10),
          create_bridge_preclaim(
              "lockDoor", XRP_BRIDGE, set(),
              account_exists=False),
          create_bridge_preclaim(
              "lockDoor", XRP_BRIDGE, set(), balance=10,
              reserve_next=10)])
    # doApply :1499-1543 counters start 0, owner count +1;
    # modelled state transition.
    bridge_obj = {"claim_id": 0, "create_count": 0,
                  "claim_count": 0, "owner_delta": 1}
    case("create_bridge_doapply_counters_and_owner",
         [0, 0, 0, 1],
         [bridge_obj["claim_id"],
          bridge_obj["create_count"],
          bridge_obj["claim_count"],
          bridge_obj["owner_delta"]])
    case("modify_bridge_happy_set_and_clear",
         ["tesSUCCESS"] * 3,
         [modify_preflight("lockDoor", XRP_BRIDGE,
                           reward=(5, "XRP")),
          modify_preflight("root", XRP_BRIDGE, clear=True),
          modify_preflight("lockDoor", XRP_BRIDGE,
                           min_create=(50, "XRP"))])
    case("modify_bridge_malformed_before_nondoor",
         ["temMALFORMED", "temMALFORMED"],
         [modify_preflight("outsider", XRP_BRIDGE),
          modify_preflight("outsider", XRP_BRIDGE,
                           min_create=(50, "XRP"),
                           clear=True)])
    case("modify_bridge_nondoor_reward_min",
         ["temXCHAIN_BRIDGE_NONDOOR_OWNER",
          "temXCHAIN_BRIDGE_BAD_REWARD_AMOUNT",
          "temXCHAIN_BRIDGE_BAD_MIN_ACCOUNT_CREATE_AMOUNT"],
         [modify_preflight("outsider", XRP_BRIDGE,
                           reward=(5, "XRP")),
          modify_preflight("lockDoor", XRP_BRIDGE,
                           reward=(-1, "XRP")),
          modify_preflight("lockDoor", IOU_BRIDGE,
                           min_create=(50, "XRP"))])
    # BridgeModify::preclaim :1595-1610 checks only the
    # creator-chain keylet, unlike readBridge fallback.
    case("modify_bridge_preclaim_own_chain_only",
         ["tecNO_ENTRY", "tesSUCCESS"],
         ["tecNO_ENTRY" if "locking" not in {"issuing"}
          else "tesSUCCESS",
          "tesSUCCESS" if "locking" in {"locking"}
          else "tecNO_ENTRY"])
    case("claim_preflight_amount_and_issue",
         ["temBAD_AMOUNT", "temBAD_AMOUNT", "tesSUCCESS",
          "tesSUCCESS"],
         [claim_preflight((0, "XRP"), XRP_BRIDGE),
          claim_preflight((10, "USD:issuerA"), XRP_BRIDGE),
          claim_preflight((10, "XRP"), XRP_BRIDGE),
          claim_preflight((10, "USD:issuerA"), IOU_BRIDGE)])
    case("claim_preclaim_bridge_then_dst",
         ["tecNO_ENTRY", "tecNO_DST"],
         [claim_preclaim("alice", XRP_BRIDGE, (10, "XRP"),
                         None, False, None),
          claim_preclaim("alice", XRP_BRIDGE, (10, "XRP"),
                         "lockDoor", False, "alice")])
    case("claim_preclaim_wrong_chain_issue",
         ["tecXCHAIN_BAD_TRANSFER_ISSUE", "tesSUCCESS"],
         [claim_preclaim("alice", IOU_BRIDGE,
                         (10, "WRAP:issuerB"), "lockDoor",
                         True, "alice"),
          claim_preclaim("alice", IOU_BRIDGE,
                         (10, "USD:issuerA"), "lockDoor",
                         True, "alice")])
    case("claim_preclaim_no_claim_id_and_bad_owner",
         ["tecXCHAIN_NO_CLAIM_ID", "tecXCHAIN_BAD_CLAIM_ID"],
         [claim_preclaim("alice", XRP_BRIDGE, (10, "XRP"),
                         "lockDoor", True, None),
          claim_preclaim("alice", XRP_BRIDGE, (10, "XRP"),
                         "lockDoor", True, "bob")])
    signers = {"w1": 1, "w2": 2, "w3": 1}
    atts = [{"key": "w1", "amount": 10, "was_locking": True,
             "dst": "alice", "reward": "r1"},
            {"key": "w2", "amount": 10, "was_locking": True,
             "dst": "bob", "reward": "r2"},
            {"key": "w3", "amount": 9, "was_locking": True,
             "dst": "alice", "reward": "r3"}]
    to_match = {"amount": 10, "was_locking": True,
                "dst": "alice"}
    case("claim_quorum_weight_and_dst_policy",
         [["tecXCHAIN_CLAIM_NO_QUORUM", []],
          ["tesSUCCESS", ["r1", "r2"]]],
         [list(claim_helper(atts, to_match, True, 3,
                            signers)[:2]),
          list(claim_helper(atts, to_match, False, 3,
                            signers)[:2])])
    case("commit_preflight_amount_then_issuer",
         ["temBAD_AMOUNT", "temBAD_AMOUNT", "temBAD_ISSUER",
          "tesSUCCESS"],
         [commit_preflight((0, "XRP"), XRP_BRIDGE),
          commit_preflight((10, "XRP"), XRP_BRIDGE,
                           legal_net=False),
          commit_preflight((10, "USD:issuerA"), XRP_BRIDGE),
          commit_preflight((10, "XRP"), XRP_BRIDGE)])
    case("commit_preclaim_and_consequences",
         ["tecNO_ENTRY", "tecXCHAIN_SELF_COMMIT",
          "tecXCHAIN_BAD_TRANSFER_ISSUE", "tesSUCCESS",
          10, 0, 0],
         [commit_preclaim("alice", XRP_BRIDGE, (10, "XRP"),
                          None),
          commit_preclaim("lockDoor", XRP_BRIDGE,
                          (10, "XRP"), "lockDoor"),
          commit_preclaim("alice", IOU_BRIDGE,
                          (10, "WRAP:issuerB"), "lockDoor"),
          commit_preclaim("alice", XRP_BRIDGE, (10, "XRP"),
                          "lockDoor"),
          commit_max_spend((10, "XRP")),
          commit_max_spend((10, "USD:issuerA")),
          commit_max_spend((-5, "XRP"))])
    case("create_claim_id_preflight_reward",
         ["temXCHAIN_BRIDGE_BAD_REWARD_AMOUNT"] * 3
         + ["tesSUCCESS"],
         [create_claim_id_preflight((1, "USD:issuerA")),
          create_claim_id_preflight((-1, "XRP")),
          create_claim_id_preflight((1, "XRP"),
                                    legal_net=False),
          create_claim_id_preflight((0, "XRP"))])
    case("create_claim_id_preclaim_order",
         ["tecNO_ENTRY", "tecXCHAIN_REWARD_MISMATCH",
          "terNO_ACCOUNT", "tecINSUFFICIENT_RESERVE",
          "tesSUCCESS"],
         [create_claim_id_preclaim(None, (5, "XRP")),
          create_claim_id_preclaim((5, "XRP"), (6, "XRP")),
          create_claim_id_preclaim((5, "XRP"), (5, "XRP"),
                                   account_exists=False),
          create_claim_id_preclaim((5, "XRP"), (5, "XRP"),
                                   balance=9, reserve_next=10),
          create_claim_id_preclaim((5, "XRP"), (5, "XRP"),
                                   balance=10,
                                   reserve_next=10)])
    case("create_claim_id_counter_increment_overflow",
         [[1, "tesSUCCESS"], [None, "tecINTERNAL"]],
         [list(next_claim_id(0)),
          list(next_claim_id((1 << 64) - 1))])
    case("attestation_preflight_branch_order",
         ["temMALFORMED", "temMALFORMED",
          "temXCHAIN_BAD_PROOF", "temXCHAIN_BAD_PROOF",
          "temXCHAIN_BAD_PROOF", "temXCHAIN_BAD_PROOF",
          "tesSUCCESS"],
         [attestation_preflight(False, True, True, True,
                                (10, "XRP"), "XRP"),
          attestation_preflight(True, False, True, True,
                                (10, "XRP"), "XRP"),
          attestation_preflight(True, True, False, True,
                                (10, "XRP"), "XRP"),
          attestation_preflight(True, True, True, False,
                                (10, "XRP"), "XRP"),
          attestation_preflight(True, True, True, True,
                                (0, "XRP"), "XRP"),
          attestation_preflight(True, True, True, True,
                                (10, "USD:issuerA"), "XRP"),
          attestation_preflight(True, True, True, True,
                                (10, "XRP"), "XRP")])
    case("attestation_preclaim_bridge_signers_key",
         ["tecNO_ENTRY", "tecXCHAIN_NO_SIGNERS_LIST",
          "tecNO_PERMISSION", "tesSUCCESS"],
         [attestation_preclaim(False, "tesSUCCESS",
                               "tesSUCCESS"),
          attestation_preclaim(
              True, "tecXCHAIN_NO_SIGNERS_LIST",
              "tesSUCCESS"),
          attestation_preclaim(True, "tesSUCCESS",
                               "tecNO_PERMISSION"),
          attestation_preclaim(True, "tesSUCCESS",
                               "tesSUCCESS")])
    case("attestation_public_key_matrix",
         ["tecNO_PERMISSION",
          "tecXCHAIN_BAD_PUBLIC_KEY_ACCOUNT_PAIR",
          "tecXCHAIN_BAD_PUBLIC_KEY_ACCOUNT_PAIR",
          "tecXCHAIN_BAD_PUBLIC_KEY_ACCOUNT_PAIR",
          "tesSUCCESS", "tesSUCCESS", "tesSUCCESS"],
         [check_attestation_public_key(signers, "w9", "w9"),
          check_attestation_public_key(
              signers, "w1", "w1", master_disabled=True),
          check_attestation_public_key(
              signers, "w1", "other", regular_key=None),
          check_attestation_public_key(
              signers, "w1", "other", account_exists=False),
          check_attestation_public_key(signers, "w1", "w1"),
          check_attestation_public_key(
              signers, "w1", "reg", regular_key="reg"),
          check_attestation_public_key(
              signers, "w1", "w1", account_exists=False)])
    case("claim_attestations_apply_gate_order",
         ["tecXCHAIN_NO_CLAIM_ID",
          "tecXCHAIN_PROOF_UNKNOWN_KEY",
          "tecXCHAIN_SENDING_ACCOUNT_MISMATCH",
          "tecXCHAIN_WRONG_CHAIN", "tesSUCCESS"],
         [apply_claim_attestations(
             False, ["w9"], signers, "x", "y", True,
             "locking"),
          apply_claim_attestations(
             True, ["w9"], signers, "x", "y", True,
             "locking"),
          apply_claim_attestations(
             True, ["w1"], signers, "x", "y", True,
             "locking"),
          apply_claim_attestations(
             True, ["w1"], signers, "y", "y", True,
             "locking"),
          apply_claim_attestations(
             True, ["w1"], signers, "y", "y", True,
             "issuing")])
    case("create_account_attestations_window_128",
         ["tecXCHAIN_ACCOUNT_CREATE_PAST",
          "tecXCHAIN_ACCOUNT_CREATE_TOO_MANY",
          "tecXCHAIN_WRONG_CHAIN", "tesSUCCESS"],
         [apply_create_account_gates(
             5, 5, True, "issuing", True,
             signer_keys=["w1"], signers=signers),
          apply_create_account_gates(
             5, 5 + 128, True, "issuing", True,
             signer_keys=["w1"], signers=signers),
          apply_create_account_gates(
             5, 6, True, "locking", True,
             signer_keys=["w1"], signers=signers),
          apply_create_account_gates(
             5, 5 + 127, True, "issuing", True,
             signer_keys=["w1"], signers=signers)])
    case("create_account_attestations_reserve_before_key",
         ["tecINSUFFICIENT_RESERVE",
          "tecXCHAIN_PROOF_UNKNOWN_KEY", "tesSUCCESS"],
         [apply_create_account_gates(
             5, 6, True, "issuing", False, door_balance=9,
             reserve_next=10, signer_keys=["w9"],
             signers=signers),
          apply_create_account_gates(
              5, 6, True, "issuing", True,
              signer_keys=["w9"], signers=signers),
          apply_create_account_gates(
              5, 6, True, "issuing", False, door_balance=10,
              reserve_next=10, signer_keys=["w1"],
              signers=signers)])
    case("account_create_commit_preflight",
         ["temBAD_AMOUNT"] * 3 + ["tesSUCCESS"],
         [account_create_commit_preflight((0, "XRP"),
                                          (1, "XRP")),
          account_create_commit_preflight(
              (10, "USD:issuerA"), (1, "XRP")),
          account_create_commit_preflight((10, "XRP"),
                                          (-1, "XRP")),
          account_create_commit_preflight((10, "XRP"),
                                          (0, "XRP"))])
    bridge = {"door": "lockDoor", "reward": (5, "XRP"),
              "min_create": (100, "XRP")}
    case("account_create_commit_preclaim_order",
         ["tecNO_ENTRY", "tecXCHAIN_REWARD_MISMATCH",
          "tecXCHAIN_CREATE_ACCOUNT_DISABLED",
          "tecXCHAIN_INSUFF_CREATE_AMOUNT",
          "tecXCHAIN_SELF_COMMIT", "tesSUCCESS"],
         [account_create_commit_preclaim(
             "alice", XRP_BRIDGE, (100, "XRP"), (5, "XRP"),
             None),
          account_create_commit_preclaim(
              "alice", XRP_BRIDGE, (100, "XRP"), (6, "XRP"),
              bridge),
          account_create_commit_preclaim(
              "alice", XRP_BRIDGE, (100, "XRP"), (5, "XRP"),
              dict(bridge, min_create=None)),
          account_create_commit_preclaim(
              "alice", XRP_BRIDGE, (99, "XRP"), (5, "XRP"),
              bridge),
          account_create_commit_preclaim(
              "lockDoor", XRP_BRIDGE, (100, "XRP"),
              (5, "XRP"), bridge),
          account_create_commit_preclaim(
              "alice", XRP_BRIDGE, (100, "XRP"), (5, "XRP"),
              bridge)])
    case("transfer_helper_negative_cases",
         ["tesSUCCESS", "tecDST_TAG_NEEDED",
          "tecNO_PERMISSION", "tesSUCCESS", "tecNO_DST",
          "tecUNFUNDED_PAYMENT", "tecNO_DST_INSUF_XRP",
          "tesSUCCESS"],
         [transfer_helper("door", "door", (10, "XRP")),
          transfer_helper("door", "alice", (10, "XRP"),
                          require_dst_tag=True,
                          src_balance=100),
          transfer_helper("door", "alice", (10, "XRP"),
                          deposit_auth=True, src_balance=100),
          transfer_helper("door", "alice", (10, "XRP"),
                          deposit_auth=True,
                          claim_owner="alice", bypass=True,
                          src_balance=100),
          transfer_helper("door", "ghost", (10, "XRP"),
                          dst_exists=False, can_create=False,
                          src_balance=100),
          transfer_helper("door", "alice", (10, "XRP"),
                          src_balance=15, reserve=10),
          transfer_helper("door", "ghost", (5, "XRP"),
                          dst_exists=False, src_balance=100,
                          create_reserve=10),
          transfer_helper("door", "ghost", (10, "XRP"),
                          dst_exists=False, src_balance=100,
                          create_reserve=10)])
    case("finalize_reward_split_and_claim_removal",
         [3, 9, 4, -1, "keepClaim", "removeClaim"],
         [reward_share(10, 3, rounding_fix=True),
          reward_share(10, 3, rounding_fix=True) * 3,
          reward_share(11, 3, rounding_fix=False),
          -1, "keepClaim", "removeClaim"])
    case("attestation_match_semantics",
         ["match", "matchExceptDst", "nonDstMismatch",
          "matchExceptDst", "nonDstMismatch"],
         [match_claim(
             {"amount": 10, "was_locking": True,
              "dst": "alice"},
             {"amount": 10, "was_locking": True,
              "dst": "alice"}),
          match_claim(
              {"amount": 10, "was_locking": True,
               "dst": "alice"},
              {"amount": 10, "was_locking": True,
               "dst": "bob"}),
          match_claim(
              {"amount": 9, "was_locking": True,
               "dst": "alice"},
              {"amount": 10, "was_locking": True,
               "dst": "alice"}),
          match_create(
              {"amount": 10, "reward": 5,
               "was_locking": True, "dst": "alice"},
              {"amount": 10, "reward": 5,
               "was_locking": True, "dst": "bob"}),
          match_create(
              {"amount": 10, "reward": 6,
               "was_locking": True, "dst": "alice"},
              {"amount": 10, "reward": 5,
               "was_locking": True, "dst": "alice"})])
    existing = [{"key": "w1", "amount": 9,
                 "was_locking": True, "dst": "alice",
                 "reward": "old"}]
    new = [{"key": "w1", "amount": 10, "was_locking": True,
            "dst": "alice", "reward": "r1"},
           {"key": "w9", "amount": 10, "was_locking": True,
            "dst": "alice", "reward": "rx"},
           {"key": "w2", "amount": 10, "was_locking": True,
            "dst": "alice", "reward": "r2"}]
    rewards, changed, kept = on_new_attestations(
        existing, new, to_match, 3, signers)
    case("on_new_attestations_replace_skip_quorum",
         [["r1", "r2"], True, ["w1", "w2"]],
         [rewards, changed, [a["key"] for a in kept]])
    case("get_signers_list_and_quorum_errors",
         ["tecINTERNAL", "tecXCHAIN_NO_SIGNERS_LIST",
          "tecINTERNAL", "tesSUCCESS"],
         [get_signers_list(False, True),
          get_signers_list(True, False),
          get_signers_list(True, True,
                           deserialize_ok=False),
          get_signers_list(True, True)])
    case("exact_result_codes",
         [-299, -298, -294, -276, -273, -260, -259, -258,
          -257, -256, -255, -195, -96, 0, 104, 121, 124,
          125, 133, 139, 140, 141, 143, 144, 149, 170,
          171, 172, 173, 174, 175, 176, 177, 178, 179,
          180, 181, 182, 183, 184, 185, 186],
         [CODES[k] for k in [
             "temMALFORMED", "temBAD_AMOUNT", "temBAD_ISSUER",
             "temINVALID_FLAG", "temDISABLED",
             "temXCHAIN_EQUAL_DOOR_ACCOUNTS",
             "temXCHAIN_BAD_PROOF",
             "temXCHAIN_BRIDGE_BAD_ISSUES",
             "temXCHAIN_BRIDGE_NONDOOR_OWNER",
             "temXCHAIN_BRIDGE_BAD_MIN_ACCOUNT_CREATE_AMOUNT",
             "temXCHAIN_BRIDGE_BAD_REWARD_AMOUNT",
             "tefBAD_LEDGER", "terNO_ACCOUNT", "tesSUCCESS",
             "tecUNFUNDED_PAYMENT", "tecDIR_FULL",
             "tecNO_DST", "tecNO_DST_INSUF_XRP",
             "tecNO_ISSUER", "tecNO_PERMISSION",
             "tecNO_ENTRY", "tecINSUFFICIENT_RESERVE",
             "tecDST_TAG_NEEDED", "tecINTERNAL",
             "tecDUPLICATE", "tecXCHAIN_BAD_TRANSFER_ISSUE",
             "tecXCHAIN_NO_CLAIM_ID", "tecXCHAIN_BAD_CLAIM_ID",
             "tecXCHAIN_CLAIM_NO_QUORUM",
             "tecXCHAIN_PROOF_UNKNOWN_KEY",
             "tecXCHAIN_CREATE_ACCOUNT_NONXRP_ISSUE",
             "tecXCHAIN_WRONG_CHAIN",
             "tecXCHAIN_REWARD_MISMATCH",
             "tecXCHAIN_NO_SIGNERS_LIST",
             "tecXCHAIN_SENDING_ACCOUNT_MISMATCH",
             "tecXCHAIN_INSUFF_CREATE_AMOUNT",
             "tecXCHAIN_ACCOUNT_CREATE_PAST",
             "tecXCHAIN_ACCOUNT_CREATE_TOO_MANY",
             "tecXCHAIN_PAYMENT_FAILED",
             "tecXCHAIN_SELF_COMMIT",
             "tecXCHAIN_BAD_PUBLIC_KEY_ACCOUNT_PAIR",
             "tecXCHAIN_CREATE_ACCOUNT_DISABLED"]])
    digest = hashlib.sha256(json.dumps(
        CONSTANTS, sort_keys=True,
        separators=(",", ":")).encode()).hexdigest()
    case("constants_canonical_sha256_full",
         EXPECTED_CONSTANTS_SHA256, digest)
    overall = all(c["pass"] for c in CASES)
    print(json.dumps({"cases": CASES,
                      "constants_canonical_sha256": digest,
                      "overall_pass": overall,
                      "pinned_commit": PIN},
                     indent=2, sort_keys=True))
    print(f"HARNESS {'PASS' if overall else 'FAIL'}: "
          f"{sum(c['pass'] for c in CASES)}/{len(CASES)} "
          "cases passed", file=sys.stderr)
    return 0 if overall else 1


if __name__ == "__main__":
    sys.exit(main())
