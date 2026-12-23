# Claim index — XChain bridge

Pinned postfiatd `0085a1ff885d6a446369cf73a4430f75af22be55`.
Paths: transactors `src/xrpld/app/tx/detail/`, protocol
`include/xrpl/protocol/`, macros
`include/xrpl/protocol/detail/`, helpers as cited.
XChainBridge.cpp is the transactor file unless pathed.

| Claim | Citation; harness case | Status |
|---|---|---|
| Eight types 41-48, delegatable, featureXChainBridge, createAcct only attestations (A1) | transactions.macro:528-638; constants_and_types | documented-only |
| Consequences factories, 128 account-create window (A1) | XChainBridge.h:29,36,58,87,108-111,131,155,175,213 | documented-only |
| Bridge spec four fields, equality, chain selectors (A1) | STXChainBridge.h:35-38,148-168,195-234 | documented-only |
| Field types UINT8/UINT64/AMOUNT/ACCOUNT/ISSUE/XCHAIN_BRIDGE/OBJECT/ARRAY (A1) | sfields.macro:46,158-160,284-285,339-344,366-367,372,404-407,438-439 | documented-only |
| Bridge 0x0069 / ClaimID 0x0071 / CreateAccountClaimID 0x0074 shapes (A1) | ledger_entries.macro:228-240,277-288,333-342; constants_and_types | documented-only |
| Keylets bridge door+currency, claim IDs full spec+seq (A1) | Indexes.cpp:481-521; Indexes.h:292-300 | documented-only |
| Feature defaults XChainBridge / XChainRewardRounding DefaultNo (A1) | features.macro:75,84 | documented-only |
| Flag masks universal vs BridgeModify clear flag (A1,A2) | TxFlags.h:60-63,265-267; generic_feature_gate_and_flag_masks | verified |
| Generic preflight feature gate temDISABLED first, then preflight1/type/preflight2 (A2) | Transactor.h:410-434; Transactor.cpp:45-96,164-245; generic_feature_gate_and_flag_masks | verified |
| Generic preclaim seq/prior/sign/fee/permission before type preclaim (A2) | applySteps.cpp:172-234 | documented-only |
| CreateBridge happy XRP and IOU, zero reward allowed (A3) | XChainBridge.cpp:1373-1446; create_bridge_happy_xrp_and_iou_zero_reward | verified |
| Equal doors before non-door owner (A3) | XChainBridge.cpp:1381-1391; create_bridge_equal_doors_before_nondoor | verified |
| Mixed XRP/IOU issues bad issues (A3) | XChainBridge.cpp:1393-1399; create_bridge_mixed_xrp_iou_bad_issues | verified |
| Bad reward non-XRP or negative (A3) | XChainBridge.cpp:1401-1404; create_bridge_bad_reward_amount | verified |
| Bad min account create zero/IOU-bridge/non-XRP (A3) | XChainBridge.cpp:1406-1412; create_bridge_bad_min_account_create | verified |
| Issuing door root for XRP, issuer for IOU (A3) | XChainBridge.cpp:1414-1435; create_bridge_issuing_door_root_or_issuer | verified |
| Locking door is locking issuer rejected (A3) | XChainBridge.cpp:1437-1442; create_bridge_locking_door_is_issuer | verified |
| Duplicate bridge either chain keylet tecDUPLICATE (A3) | XChainBridge.cpp:1456-1467; create_bridge_preclaim_duplicate_either_chain | verified |
| Issuer missing tecNO_ISSUER, clawback tecNO_PERMISSION, XRP skips (A3) | XChainBridge.cpp:1470-1481; create_bridge_preclaim_issuer_and_clawback | verified |
| CreateBridge reserve and no account (A3) | XChainBridge.cpp:1483-1494; create_bridge_preclaim_reserve_and_no_account | verified |
| CreateBridge counters zero, owner count +1 (A3) | XChainBridge.cpp:1499-1543; create_bridge_doapply_counters_and_owner | verified |
| Modify happy set reward/min, clear flag (A4) | XChainBridge.cpp:1551-1593,1612-1650; modify_bridge_happy_set_and_clear | verified |
| Modify no-change and set+clear temMALFORMED before door check (A4) | XChainBridge.cpp:1560-1576; modify_bridge_malformed_before_nondoor | verified |
| Modify non-door, bad reward, bad min (A4) | XChainBridge.cpp:1572-1590; modify_bridge_nondoor_reward_min | verified |
| Modify preclaim own-chain keylet only tecNO_ENTRY (A4) | XChainBridge.cpp:1595-1610,840-850; modify_bridge_preclaim_own_chain_only | verified |
| Claim preflight amount sign and either-issue (A6) | XChainBridge.cpp:1652-1666; claim_preflight_amount_and_issue | verified |
| Claim preclaim no bridge then no destination (A6) | XChainBridge.cpp:1668-1750; claim_preclaim_bridge_then_dst | verified |
| Claim wrong-chain issue tecXCHAIN_BAD_TRANSFER_ISSUE (A6) | XChainBridge.cpp:1695-1715; claim_preclaim_wrong_chain_issue | verified |
| Claim no claim ID / bad owner (A6) | XChainBridge.cpp:1730-1746; claim_preclaim_no_claim_id_and_bad_owner | verified |
| Quorum weight, dst policy check vs ignore (A6,A7) | XChainBridge.cpp:191-244; claim_quorum_weight_and_dst_policy | verified |
| Commit preflight amount then issuer (A5) | XChainBridge.cpp:1881-1895; commit_preflight_amount_then_issuer | verified |
| Commit preclaim no bridge/self/wrong issue, consequences (A5) | XChainBridge.cpp:1869-1879,1897-1940; commit_preclaim_and_consequences | verified |
| Commit does not validate claim ID existence (A5) | XChainBridge.cpp:1897-1984 | documented-only |
| CreateClaimID preflight reward shape (A5) | XChainBridge.cpp:1986-1995; create_claim_id_preflight_reward | verified |
| CreateClaimID preclaim bridge/reward-mismatch/reserve order (A5) | XChainBridge.cpp:1997-2032; create_claim_id_preclaim_order | verified |
| Claim ID counter +1, wrap to zero tecINTERNAL (A5) | XChainBridge.cpp:2052-2060; create_claim_id_counter_increment_overflow | verified |
| Attestation preflight malformed/proof branch order (A7) | XChainBridge.cpp:1215-1239; attestation_preflight_branch_order | verified |
| Attestation preclaim bridge/signers/key order (A7) | XChainBridge.cpp:1242-1269; attestation_preclaim_bridge_signers_key | verified |
| Attestation public-key matrix incl nonexistent signer (A7) | XChainBridge.cpp:111-173; attestation_public_key_matrix | verified |
| Signed message binding and validAmounts (A7) | XChainAttestations.cpp:102-106,219-262,364-409 | documented-only |
| Claim attestation apply gate order (A8) | XChainBridge.cpp:854-979; claim_attestations_apply_gate_order | verified |
| Create-account attestation 128 window past/too-many/wrong-chain (A8) | XChainBridge.cpp:983-1045; create_account_attestations_window_128 | verified |
| Create-account reserve before unknown key (A8) | XChainBridge.cpp:1056-1097; create_account_attestations_reserve_before_key | verified |
| AccountCreateCommit preflight native amounts (A8) | XChainBridge.cpp:2138-2154; account_create_commit_preflight | verified |
| AccountCreateCommit preclaim branch order (A8) | XChainBridge.cpp:2156-2213; account_create_commit_preclaim_order | verified |
| Transfer helper dst-tag/deposit-auth/no-dst/reserve/create negatives (A9) | XChainBridge.cpp:401-523; transfer_helper_negative_cases | verified |
| Reward split downward rounding, claim removal owner -1 (A9) | XChainBridge.cpp:615-763; finalize_reward_split_and_claim_removal | verified |
| Attestation match / matchExceptDst / nonDstMismatch (A7) | XChainAttestations.cpp:545-555,641-651; attestation_match_semantics | verified |
| On-new attestation replace same signer, skip unknown, quorum (A7) | XChainBridge.cpp:284-345; on_new_attestations_replace_skip_quorum | verified |
| Signers list errors internal/no-list (A7) | XChainBridge.cpp:775-811; get_signers_list_and_quorum_errors | verified |
| Exact TER values (A11) | TER.h:87,89,93,111,114,131-136,170,217,244,285,287,290-291,299,305-307,309-310,315,336-352; exact_result_codes | verified |
