#!/usr/bin/env bash
# Fetch postfiatd at the pinned commit, verify HEAD, and grep anchor
# symbols as spot checks. The greps below are anchors only: they do
# not verify every line cited in REPORT.md.
set -euo pipefail
PIN=0085a1ff885d6a446369cf73a4430f75af22be55
WORK="$(mktemp -d)"
echo "+ git init $WORK && cd $WORK"
git init -q "$WORK" && cd "$WORK"
echo "+ git remote add origin https://github.com/postfiatorg/postfiatd.git"
git remote add origin https://github.com/postfiatorg/postfiatd.git
echo "+ git fetch --depth 1 origin $PIN"
git fetch -q --depth 1 origin "$PIN"
echo "+ git checkout FETCH_HEAD"
git checkout -q FETCH_HEAD
echo "+ git rev-parse HEAD"
HEAD_SHA="$(git rev-parse HEAD)"
echo "$HEAD_SHA"
test "$HEAD_SHA" = "$PIN"
echo "PIN VERIFIED: HEAD == $PIN"
echo "+ grep -n ttXCHAIN_CREATE_BRIDGE include/xrpl/protocol/detail/transactions.macro"
grep -n "ttXCHAIN_CREATE_BRIDGE" include/xrpl/protocol/detail/transactions.macro
echo "+ grep -n ttXCHAIN_ADD_CLAIM_ATTESTATION include/xrpl/protocol/detail/transactions.macro"
grep -n "ttXCHAIN_ADD_CLAIM_ATTESTATION" include/xrpl/protocol/detail/transactions.macro
echo "+ grep -n ltBRIDGE include/xrpl/protocol/detail/ledger_entries.macro"
grep -n "ltBRIDGE" include/xrpl/protocol/detail/ledger_entries.macro
echo "+ grep -n ltXCHAIN_OWNED_CLAIM_ID include/xrpl/protocol/detail/ledger_entries.macro"
grep -n "ltXCHAIN_OWNED_CLAIM_ID" include/xrpl/protocol/detail/ledger_entries.macro
echo "+ grep -n XChainBridge include/xrpl/protocol/detail/features.macro"
grep -n "XChainBridge" include/xrpl/protocol/detail/features.macro
echo "+ grep -n XChainCreateBridge::preflight src/xrpld/app/tx/detail/XChainBridge.cpp"
grep -n "XChainCreateBridge::preflight" src/xrpld/app/tx/detail/XChainBridge.cpp
echo "+ grep -n XChainClaim::preclaim src/xrpld/app/tx/detail/XChainBridge.cpp"
grep -n "XChainClaim::preclaim" src/xrpld/app/tx/detail/XChainBridge.cpp
echo "+ grep -n attestationpreflight src/xrpld/app/tx/detail/XChainBridge.cpp"
grep -n "attestationpreflight" src/xrpld/app/tx/detail/XChainBridge.cpp
echo "+ grep -n tecXCHAIN_NO_CLAIM_ID include/xrpl/protocol/TER.h"
grep -n "tecXCHAIN_NO_CLAIM_ID" include/xrpl/protocol/TER.h
echo "+ grep -n xChainClaimID src/libxrpl/protocol/Indexes.cpp"
grep -n "xChainClaimID" src/libxrpl/protocol/Indexes.cpp
echo "UPSTREAM PIN CHECK PASS"
