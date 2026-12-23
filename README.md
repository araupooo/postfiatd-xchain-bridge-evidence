# Postfiatd XChain bridge evidence pack

XChain bridge rules at a pinned commit: CreateBridge,
ModifyBridge, CreateClaimID, Commit, Claim,
AccountCreateCommit, AddClaimAttestation and
AddAccountCreateAttestation validation, witness
attestation and quorum rules, Bridge and claim-ID ledger
entries and keylets, feature gates, generic transactor
order, reserve and owner-count effects, exact result
codes and branch order, and negative cases including
invalid door accounts, duplicate bridge, bad attestation,
claim without claim ID, insufficient reserve and
amendment-blocked transactions.
Evidence: `evidence/2026-12-24-xchain/`
(REPORT.md, INDEX.md, harness/model.py,
scripts/verify-upstream-pin.sh, unedited logs,
MANIFEST.sha256, transcript archived in repo; the genuine
clean-clone check runs in CI at the final commit). CI:
harness, upstream pin, manifest, tamper detection, clean
clone; separate tamper-abort expected-failure workflow.
`ci-evidence.md` at the repository root archives the
verification evidence for this pack: harness result and
digest, manifest and tamper checks, and clean-clone
evidence.
