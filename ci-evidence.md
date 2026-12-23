# CI Evidence Archive
Evidence `evidence/2026-12-24-xchain/` pinned postfiatorg/postfiatd `0085a1ff885d6a446369cf73a4430f75af22be55`. Local verification archive: harness, manifest, tamper detection and clean-clone checks recorded below; the hosted workflows in `.github/workflows/` run the same checks plus the upstream pin fetch on push.
Harness 42/42 digest `0189d8b7561324b0be4ee9105f6c4f163de1151c7e90cb6ccf9bc35cfa8938dc`.
Clean clone at `e4328c5ff1ca76e33f573255a422cd6c92ed2ff7`: harness exit 0, 42/42 passed (transcript archived in evidence directory).
Manifest: sha256sum -c MANIFEST.sha256 passes on the archived tree; one-byte tamper of REPORT.md in a copy fails verification with REPORT.md FAILED and nonzero exit, as exercised by the tamper-abort workflow definition.
