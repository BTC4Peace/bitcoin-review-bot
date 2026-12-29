#!/usr/bin/env bash
set -euo pipefail

echo "==> Checking bitcoin-review-bot core binaries..."
python3 --version
git --version
openssl version
/usr/local/bin/agy --version
BOT_VERSION_OUT="$(bitcoin-review-bot --version)"
echo "${BOT_VERSION_OUT}"
printf '%s\n' "${BOT_VERSION_OUT}" | grep -Eq '^bitcoin-review-bot [0-9]+\.[0-9]+\.[0-9]+ \(.*src=[0-9a-f]{12}.*built=[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\)$'
bitcoin-review-bot --help >/dev/null
bash -n /usr/local/bin/entrypoint.sh

echo "==> Checking Python package imports..."
python3 - <<'PY'
import bitcoin_review_bot
import bitcoin_review_bot.audit_worker
import bitcoin_review_bot.checklists
import bitcoin_review_bot.cli
import bitcoin_review_bot.config
import bitcoin_review_bot.direct_sync
import bitcoin_review_bot.pipeline
import bitcoin_review_bot.version
import bitcoin_review_bot.webhook
info = bitcoin_review_bot.version.get_build_info()
assert len(info.src_sha) == 12, f"Missing src_sha in build info: {info}"
assert info.built_at, f"Missing built_at in build info: {info}"
assert len(bitcoin_review_bot.checklists.ALL_CHECKLIST_IDS) == 10
for cid in bitcoin_review_bot.checklists.ALL_CHECKLIST_IDS:
    text = bitcoin_review_bot.checklists.load_checklist_text(cid)
    assert text.strip(), f"Empty packaged baseline checklist: {cid}"
print("bitcoin_review_bot imports and packaged checklists OK")
PY

echo "==> bitcoin-review-bot container smoke check PASSED."
