#!/usr/bin/env bash
set -euo pipefail

echo "==> Checking bitcoin-review-bot core binaries..."
python3 --version
git --version
openssl version
/usr/local/bin/agy --version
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
import bitcoin_review_bot.webhook
assert len(bitcoin_review_bot.checklists.ALL_CHECKLIST_IDS) == 10
for cid in bitcoin_review_bot.checklists.ALL_CHECKLIST_IDS:
    text = bitcoin_review_bot.checklists.load_checklist_text(cid)
    assert text.strip(), f"Empty packaged baseline checklist: {cid}"
print("bitcoin_review_bot imports and packaged checklists OK")
PY

echo "==> bitcoin-review-bot container smoke check PASSED."
