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
import bitcoin_review_bot.cli
import bitcoin_review_bot.config
import bitcoin_review_bot.direct_sync
import bitcoin_review_bot.pipeline
import bitcoin_review_bot.webhook
print("bitcoin_review_bot imports OK")
PY

echo "==> bitcoin-review-bot container smoke check PASSED."
