ARCHES := x86
# overrides to s9pk.mk must precede the include statement
include node_modules/@start9labs/start-sdk/s9pk.mk

.PHONY: stage-app
stage-app:
	@rm -rf app
	@mkdir -p app
	@cp ../../companion/pyproject.toml app/
	@cp -r ../../companion/bitcoin_audit_worker app/bitcoin_audit_worker

ingredients: stage-app
