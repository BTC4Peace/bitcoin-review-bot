ARCHES := x86
# overrides to s9pk.mk must precede the include statement
include node_modules/@start9labs/start-sdk/s9pk.mk

.PHONY: stage-app
stage-app:
	@rm -rf app
	@mkdir -p app
	@cp ../../fuzzer/pyproject.toml app/
	@cp -r ../../fuzzer/bitcoin_fuzz_lab app/bitcoin_fuzz_lab

ingredients: stage-app
