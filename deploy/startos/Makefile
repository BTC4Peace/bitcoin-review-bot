ARCHES := x86
# overrides to s9pk.mk must precede the include statement
include node_modules/@start9labs/start-sdk/s9pk.mk

.PHONY: stage-app
stage-app:
	@rm -rf app
	@mkdir -p app
	@cp ../../pyproject.toml ../../README.md app/
	@cp -r ../../src app/src

ingredients: stage-app
