ARCHES := x86
# overrides to s9pk.mk must precede the include statement
include node_modules/@start9labs/start-sdk/s9pk.mk

.PHONY: stage-app
stage-app:
	@rm -rf app
	@mkdir -p app
	@cp ../../pyproject.toml ../../README.md app/
	@cp -r ../../src app/src
	@GIT_SHA="$$(git -C ../.. rev-parse --short=7 HEAD 2>/dev/null || true)"; \
	if [ -n "$$GIT_SHA" ] && [ -n "$$(git -C ../.. status --porcelain -- src pyproject.toml deploy/startos ':(exclude)deploy/startos/package-lock.json' 2>/dev/null || true)" ]; then \
		GIT_SHA="$${GIT_SHA}-dirty"; \
	fi; \
	printf '%s\n' "$$GIT_SHA" > app/.git_sha

ingredients: stage-app
