.PHONY: default lint test race yaegi_test site site_serve

export GO111MODULE=on

default: lint test yaegi_test

lint:
	golangci-lint run

test:
	go test -v -cover ./...

# Needs cgo (a C compiler).
race:
	CGO_ENABLED=1 go test -race ./...

# Runs the suite in the interpreter Traefik uses for plugins.
yaegi_test:
	yaegi test -v .

# Builds the homepage into site/_site/. Needs Node 22.
site:
	npm --prefix site ci
	npm --prefix site run build

# Serves the homepage locally, with a rebuild on each change.
site_serve:
	npm --prefix site start -- --port $${SITE_APP_PORT:-8080}
