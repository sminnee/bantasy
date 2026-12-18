.PHONY: default lint test race yaegi_test site site_check site_serve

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
# It empties _site/ first: Eleventy does not delete the output of a removed page.
site:
	npm --prefix site ci
	rm -rf site/_site
	npm --prefix site run build

# Builds the homepage, then runs the site checks in site/test/ and the
# viewer-request tests in site/edge/.
site_check: site
	npm --prefix site run check

# Serves the homepage locally, with a rebuild on each change.
site_serve:
	npm --prefix site start -- --port $${SITE_APP_PORT:-8080}
