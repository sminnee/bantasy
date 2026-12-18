#!/usr/bin/env bash
# Publishes a built site to bantasy.sminn.ee. docs/homepage.md, "Publish",
# gives the steps. The deploy workflow runs it with the publish role.
#
# Usage: site/deploy.sh <build dir> <viewer-request file>
# Needs SITE_BUCKET, SITE_DISTRIBUTION_ID and SITE_VIEWER_REQUEST_FUNCTION.
set -euo pipefail

fail() {
  echo "deploy: $*" >&2
  exit 1
}

[ $# -eq 2 ] || fail "usage: $0 <build dir> <viewer-request file>"
dir=$1
file=$2

for name in SITE_BUCKET SITE_DISTRIBUTION_ID SITE_VIEWER_REQUEST_FUNCTION; do
  [ -n "${!name:-}" ] || fail "$name is not set"
done

# The sync deletes what the directory does not hold, so an empty one would
# delete the live site.
[ -d "$dir" ] && [ -n "$(find "$dir" -type f -print -quit)" ] ||
  fail "$dir is missing or empty"
[ -s "$file" ] || fail "$file is missing or empty"
size=$(wc -c <"$file")
[ "$size" -le 10240 ] || fail "$file is $size bytes; CloudFront Functions allow 10240"

fn=$SITE_VIEWER_REQUEST_FUNCTION

echo "deploy: syncing $dir to s3://$SITE_BUCKET"
aws s3 sync "$dir" "s3://$SITE_BUCKET" --delete

echo "deploy: publishing viewer-request function $fn"
described=$(aws cloudfront describe-function --name "$fn" --stage DEVELOPMENT --output json)
etag=$(jq -r '.ETag // empty' <<<"$described")
# UpdateFunction replaces the whole config, so send back the current one.
config=$(jq -c '.FunctionSummary.FunctionConfig // empty' <<<"$described")
[ -n "$etag" ] && [ -n "$config" ] || fail "describe-function gave no ETag or FunctionConfig for $fn"

updated=$(aws cloudfront update-function --name "$fn" --if-match "$etag" \
  --function-config "$config" --function-code "fileb://$file" --output json)
etag=$(jq -r '.ETag // empty' <<<"$updated")
[ -n "$etag" ] || fail "update-function gave no ETag for $fn"
aws cloudfront publish-function --name "$fn" --if-match "$etag" --output json >/dev/null

echo "deploy: invalidating distribution $SITE_DISTRIBUTION_ID"
aws cloudfront create-invalidation --distribution-id "$SITE_DISTRIBUTION_ID" \
  --paths '/*' --output json >/dev/null

echo "deploy: done"
