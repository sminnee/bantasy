// The viewer-request code of bantasy.sminn.ee: a CloudFront Function,
// runtime cloudfront-js-2.0. site/deploy.sh publishes it.
//
// S3 has no directory index, so a directory URL gets index.html. Only the
// last path segment counts for the "." test, so /v1.2/notes still rewrites.
function handler(event) {
  var request = event.request;
  var uri = request.uri;
  if (uri.endsWith("/")) {
    request.uri = uri + "index.html";
  } else if (uri.lastIndexOf(".") < uri.lastIndexOf("/")) {
    request.uri = uri + "/index.html";
  }
  return request;
}
