// Loads the viewer-request handler for Node. The file is a plain script for
// the CloudFront runtime, not a module.
import { readFileSync } from "node:fs";
import vm from "node:vm";

const context = vm.createContext({});
vm.runInContext(readFileSync(new URL("./viewer-request.js", import.meta.url), "utf8"), context);

// The URI that the viewer-request function gives for a request URI.
export const rewrite = (uri) => context.handler({ request: { uri, headers: {} } }).uri;
