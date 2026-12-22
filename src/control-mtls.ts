import { X509Certificate } from "node:crypto";
import { readFileSync } from "node:fs";
import { request, type RequestOptions } from "node:https";
import { createSecureContext } from "node:tls";

const paths = ["/internal/v1/auth/introspect", "/internal/v1/auth/membership", "/internal/v1/auth/shepherd-history-introspect"];

/** Private JSON transport for ControlAuth only. Never changes the global agent or fetch. */
export function controlClientFetch(env: NodeJS.ProcessEnv): typeof fetch | undefined {
  const { RELAYCONTROL_CLIENT_CERT_FILE: certFile, RELAYCONTROL_CLIENT_KEY_FILE: keyFile,
    RELAYCONTROL_INTROSPECT_URL: endpoint, NODE_EXTRA_CA_CERTS: bundle } = env;
  if (certFile === undefined && keyFile === undefined) return undefined;
  if (!certFile || !keyFile || !endpoint || !bundle) {
    throw new Error("Control mTLS requires both client files, RELAYCONTROL_INTROSPECT_URL and NODE_EXTRA_CA_CERTS");
  }

  let origin: string;
  let context: ReturnType<typeof createSecureContext>;
  try {
    const url = new URL(endpoint);
    if (url.protocol !== "https:" || endpoint !== url.origin + paths[0]) throw new Error();
    origin = url.origin;
    const ca = readFileSync(bundle);
    // Reject an unreadable trust root at startup. Only the dedicated bundle is trusted here.
    new X509Certificate(ca);
    context = createSecureContext({
      ca, cert: readFileSync(certFile), key: readFileSync(keyFile), minVersion: "TLSv1.2",
    });
  } catch {
    throw new Error("Invalid Control mTLS endpoint, trust bundle or client key pair");
  }

  const targets = new Set(paths.map(path => origin + path));
  return async (input, init) => {
    const url = input instanceof URL ? input.href : input;
    if (typeof url !== "string" || !targets.has(url) || init?.method !== "POST" || typeof init.body !== "string") {
      throw new Error("Unsupported Control request");
    }
    const headers = new Headers(init.headers);
    const body = init.body;
    // Never forward caller-supplied Host, routing or transfer headers.
    const authorization = headers.get("authorization");
    if (!authorization || headers.get("content-type") !== "application/json") throw new Error("Invalid Control headers");
    return new Promise<Response>((resolve, reject) => {
      const fail = () => reject(new Error("Control request failed"));
      const options: RequestOptions & { secureContext: typeof context } = {
        method: "POST", agent: false, secureContext: context, rejectUnauthorized: true,
        headers: { authorization, "content-type": "application/json" },
        signal: init.signal ?? AbortSignal.timeout(5000),
      };
      const req = request(url, options, res => {
        const status = res.statusCode;
        if (!status || status < 200 || status > 599 || (status >= 300 && status < 400)) {
          res.destroy();
          return fail();
        }
        const chunks: Buffer[] = [];
        let size = 0;
        res.on("data", (chunk: Buffer) => {
          size += chunk.length;
          if (size > 1024 * 1024) {
            res.destroy();
            return fail();
          }
          chunks.push(chunk);
        });
        res.on("error", fail);
        res.on("end", () => {
          if (!res.complete) return fail();
          resolve(new Response(status === 204 || status === 205 ? null : Buffer.concat(chunks), { status }));
        });
      });
      req.on("error", fail);
      req.end(body);
    });
  };
}
