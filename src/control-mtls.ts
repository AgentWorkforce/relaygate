import { X509Certificate } from "node:crypto";
import { readFileSync } from "node:fs";
import { request, type RequestOptions } from "node:https";
import { createSecureContext } from "node:tls";

const paths = ["/internal/v1/auth/introspect", "/internal/v1/auth/membership", "/internal/v1/auth/shepherd-history-introspect", "/internal/v1/events/session-created"];

// Normalize only the authority's ASCII case and the default HTTPS port.
// Check the path as supplied, before URL parsing can collapse dot segments.
function controlTarget(raw: string): URL | undefined {
  const slash = raw.indexOf("/", "https://".length);
  if (slash < 0 || !paths.includes(raw.slice(slash))) return;
  const authority = raw.slice(0, slash);
  if (!/^https:\/\/[\x21-\x7e]+$/i.test(authority)) return;
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return;
  }
  const lower = authority.toLowerCase();
  if (lower === url.origin || (!url.port && lower === url.origin + ":443")) return url;
}

/** Private JSON transport for ControlAuth and session starts only. Never changes the global agent or fetch. */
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
    const url = controlTarget(endpoint);
    if (!url || url.pathname !== paths[0]) throw new Error();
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

  return async (input, init) => {
    const url = controlTarget(input instanceof URL ? input.href : typeof input === "string" ? input : "");
    if (!url || url.origin !== origin || init?.method !== "POST" || typeof init.body !== "string") {
      throw new Error("Unsupported Control request");
    }
    const headers = new Headers(init.headers);
    const body = init.body;
    // Never forward caller-supplied Host, routing or transfer headers.
    const authorization = headers.get("authorization");
    const idempotency = headers.get("idempotency-key");
    if (!authorization || headers.get("content-type") !== "application/json") throw new Error("Invalid Control headers");
    return new Promise<Response>((resolve, reject) => {
      const fail = () => reject(new Error("Control request failed"));
      const options: RequestOptions & { secureContext: typeof context } = {
        method: "POST", agent: false, secureContext: context, rejectUnauthorized: true,
        headers: { authorization, "content-type": "application/json", ...(idempotency ? { "idempotency-key": idempotency } : {}) },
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
      req.once("upgrade", (_response, socket) => {
        socket.destroy();
        fail();
      });
      req.on("error", fail);
      req.end(body);
    });
  };
}
