import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { explain } from "../src/explain.js";
import { parsePolicy } from "../src/policy.js";

const NOW = Date.parse("2026-12-17T20:40:00Z");
const raw = () => JSON.parse(readFileSync(new URL("../examples/policy.customer-support-guest.json", import.meta.url), "utf8")
  .replace(/<sha256[^>]*>/g, "0".repeat(64)));

function decision(policy: ReturnType<typeof parsePolicy>, op: "r" | "w", id: string, at = NOW) {
  return explain(policy, undefined, { as: { key: "support-guest", name: "support-guest-relay-agent" }, op,
    resource: { kind: "stream", id } }, at);
}

describe("customer support guest policy example", () => {
  it("allows only writes to the two named team destinations", () => {
    const policy = parsePolicy(raw());
    for (const id of ["relaycast:channel/customer-support-escalations", "relaycast:inbox/custsuccessgrok"]) {
      expect(decision(policy, "w", id).decision).toBe("allow");
      expect(decision(policy, "w", id).classified).toBe(true);
      expect(decision(policy, "r", id).decision).toBe("deny");
    }
    for (const id of ["relaycast:channel/general", "relaycast:inbox/another-agent", "relaycast:channel/private"]) {
      expect(decision(policy, "w", id).decision).toBe("deny");
      expect(decision(policy, "r", id).decision).toBe("deny");
    }
  });

  it("keeps the private ceiling even if a later ACL accidentally grants access", () => {
    const draft = raw();
    draft.streamOverrides.push({ id: "relaycast:channel/pit-accidental", gid: 22, mode: "660", acl: [{ gid: 44, perm: "rw" }] });
    const policy = parsePolicy(draft);
    expect(decision(policy, "w", "relaycast:channel/pit-accidental").decision).toBe("deny");
    expect(decision(policy, "r", "relaycast:channel/pit-accidental").decision).toBe("deny");
  });

  it("expires the guest key and its access", () => {
    const policy = parsePolicy(raw());
    expect(decision(policy, "w", "relaycast:inbox/custsuccessgrok", Date.parse("2027-01-17T00:00:00Z")).reason).toBe("key_expired");
  });
});
