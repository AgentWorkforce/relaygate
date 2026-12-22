import { describe, expect, it } from "vitest";
import { check, isOwnersPerson, modeAllows, type Guarded, type Principal } from "../src/mode.js";
import { parsePolicy } from "../src/policy.js";
import { resolveSession } from "../src/sessions.js";
import { enrolledUser, ownerPerson } from "../src/store.js";

const session = (over: Partial<Guarded> = {}): Guarded => ({ owner: "ag-ctl", ownerPerson: "u-1", gid: 10, mode: "600", ...over });
const agentOf = (person: string | undefined, over: Partial<Principal> = {}): Principal => ({ agentId: "ag-desk", userId: person, ownerPerson: person, gid: 40, groups: [], ...over });

describe("the owner's person reads as the owner", () => {
  it("adds the owner digit's read bit for another identity of the owner's person", () => {
    const r = check(agentOf("u-1"), session(), "r");
    expect(r).toMatchObject({ allowed: true, bits: 4, reason: "mode:600+owner_person:r" });
    expect(r.steps.map((s) => s.step)).toEqual(["other", "owner_person"]);
    expect(modeAllows(agentOf("u-1"), session(), "r")).toBe(true);
  });

  it("never adds the write bit", () => {
    expect(check(agentOf("u-1"), session(), "w").allowed).toBe(false);
    expect(modeAllows(agentOf("u-1"), session(), "w")).toBe(false);
    expect(check(agentOf("u-1"), session({ mode: "200" }), "r").allowed).toBe(false);
  });

  it("follows an owner lock and grants nothing to another person or an unnamed one", () => {
    expect(check(agentOf("u-1"), session({ mode: "000" }), "r").allowed).toBe(false);
    expect(check(agentOf("u-2"), session(), "r").allowed).toBe(false);
    expect(check(agentOf(undefined), session(), "r").allowed).toBe(false);
    expect(check(agentOf("u-1"), session({ ownerPerson: undefined }), "r").allowed).toBe(false);
    expect(check(agentOf("u-1"), session({ owner: null }), "r").allowed).toBe(false);
  });

  it("keys on ownerPerson, never on userId: a hosted participant carries userId but no ownerPerson", () => {
    const hosted = agentOf(undefined, { userId: "u-1" });
    expect(check(hosted, session(), "r").allowed).toBe(false);
  });

  it("is not a second owner step for the owner itself", () => {
    const owner = agentOf("u-1", { agentId: "ag-ctl" });
    expect(isOwnersPerson(owner, session())).toBe(false);
    expect(check(owner, session(), "r").reason).toBe("mode:600");
  });

  it("still yields to a ceiling", () => {
    const r = check(agentOf("u-1", { gid: 20 }), session(), "r", [{ gid: 20, never: [10] }]);
    expect(r).toMatchObject({ allowed: false, reason: "ceiling:20->10" });
  });

  it("resolveSession carries the owner's person on the default, runtime and private-marker branches", () => {
    const policy = parsePolicy({ groups: [{ gid: 10, name: "core" }], enrollmentKeys: [], sessionDefaults: [{ gid: 10, mode: "600" }] });
    const row = { owner: "ag-ctl", gid: 10, ownerPerson: "u-1" };
    const base = { sessionId: "s", gid: 10, mode: "640", acl: [], users: [], label: null, version: 3, updatedAt: "t", reset: false, private: false };
    for (const runtime of [undefined, base, { ...base, reset: true, private: true }]) {
      const resolved = resolveSession("s", row, policy, runtime as never);
      expect(resolved.ownerPerson).toBe("u-1");
      expect(check(agentOf("u-1"), resolved, "r").allowed).toBe(true);
    }
  });
});

describe("ownerPerson and enrolledUser", () => {
  it("name the person a ctl: identity or a desktop or launched agent reads as the owner for", () => {
    expect(ownerPerson("control", "ctl:u-1")).toBe("u-1");
    expect(ownerPerson("device:u-1", "desk")).toBe("u-1");
    expect(ownerPerson("launch:u-1", "launched")).toBe("u-1");
  });

  it("name no one for a hosted participant, enrolment-key agents, service writers or malformed identities", () => {
    expect(ownerPerson("hosted:u-1", "cursor-cloud-1")).toBeUndefined();
    expect(ownerPerson("local", "builder")).toBeUndefined();
    expect(ownerPerson("service", "svc:session-recovery")).toBeUndefined();
    expect(ownerPerson("control", "svc:session-recovery")).toBeUndefined();
    expect(ownerPerson("control", "ctl:")).toBeUndefined();
    expect(ownerPerson("device:", "desk")).toBeUndefined();
  });

  it("enrolledUser still names a hosted participant's person (per-person grants and departures)", () => {
    expect(enrolledUser("hosted:u-1")).toBe("u-1");
    expect(enrolledUser("device:u-1")).toBe("u-1");
    expect(enrolledUser("control")).toBeUndefined();
  });
});
