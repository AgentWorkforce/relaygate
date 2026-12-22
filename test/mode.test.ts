import { describe, expect, it } from "vitest";
import { check, isOwnersPerson, modeAllows, type Guarded, type Principal } from "../src/mode.js";
import { agentPerson } from "../src/store.js";

const session = (over: Partial<Guarded> = {}): Guarded => ({ owner: "ag-ctl", ownerUserId: "u-1", gid: 10, mode: "600", ...over });
const agentOf = (userId: string | undefined, over: Partial<Principal> = {}): Principal => ({ agentId: "ag-desk", userId, gid: 40, groups: [], ...over });

describe("the owner's person reads as the owner", () => {
  it("adds the owner digit's read bit for another identity of the owner's person", () => {
    const r = check(agentOf("u-1"), session(), "r");
    expect(r).toMatchObject({ allowed: true, bits: 4, reason: "mode:600+owner_person:r" });
    expect(r.steps.map((s) => s.step)).toEqual(["other", "owner_person"]);
    expect(modeAllows(agentOf("u-1"), session(), "r")).toBe(true);
  });

  it("never adds the write bit", () => {
    expect(check(agentOf("u-1"), session(), "w").allowed).toBe(false);
    expect(modeAllows(agentOf("u-1"), session({ mode: "600" }), "w")).toBe(false);
  });

  it("follows an owner lock and grants nothing to another person or an unnamed one", () => {
    expect(check(agentOf("u-1"), session({ mode: "000" }), "r").allowed).toBe(false);
    expect(check(agentOf("u-2"), session(), "r").allowed).toBe(false);
    expect(check(agentOf(undefined), session(), "r").allowed).toBe(false);
    expect(check(agentOf("u-1"), session({ ownerUserId: undefined }), "r").allowed).toBe(false);
    expect(check(agentOf("u-1"), session({ owner: null }), "r").allowed).toBe(false);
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
});

describe("agentPerson", () => {
  it("names the person a ctl: identity or an enrolled, launched or hosted agent stands for", () => {
    expect(agentPerson("control", "ctl:u-1")).toBe("u-1");
    expect(agentPerson("device:u-1", "desk")).toBe("u-1");
    expect(agentPerson("launch:u-1", "launched")).toBe("u-1");
    expect(agentPerson("hosted:u-1", "hosted")).toBe("u-1");
  });

  it("names no person for enrolment-key agents, service writers or malformed identities", () => {
    expect(agentPerson("local", "builder")).toBeUndefined();
    expect(agentPerson("control", "svc:session-recovery")).toBeUndefined();
    expect(agentPerson("control", "ctl:")).toBeUndefined();
    expect(agentPerson("device:", "desk")).toBeUndefined();
  });
});
