import { describe, expect, it } from "vitest";
import {
  EGRESS_GRANT_MAX_TTL_SEC,
  EGRESS_GRANT_MIN_SECRET_BYTES,
  formatEgressAuthority,
  mintEgressGrant,
  parseEgressAuthority,
  verifyEgressGrant,
  type MintEgressGrantInput,
} from "../../src/security/sandbox/egress-auth.js";

const SECRET = "s".repeat(EGRESS_GRANT_MIN_SECRET_BYTES);
const NOW = 1_760_000_000_000;

function mint(overrides: Partial<MintEgressGrantInput> = {}, now = NOW) {
  return mintEgressGrant(
    {
      executionId: "exec-1234",
      host: "example.test",
      port: 443,
      addresses: ["93.184.216.34"],
      allowPrivate: false,
      scheme: "https",
      ttlMs: 30_000,
      ...overrides,
    },
    SECRET,
    { now: () => now },
  );
}

describe("egress grant minting and verification", () => {
  it("round-trips a signed grant bound to one execution and destination", () => {
    const minted = mint();
    expect(minted.token.split(".")).toHaveLength(3);
    expect(minted.token.startsWith("v1.")).toBe(true);

    const verified = verifyEgressGrant(minted.token, SECRET, {
      now: () => NOW + 1_000,
      expectedHost: "example.test",
      expectedPort: 443,
    });
    expect(verified).toEqual({ valid: true, payload: minted.payload });
    expect(minted.payload).toMatchObject({
      v: 1,
      executionId: "exec-1234",
      host: "example.test",
      port: 443,
      addresses: ["93.184.216.34"],
      allowPrivate: false,
      scheme: "https",
    });
    expect(minted.payload.exp - minted.payload.iat).toBe(30);
  });

  it("rejects an expired grant", () => {
    const minted = mint({ ttlMs: 1_000 });
    expect(verifyEgressGrant(minted.token, SECRET, { now: () => NOW + 2_000 })).toMatchObject({
      valid: false,
      reason: "expired grant",
    });
  });

  it("rejects a grant that is not yet valid and lifetime outside the window", () => {
    const future = mint({}, NOW + 60_000);
    expect(verifyEgressGrant(future.token, SECRET, { now: () => NOW })).toMatchObject({
      valid: false,
      reason: "grant is not yet valid",
    });

    const minted = mint({ ttlMs: 30_000 });
    expect(
      verifyEgressGrant(minted.token, SECRET, { now: () => NOW + 1_000, maxTtlSec: 10 }),
    ).toMatchObject({ valid: false });
  });

  it("clamps the lifetime to the hard maximum", () => {
    const minted = mint({ ttlMs: 600_000 });
    expect(minted.payload.exp - minted.payload.iat).toBe(EGRESS_GRANT_MAX_TTL_SEC);
  });

  it("rejects tampered payloads and signatures", () => {
    const { token } = mint();
    const [prefix, payload, signature] = token.split(".");
    const first = payload!.slice(0, 4);
    const tamperedPayload = `${prefix}.${payload!.replace(first, first === "AAAA" ? "BBBB" : "AAAA")}.${signature}`;
    const tamperedSignature = `${prefix}.${payload}.${signature!.slice(0, -2)}AA`;

    expect(verifyEgressGrant(tamperedPayload, SECRET, { now: () => NOW })).toMatchObject({
      valid: false,
    });
    expect(verifyEgressGrant(tamperedSignature, SECRET, { now: () => NOW })).toMatchObject({
      valid: false,
    });
    expect(verifyEgressGrant(token, "x".repeat(40), { now: () => NOW })).toMatchObject({
      valid: false,
      reason: "invalid signature",
    });
  });

  it("rejects malformed tokens and weak secrets", () => {
    for (const token of ["", "v1", "v2.a.b", "v1.a", "v1.a.b.c", "v1.@@@.###", "v1.a b.c"]) {
      expect(verifyEgressGrant(token, SECRET, { now: () => NOW })).toMatchObject({ valid: false });
    }
    expect(() => mint({}, NOW)).not.toThrow();
    expect(() =>
      mintEgressGrant(
        {
          executionId: "e",
          host: "example.test",
          port: 443,
          addresses: ["93.184.216.34"],
          allowPrivate: false,
          scheme: "https",
          ttlMs: 1_000,
        },
        "short",
      ),
    ).toThrow(/at least 32 bytes/);
    expect(verifyEgressGrant(mint().token, "short", { now: () => NOW })).toMatchObject({
      valid: false,
    });
  });

  it("binds the grant to the CONNECT host and port", () => {
    const { token } = mint();
    expect(
      verifyEgressGrant(token, SECRET, { now: () => NOW, expectedHost: "other.test" }),
    ).toMatchObject({ valid: false, reason: "grant host does not match the request" });
    expect(
      verifyEgressGrant(token, SECRET, { now: () => NOW, expectedPort: 8443 }),
    ).toMatchObject({ valid: false, reason: "grant port does not match the request" });
  });

  it("rejects loopback, private, link-local, metadata, multicast and reserved addresses", () => {
    for (const address of [
      "127.0.0.1",
      "10.1.2.3",
      "192.168.1.10",
      "169.254.169.254",
      "::1",
      "fc00::1",
      "fe80::1",
      "224.0.0.1",
      "192.0.2.10",
    ]) {
      const minted = mint({
        host: "private.test",
        addresses: [address],
        allowPrivate: false,
      });
      expect(verifyEgressGrant(minted.token, SECRET, { now: () => NOW })).toMatchObject({
        valid: false,
        reason: "grant pins a prohibited address",
      });
    }
  });

  it("rejects IPv4-mapped IPv6 representations of prohibited addresses", () => {
    for (const address of ["::ffff:127.0.0.1", "::ffff:169.254.169.254", "::ffff:10.0.0.1"]) {
      const minted = mint({
        host: "mapped.test",
        addresses: [address],
        allowPrivate: false,
      });
      expect(verifyEgressGrant(minted.token, SECRET, { now: () => NOW })).toMatchObject({
        valid: false,
      });
    }
  });

  it("permits private addresses only when the grant explicitly allows them", () => {
    const minted = mint({
      host: "private.test",
      addresses: ["127.0.0.1"],
      allowPrivate: true,
    });
    expect(verifyEgressGrant(minted.token, SECRET, { now: () => NOW }).valid).toBe(true);
  });

  it("rejects invalid address lists and IP-literal host mismatches at mint time", () => {
    for (const addresses of [[], ["not-an-ip"], ["93.184.216.34", "93.184.216.34"]]) {
      expect(() => mint({ addresses })).toThrow();
    }
    expect(() => mint({ host: "127.0.0.1", addresses: ["127.0.0.2"] })).toThrow(
      /IP-literal grant/,
    );
  });
});

describe("egress CONNECT authority parsing", () => {
  it("parses hostnames, IPv4 and bracketed IPv6 authorities", () => {
    expect(parseEgressAuthority("example.test:443")).toEqual({
      host: "example.test",
      port: 443,
    });
    expect(parseEgressAuthority("93.184.216.34:8443")).toEqual({
      host: "93.184.216.34",
      port: 8443,
    });
    expect(parseEgressAuthority("[2001:4860:4860::8888]:443")).toEqual({
      host: "2001:4860:4860::8888",
      port: 443,
    });
    expect(formatEgressAuthority("2001:4860:4860::8888", 443)).toBe(
      "[2001:4860:4860::8888]:443",
    );
    expect(formatEgressAuthority("example.test", 443)).toBe("example.test:443");
  });

  it("rejects userinfo, paths, missing or invalid ports and proxy-chain syntax", () => {
    for (const authority of [
      "example.test",
      "user@example.test:443",
      "example.test:443/path",
      "example.test:443?x=1",
      "example.test:0",
      "example.test:65536",
      "example.test:44a",
      "example.test:443:443",
      " example.test:443",
      "[::1:443",
      "[]:443",
      "",
    ]) {
      expect(parseEgressAuthority(authority)).toBeUndefined();
    }
  });
});
