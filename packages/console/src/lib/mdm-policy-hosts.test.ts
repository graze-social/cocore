import { describe, expect, it } from "vitest";

import { formerMdmAddressDeclared, mdmHostOf, mdmPolicyHosts } from "./mdm-policy-hosts.ts";

describe("mdmHostOf", () => {
  it("takes the hostname of a URL and nothing else", () => {
    expect(mdmHostOf("https://mdm.example.test/mdm")).toBe("mdm.example.test");
    expect(mdmHostOf("https://mdm.example.test:8443/mdm?x=1#frag")).toBe("mdm.example.test");
  });

  it("never returns credentials embedded in the URL", () => {
    expect(mdmHostOf("https://user:s3cret@mdm.example.test/mdm")).toBe("mdm.example.test");
  });

  it("lower-cases and drops a trailing dot", () => {
    expect(mdmHostOf("HTTPS://MDM.Example.TEST./mdm")).toBe("mdm.example.test");
  });

  it("accepts a bare host, with or without a port or path", () => {
    expect(mdmHostOf("mdm.example.test")).toBe("mdm.example.test");
    expect(mdmHostOf("  mdm.example.test:8443  ")).toBe("mdm.example.test");
    expect(mdmHostOf("mdm.example.test/mdm")).toBe("mdm.example.test");
  });

  it("returns null when unset, empty or not a hostname", () => {
    expect(mdmHostOf(undefined)).toBeNull();
    expect(mdmHostOf(null)).toBeNull();
    expect(mdmHostOf("   ")).toBeNull();
    expect(mdmHostOf("not a url")).toBeNull();
    expect(mdmHostOf("https://")).toBeNull();
    expect(mdmHostOf("https://bad_host.example.test/")).toBeNull();
    expect(mdmHostOf("https://[::1]/mdm")).toBeNull();
  });
});

describe("mdmPolicyHosts", () => {
  it("reports no host and no former hosts when nothing is set", () => {
    expect(mdmPolicyHosts({})).toEqual({ mdmHost: null, mdmFormerHosts: [] });
  });

  it("reports the current host from the server URL", () => {
    expect(mdmPolicyHosts({ COCORE_MDM_SERVER_URL: "https://mdm.example.test/mdm" })).toEqual({
      mdmHost: "mdm.example.test",
      mdmFormerHosts: [],
    });
  });

  it("reports null for an unparsable server URL", () => {
    expect(mdmPolicyHosts({ COCORE_MDM_SERVER_URL: "::::" }).mdmHost).toBeNull();
  });

  it("parses a comma-separated former-host list of hosts and URLs", () => {
    expect(
      mdmPolicyHosts({
        COCORE_MDM_SERVER_URL: "https://mdm.example.test/mdm",
        COCORE_MDM_FORMER_HOSTS: " Old-One.example.test , https://old-two.example.test/mdm ,, ",
      }),
    ).toEqual({
      mdmHost: "mdm.example.test",
      mdmFormerHosts: ["old-one.example.test", "old-two.example.test"],
    });
  });

  it("drops duplicates and malformed entries", () => {
    expect(
      mdmPolicyHosts({
        COCORE_MDM_SERVER_URL: "https://mdm.example.test/mdm",
        COCORE_MDM_FORMER_HOSTS:
          "old.example.test,OLD.example.test,not a host,old.example.test:443",
      }).mdmFormerHosts,
    ).toEqual(["old.example.test"]);
  });

  it("publishes nothing from a former-host list that contains credentials", () => {
    const formerHosts = (COCORE_MDM_FORMER_HOSTS: string) =>
      mdmPolicyHosts({
        COCORE_MDM_SERVER_URL: "https://mdm.example.test/mdm",
        COCORE_MDM_FORMER_HOSTS,
      }).mdmFormerHosts;

    // A comma inside the credentials splits the entry in two, and the first
    // piece ("https://to") would otherwise be published as the host "to".
    expect(formerHosts("https://to,ken@old.example.test")).toEqual([]);
    expect(formerHosts("https://user:pa,ss@old.example.test/mdm")).toEqual([]);
    // Even well-formed credentials, and even alongside clean entries: the
    // setting is malformed, so none of it is trusted.
    expect(formerHosts("https://user:s3cret@old.example.test")).toEqual([]);
    expect(formerHosts("old.example.test,https://to,ken@other.example.test")).toEqual([]);
    expect(formerHosts("user@old.example.test")).toEqual([]);
  });

  it("still reports the current host when the former-host list is ignored", () => {
    expect(
      mdmPolicyHosts({
        COCORE_MDM_SERVER_URL: "https://mdm.example.test/mdm",
        COCORE_MDM_FORMER_HOSTS: "https://to,ken@old.example.test",
      }),
    ).toEqual({ mdmHost: "mdm.example.test", mdmFormerHosts: [] });
  });

  it("never lists the current host as a former one", () => {
    expect(
      mdmPolicyHosts({
        COCORE_MDM_SERVER_URL: "https://mdm.example.test/mdm",
        COCORE_MDM_FORMER_HOSTS: "mdm.example.test,old.example.test",
      }).mdmFormerHosts,
    ).toEqual(["old.example.test"]);
  });

  it("still lists former hosts when the current one is unset", () => {
    expect(mdmPolicyHosts({ COCORE_MDM_FORMER_HOSTS: "old.example.test" })).toEqual({
      mdmHost: null,
      mdmFormerHosts: ["old.example.test"],
    });
  });

  it("caps an absurdly long former-host list", () => {
    const many = Array.from({ length: 100 }, (_, i) => `old-${i}.example.test`).join(",");
    expect(mdmPolicyHosts({ COCORE_MDM_FORMER_HOSTS: many }).mdmFormerHosts).toHaveLength(32);
  });
});

// Certificate renewal reads the same setting, and has to fail the other way:
// if the list might name an older address, it does.
describe("formerMdmAddressDeclared", () => {
  const server = { COCORE_MDM_SERVER_URL: "https://mdm.example.test/mdm" };

  it("is false when the list is unset, empty or only separators", () => {
    expect(formerMdmAddressDeclared({})).toBe(false);
    expect(formerMdmAddressDeclared(server)).toBe(false);
    expect(formerMdmAddressDeclared({ ...server, COCORE_MDM_FORMER_HOSTS: "" })).toBe(false);
    expect(formerMdmAddressDeclared({ ...server, COCORE_MDM_FORMER_HOSTS: " , ,, " })).toBe(false);
  });

  it("is true when the list names another host, as a hostname or a URL", () => {
    for (const list of [
      "old.example.test",
      "https://old.example.test/mdm",
      " mdm.example.test , old.example.test ",
    ]) {
      expect(formerMdmAddressDeclared({ ...server, COCORE_MDM_FORMER_HOSTS: list }), list).toBe(
        true,
      );
    }
  });

  it("is false when the list names nothing but the current host", () => {
    for (const list of [
      "mdm.example.test",
      "MDM.Example.TEST.",
      "https://mdm.example.test:8443/x",
    ]) {
      expect(formerMdmAddressDeclared({ ...server, COCORE_MDM_FORMER_HOSTS: list }), list).toBe(
        false,
      );
    }
  });

  it("counts an entry it cannot read, where the published list would drop it", () => {
    for (const list of ["not a host", "https://to,ken@old.example.test", "bad_host.example.test"]) {
      const env = { ...server, COCORE_MDM_FORMER_HOSTS: list };
      expect(mdmPolicyHosts(env).mdmFormerHosts, list).toEqual([]);
      expect(formerMdmAddressDeclared(env), list).toBe(true);
    }
  });

  it("is true for any entry when the current address is not set", () => {
    expect(formerMdmAddressDeclared({ COCORE_MDM_FORMER_HOSTS: "mdm.example.test" })).toBe(true);
  });
});
