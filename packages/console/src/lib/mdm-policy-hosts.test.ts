import { describe, expect, it } from "vitest";

import { mdmHostOf, mdmPolicyHosts } from "./mdm-policy-hosts.ts";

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
