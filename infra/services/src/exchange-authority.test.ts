// Tests for the rule that decides whether this process may act as the
// exchange.
//
// What these pin: a copy of the publishing environment (same variables, same
// credentials, different environment name) must come out with no exchange
// credentials at all, and so must any environment whose name is unknown.

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { Option } from "effect";
import { describe, expect, it } from "vitest";

import {
  DEFAULT_PUBLISH_ENVIRONMENT,
  describeExchangeAuthority,
  gateExchangeCredentials,
  resolveExchangeAuthority,
} from "./exchange-authority.ts";

describe("resolveExchangeAuthority", () => {
  it("lets the production environment publish with nothing else configured", () => {
    expect(resolveExchangeAuthority({ railwayEnvironmentName: "production" })).toEqual({
      publish: true,
      environment: "production",
      publishEnvironment: DEFAULT_PUBLISH_ENVIRONMENT,
    });
  });

  it("refuses a pull-request clone of production", () => {
    // The clone carries every variable production has. Only the name Railway
    // sets for the environment differs.
    expect(resolveExchangeAuthority({ railwayEnvironmentName: "cocore-pr-123" })).toEqual({
      publish: false,
      environment: "cocore-pr-123",
      publishEnvironment: "production",
      reason: "environment-mismatch",
    });
  });

  it("refuses a clone even when production's own opt-in variables were copied into it", () => {
    const authority = resolveExchangeAuthority({
      railwayEnvironmentName: "cocore-pr-123",
      // Both copied verbatim from production by the clone.
      cocoreEnvironment: "production",
      publishEnvironment: "production",
    });
    expect(authority.publish).toBe(false);
    expect(authority.environment).toBe("cocore-pr-123");
  });

  it("refuses a second long-lived environment", () => {
    const authority = resolveExchangeAuthority({ railwayEnvironmentName: "dev" });
    expect(authority).toMatchObject({ publish: false, reason: "environment-mismatch" });
  });

  it("lets another environment publish only when it is named as the publisher", () => {
    expect(
      resolveExchangeAuthority({ railwayEnvironmentName: "dev", publishEnvironment: "dev" }),
    ).toMatchObject({ publish: true, environment: "dev" });
    // ...and a clone of THAT environment is refused in turn.
    expect(
      resolveExchangeAuthority({
        railwayEnvironmentName: "cocore-pr-9",
        publishEnvironment: "dev",
      }),
    ).toMatchObject({ publish: false, reason: "environment-mismatch" });
    // ...and production no longer matches a publisher named "dev".
    expect(
      resolveExchangeAuthority({
        railwayEnvironmentName: "production",
        publishEnvironment: "dev",
      }),
    ).toMatchObject({ publish: false, reason: "environment-mismatch" });
  });

  it("fails closed when the environment has no name", () => {
    expect(resolveExchangeAuthority({})).toEqual({
      publish: false,
      environment: undefined,
      publishEnvironment: "production",
      reason: "environment-unknown",
    });
    // Naming a publisher does not name this environment.
    expect(resolveExchangeAuthority({ publishEnvironment: "production" })).toMatchObject({
      publish: false,
      reason: "environment-unknown",
    });
  });

  it("uses COCORE_ENVIRONMENT off Railway", () => {
    expect(resolveExchangeAuthority({ cocoreEnvironment: "production" })).toMatchObject({
      publish: true,
      environment: "production",
    });
    expect(resolveExchangeAuthority({ cocoreEnvironment: "staging" })).toMatchObject({
      publish: false,
      reason: "environment-mismatch",
    });
  });

  it("treats blank values as unset and compares names exactly", () => {
    expect(
      resolveExchangeAuthority({ railwayEnvironmentName: "  ", cocoreEnvironment: "" }),
    ).toMatchObject({ publish: false, reason: "environment-unknown" });
    expect(
      resolveExchangeAuthority({ railwayEnvironmentName: " production ", publishEnvironment: " " }),
    ).toMatchObject({ publish: true, environment: "production" });
    expect(resolveExchangeAuthority({ railwayEnvironmentName: "Production" })).toMatchObject({
      publish: false,
      reason: "environment-mismatch",
    });
    expect(resolveExchangeAuthority({ railwayEnvironmentName: "production-2" })).toMatchObject({
      publish: false,
      reason: "environment-mismatch",
    });
  });
});

describe("gateExchangeCredentials", () => {
  const configured = () => ({
    COCORE_EXCHANGE_API_KEY: Option.some("api-key-value"),
    COCORE_EXCHANGE_APP_PASSWORD: Option.some("app-password-value"),
    COCORE_EXCHANGE_PRIVATE_KEY_JWK: Option.some("private-jwk-value"),
  });

  it("passes every credential through in the publish environment", () => {
    const creds = configured();
    const gated = gateExchangeCredentials(
      resolveExchangeAuthority({ railwayEnvironmentName: "production" }),
      creds,
    );
    expect(gated.credentials).toBe(creds);
    expect(gated.withheld).toEqual([]);
  });

  it("withholds every credential anywhere else", () => {
    for (const authority of [
      resolveExchangeAuthority({ railwayEnvironmentName: "cocore-pr-123" }),
      resolveExchangeAuthority({ railwayEnvironmentName: "dev" }),
      resolveExchangeAuthority({}),
    ]) {
      const gated = gateExchangeCredentials(authority, configured());
      expect(Option.isNone(gated.credentials.COCORE_EXCHANGE_API_KEY)).toBe(true);
      expect(Option.isNone(gated.credentials.COCORE_EXCHANGE_APP_PASSWORD)).toBe(true);
      expect(Option.isNone(gated.credentials.COCORE_EXCHANGE_PRIVATE_KEY_JWK)).toBe(true);
      expect(gated.withheld).toEqual([
        "COCORE_EXCHANGE_API_KEY",
        "COCORE_EXCHANGE_APP_PASSWORD",
        "COCORE_EXCHANGE_PRIVATE_KEY_JWK",
      ]);
      // Nothing of the values survives in what the gate hands back.
      expect(JSON.stringify(gated)).not.toMatch(/-value/);
    }
  });

  it("reports only the credentials that were actually configured", () => {
    const gated = gateExchangeCredentials(
      resolveExchangeAuthority({ railwayEnvironmentName: "dev" }),
      {
        COCORE_EXCHANGE_API_KEY: Option.some("api-key-value"),
        COCORE_EXCHANGE_APP_PASSWORD: Option.none<string>(),
        COCORE_EXCHANGE_PRIVATE_KEY_JWK: Option.none<string>(),
      },
    );
    expect(gated.withheld).toEqual(["COCORE_EXCHANGE_API_KEY"]);
    expect(Option.isNone(gated.credentials.COCORE_EXCHANGE_API_KEY)).toBe(true);
  });
});

describe("describeExchangeAuthority", () => {
  it("says which environment is refused and which credentials were withheld", () => {
    const authority = resolveExchangeAuthority({ railwayEnvironmentName: "cocore-pr-123" });
    const line = describeExchangeAuthority(authority, ["COCORE_EXCHANGE_APP_PASSWORD"]);
    expect(line).toContain("PUBLISHING DISABLED");
    expect(line).toContain('"cocore-pr-123"');
    expect(line).toContain('"production"');
    expect(line).toContain("COCORE_EXCHANGE_APP_PASSWORD");
  });

  it("says so when the environment has no name", () => {
    const line = describeExchangeAuthority(resolveExchangeAuthority({}), []);
    expect(line).toContain("PUBLISHING DISABLED");
    expect(line).toContain("RAILWAY_ENVIRONMENT_NAME");
    expect(line).toContain("no exchange credentials were configured");
  });

  it("says so when the environment is the publisher", () => {
    const line = describeExchangeAuthority(
      resolveExchangeAuthority({ railwayEnvironmentName: "production" }),
      [],
    );
    expect(line).not.toContain("DISABLED");
    expect(line).toContain('"production"');
  });
});

// main.ts cannot be imported in a test (it starts the servers on import), so
// pin the one property that matters by reading it: the configured exchange
// credentials are read in exactly one place, and that place is the gate. A
// later change that reads one of them directly would bypass the gate, and
// this fails before it ships.
describe("main.ts", () => {
  const source = readFileSync(fileURLToPath(new URL("./main.ts", import.meta.url)), "utf8");

  it("reads each exchange credential from config once, inside the gate", () => {
    const gateCall = /gateExchangeCredentials\(EXCHANGE_AUTHORITY, \{([^}]*)\}\)/.exec(source);
    expect(gateCall).not.toBeNull();
    const gateArgs = gateCall?.[1] ?? "";
    for (const field of ["exchangeApiKey", "exchangeAppPassword", "exchangePrivateJwk"]) {
      const reads = source.split(`CONFIG.${field}`).length - 1;
      expect(reads, `CONFIG.${field} must be read exactly once`).toBe(1);
      expect(gateArgs).toContain(`CONFIG.${field}`);
    }
  });

  it("does not read the exchange credentials from the environment anywhere else", () => {
    for (const name of [
      "COCORE_EXCHANGE_API_KEY",
      "COCORE_EXCHANGE_APP_PASSWORD",
      "COCORE_EXCHANGE_PRIVATE_KEY_JWK",
    ]) {
      expect(source.split(`secretOption("${name}")`).length - 1).toBe(1);
      expect(source).not.toMatch(new RegExp(`process\\.env(\\.|\\[")${name}`));
    }
  });
});
