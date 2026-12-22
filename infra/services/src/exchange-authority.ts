// Which deployment environment may act as the exchange.
//
// The exchange is an identity: a DID, a repo on that DID's PDS, and the
// credentials that write to it and sign for it (an app password, a console
// API key, a signing key). Environment variables are how this process gets
// those credentials, and environment variables get copied: a hosting platform
// that clones one environment to make another (a per-pull-request preview, a
// staging copy) hands the copy the same DID and the same credentials. Without
// a check, the copy boots as a second instance of the same exchange. It
// publishes its own policy and attestation into the exchange's repo, settles
// the same receipts again, and signs with the exchange's key.
//
// So holding the credentials is not enough. A process acts as the exchange
// only when the environment it runs in is the one environment named as the
// exchange's publisher. The environment's own name comes from the platform
// (`RAILWAY_ENVIRONMENT_NAME`, which Railway sets per environment and a clone
// does not inherit) or, off Railway, from `COCORE_ENVIRONMENT`. The publisher
// is named by `COCORE_EXCHANGE_PUBLISH_ENVIRONMENT`, default `production`.
//
// This fails closed. An unknown environment name, or any name other than the
// publisher's, withholds every exchange credential before the rest of the
// process can read one. The process then runs exactly as it does with no
// credentials configured: settlements stay in memory, nothing is written to
// the exchange's repo, and nothing is signed.

import { Option } from "effect";

/** The environment that publishes for the exchange when
 *  `COCORE_EXCHANGE_PUBLISH_ENVIRONMENT` is not set. */
export const DEFAULT_PUBLISH_ENVIRONMENT = "production";

export interface ExchangeAuthorityInputs {
  /** `RAILWAY_ENVIRONMENT_NAME`. Set by Railway for every deployment and
   *  different in every environment, including clones of another one. */
  railwayEnvironmentName?: string | undefined;
  /** `COCORE_ENVIRONMENT`. The environment's name on a host that is not
   *  Railway. Ignored when Railway's own name is present, so a value copied
   *  from another environment cannot stand in for it. */
  cocoreEnvironment?: string | undefined;
  /** `COCORE_EXCHANGE_PUBLISH_ENVIRONMENT`. The one environment allowed to
   *  act as the exchange. */
  publishEnvironment?: string | undefined;
}

export type ExchangeAuthority =
  | {
      /** This environment is the exchange's publisher. */
      publish: true;
      environment: string;
      publishEnvironment: string;
    }
  | {
      /** This environment must not act as the exchange. */
      publish: false;
      /** Undefined when the platform gave no name and none was configured. */
      environment: string | undefined;
      publishEnvironment: string;
      reason: "environment-unknown" | "environment-mismatch";
    };

function named(value: string | undefined): string | undefined {
  const trimmed = value?.trim();
  return trimmed ? trimmed : undefined;
}

/** Decide whether this process may act as the exchange. Pure: every input is
 *  passed in, nothing is read from `process.env`. */
export function resolveExchangeAuthority(inputs: ExchangeAuthorityInputs): ExchangeAuthority {
  const publishEnvironment = named(inputs.publishEnvironment) ?? DEFAULT_PUBLISH_ENVIRONMENT;
  // Railway's name wins. It is the only one of the three values that a cloned
  // environment cannot carry over from the environment it was cloned from.
  const environment = named(inputs.railwayEnvironmentName) ?? named(inputs.cocoreEnvironment);
  if (environment === undefined) {
    return { publish: false, environment, publishEnvironment, reason: "environment-unknown" };
  }
  if (environment !== publishEnvironment) {
    return { publish: false, environment, publishEnvironment, reason: "environment-mismatch" };
  }
  return { publish: true, environment, publishEnvironment };
}

export interface GatedCredentials<T> {
  /** The credentials the process may use. All `None` unless this environment
   *  is the publisher. */
  credentials: T;
  /** Names of credentials that were configured but withheld. Names only. */
  withheld: Array<keyof T & string>;
}

/** Pass the exchange credentials through only for the publishing environment.
 *  Everywhere else each one becomes `None`, so no later code path can use it. */
export function gateExchangeCredentials<T extends Record<string, Option.Option<unknown>>>(
  authority: ExchangeAuthority,
  credentials: T,
): GatedCredentials<T> {
  if (authority.publish) return { credentials, withheld: [] };
  const names = Object.keys(credentials) as Array<keyof T & string>;
  const none = Object.fromEntries(names.map((name) => [name, Option.none()])) as T;
  const withheld = names.filter((name) => {
    const value = credentials[name];
    return value !== undefined && Option.isSome(value);
  });
  return { credentials: none, withheld };
}

/** One boot-log line stating the decision. Carries names, never values. */
export function describeExchangeAuthority(
  authority: ExchangeAuthority,
  withheld: readonly string[],
): string {
  if (authority.publish) {
    return `exchange: environment "${authority.environment}" is the publish environment; exchange credentials in use`;
  }
  const why =
    authority.reason === "environment-unknown"
      ? `no environment name (RAILWAY_ENVIRONMENT_NAME and COCORE_ENVIRONMENT are both unset)`
      : `environment "${authority.environment}" is not the publish environment "${authority.publishEnvironment}"`;
  const held =
    withheld.length > 0
      ? `withheld ${withheld.join(", ")}`
      : "no exchange credentials were configured";
  return `exchange: PUBLISHING DISABLED: ${why}; ${held}. Nothing will be written to the exchange's repo or signed with its key. Set COCORE_EXCHANGE_PUBLISH_ENVIRONMENT to this environment's name only if it is the exchange's one publisher.`;
}
