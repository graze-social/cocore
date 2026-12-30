import { Effect } from "effect";

import { BSKY_PUBLIC_HOST, bskyPublicGetJson } from "@/lib/bsky-public.server.ts";

/**
 * Profile fields from public.api.bsky.app (stable JSON for login flows).
 */
export type BlueskyPublicProfileFields = {
  handle: string | null;
  displayName: string | null;
  avatarUrl: string | null;
};

/** Effectful variant: never fails; failures map to `null`, and so does a
 *  request that gets no complete answer within the time limit. Sign-in and
 *  the session read wait on this, so it must not be able to hang. */
export const fetchBlueskyPublicProfileFieldsEffect = (
  did: string,
): Effect.Effect<BlueskyPublicProfileFields | null> =>
  Effect.gen(function* () {
    const url = new URL("xrpc/app.bsky.actor.getProfile", BSKY_PUBLIC_HOST);
    url.searchParams.set("actor", did);

    // `bskyPublicGetJson` never rejects: null covers a non-2xx status, a
    // network failure, a body that is not JSON and the time limit.
    const json = yield* Effect.promise(() => bskyPublicGetJson(url));
    if (json == null || typeof json !== "object") return null;

    const profileData = json as {
      handle?: string | null;
      displayName?: string | null;
      avatar?: string | null;
    };

    const handle = profileData.handle?.trim();
    const displayName = profileData.displayName?.trim();
    const rawAvatar = profileData.avatar;
    const avatarUrl =
      typeof rawAvatar === "string" && rawAvatar.trim() !== "" ? rawAvatar.trim() : null;
    return {
      handle: handle && handle.length > 0 ? handle : null,
      displayName: displayName && displayName.length > 0 ? displayName : null,
      avatarUrl,
    };
  });
