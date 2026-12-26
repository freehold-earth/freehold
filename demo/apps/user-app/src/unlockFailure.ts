import { StoreHttpError, StoreResetError, StoreUnreachableError } from "./context-store";
import { VaultError, VaultOldFormatError, VaultOpenError } from "./crypto";

/** What the unlock screen does about a failed unlock. */
export interface UnlockFailure {
  /** What to tell the end-user. */
  message: string;
  /** Whether to offer to reset the vault. */
  offerReset: boolean;
  /** Whether the app opens anyway, without the store, with what it holds locally. */
  continueOffline: boolean;
}

/**
 * Decide what a failed unlock means.
 *
 * The app opens without the store only when the store could not be reached or
 * answered with an error. A vault that did not open, or anything unexpected,
 * keeps the unlock screen up, since that is where the retry and reset are.
 */
export function unlockFailure(err: unknown): UnlockFailure {
  if (err instanceof VaultOpenError) {
    return { message: err.message, offerReset: true, continueOffline: false };
  }
  if (err instanceof VaultOldFormatError) {
    return {
      message:
        "This vault was made by an older version and can no longer be read - reset it to start again",
      offerReset: true,
      continueOffline: false,
    };
  }
  if (err instanceof VaultError) {
    return {
      message: `The vault could not be read: ${err.message}`,
      offerReset: true,
      continueOffline: false,
    };
  }
  if (err instanceof StoreResetError) {
    return { message: err.message, offerReset: false, continueOffline: false };
  }
  if (err instanceof StoreHttpError) {
    return { message: err.message, offerReset: false, continueOffline: true };
  }
  if (err instanceof StoreUnreachableError) {
    return {
      message: "Context store unavailable - continuing with local storage",
      offerReset: false,
      continueOffline: true,
    };
  }
  return {
    message: err instanceof Error ? err.message : "Unknown error",
    offerReset: false,
    continueOffline: false,
  };
}
