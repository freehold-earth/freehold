import { describe, expect, it } from "vitest";
import { StoreHttpError, StoreResetError, StoreUnreachableError } from "../src/context-store";
import { VaultFormatError, VaultOldFormatError, VaultOpenError } from "../src/crypto";
import { unlockFailure } from "../src/unlockFailure";

describe("unlockFailure", () => {
  it("keeps the unlock screen up, with a reset, when the vault does not open", () => {
    for (const err of [
      new VaultOpenError("wrong"),
      new VaultOldFormatError("old"),
      new VaultFormatError("The vault header is not JSON"),
    ]) {
      expect(unlockFailure(err)).toMatchObject({ offerReset: true, continueOffline: false });
    }
    expect(unlockFailure(new VaultOpenError("The entry is damaged")).message).toBe(
      "The entry is damaged",
    );
    expect(unlockFailure(new VaultOldFormatError("x")).message).toMatch(/older version/);
    expect(unlockFailure(new VaultFormatError("The vault header is not JSON")).message).toBe(
      "The vault could not be read: The vault header is not JSON",
    );
  });

  it("opens without the store only when the store is what failed", () => {
    for (const err of [new StoreUnreachableError("down"), new StoreHttpError("HTTP 500", 500)]) {
      expect(unlockFailure(err)).toMatchObject({ offerReset: false, continueOffline: true });
    }
  });

  it("keeps the unlock screen up when the vault was reset while it was being opened", () => {
    expect(unlockFailure(new StoreResetError())).toEqual({
      message: "The vault was reset elsewhere - unlock it again",
      offerReset: false,
      continueOffline: false,
    });
  });

  it("keeps the unlock screen up for anything unexpected", () => {
    for (const err of [new Error("Key derivation failed: no key"), new TypeError("x"), "text"]) {
      expect(unlockFailure(err)).toMatchObject({ offerReset: false, continueOffline: false });
    }
    expect(unlockFailure("text").message).toBe("Unknown error");
  });
});
