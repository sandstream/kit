import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { issuerRevokeHint } from "./secrets-issuer-hint.js";

describe("issuerRevokeHint", () => {
  it("names the issuer kinds it is meant to catch", () => {
    for (const [name, kind] of [
      ["GOOGLE_CLIENT_SECRET", "OAuth client secret"],
      ["AZURE_CLIENT_SECRET", "OAuth client secret"],
      ["client_secret", "OAuth client secret"],
      ["GITHUB_APP_PRIVATE_KEY", "GitHub App private key"],
      ["GH_APP_PRIVATE_KEY_BASE64", "GitHub App private key"],
      ["GOOGLE_APPLICATION_CREDENTIALS_JSON", "cloud service-account key"],
      ["FIREBASE_SERVICE_ACCOUNT", "cloud service-account key"],
      ["GCP_SA_KEY", "cloud service-account key"],
    ]) {
      assert.match(
        issuerRevokeHint(name) ?? "",
        new RegExp(`^${kind}: rotating it does not revoke`),
        name,
      );
    }
  });

  it("stays quiet for ordinary keys, including look-alikes", () => {
    for (const name of [
      "STRIPE_SECRET_KEY",
      "OPENAI_API_KEY",
      "CLIENT_SECRET_ROTATED_AT",
      "MYCLIENT_SECRETS",
      "GITHUB_TOKEN",
      "SSH_PRIVATE_KEY",
      "SERVICE_ACCOUNT_EMAIL",
    ]) {
      assert.equal(issuerRevokeHint(name), null, name);
    }
  });
});
