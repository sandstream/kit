/**
 * Credentials that issue other credentials (kit-research `artex-divd-incident-and-advisories-vs-kit`,
 * plan item 3). Rotating an OAuth client secret, a GitHub App private key or a cloud
 * service-account key changes the stored value, which is all `kit secrets incident --verify` can
 * prove. Tokens already issued from it keep working until they expire or are revoked: in DIVD's
 * incident, mailbox OAuth tokens were re-issued 9 h after the network was isolated.
 *
 * Detection is by key name only and deliberately narrow: a name that does not match gets no hint,
 * which is the state before this module. Pure; no value is read.
 */

interface IssuerRule {
  test: RegExp;
  kind: string;
  step: string;
}

const RULES: IssuerRule[] = [
  {
    test: /(^|_)CLIENT_SECRET$/,
    kind: "OAuth client secret",
    step:
      "revoke the grants and refresh tokens issued to this client at the provider " +
      "(a GitHub OAuth App: Revoke all user tokens), and end the sessions they opened",
  },
  {
    test: /(^|_)(GITHUB|GH)_APP_(\w+_)?PRIVATE_KEY(_\w+)?$/,
    kind: "GitHub App private key",
    step:
      "delete the old key in the App's settings, revoke the App's user tokens, and suspend its " +
      "installations until installation tokens minted with the old key expire (up to 1 hour)",
  },
  {
    test: /^GOOGLE_APPLICATION_CREDENTIALS(_JSON)?$|(^|_)SERVICE_ACCOUNT(_KEY)?(_JSON)?$|(^|_)(GCP|GCLOUD|GOOGLE)_SA_KEY(_JSON)?$/,
    kind: "cloud service-account key",
    step:
      "delete the old key at the provider, disable the service account until tokens minted " +
      "with it have expired, and review what it did in the provider's audit logs",
  },
];

/**
 * For a key that issues other credentials, the line to print under its rotation command:
 * what rotation does not do, and the step that does. Null for every other key.
 */
export function issuerRevokeHint(name: string): string | null {
  const upper = name.toUpperCase();
  const rule = RULES.find((r) => r.test.test(upper));
  if (!rule) return null;
  return `${rule.kind}: rotating it does not revoke tokens already issued from it; ${rule.step}`;
}
