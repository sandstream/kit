/**
 * An MCP server URL as kit prints it in a finding: the scheme, host, port and path stay, so a
 * reader can tell which server is meant and whether it is on this machine, and the parts that
 * carry a credential are masked.
 *
 * kit-research `turnstone-vs-kit`: `kit agent-audit` masked a `?token=` value in its secrets row
 * ("Masked example token=…0001") and then printed the same URL whole in the `loopback MCP over
 * http` row of the same run, with `user:password@` and the query value in it. A local agent app
 * hands out its MCP endpoint as `http://127.0.0.1:<port>/mcp/<64 hex>`, where the path segment is
 * the credential, and that was printed whole as well. The output goes to agent transcripts and CI
 * logs, so a finding about a server must not hold the key to it.
 *
 * Masked: the user and password, every query value, a fragment, and a path segment that looks like
 * a capability (24 or more characters of letters, digits, `-` and `_`, with a digit in it). Each
 * masked value keeps its last four characters, as `findSecrets` previews do. Pure.
 */

/** A path segment long and random enough to be a capability token rather than a name. */
const CAPABILITY_SEGMENT = /^(?=[A-Za-z0-9_-]*\d)[A-Za-z0-9_-]{24,}$/;

function mask(value: string): string {
  return value.length > 4 ? `…${value.slice(-4)}` : "…";
}

function maskedPath(path: string): string {
  return path
    .split("/")
    .map((s) => (CAPABILITY_SEGMENT.test(s) ? mask(s) : s))
    .join("/");
}

function maskedQuery(query: string): string {
  return query
    .split("&")
    .map((pair) => {
      const eq = pair.indexOf("=");
      return eq === -1 ? pair : `${pair.slice(0, eq + 1)}${mask(pair.slice(eq + 1))}`;
    })
    .join("&");
}

/** The URL with its credential parts masked; a string that is not a URL is masked whole. */
export function displayMcpUrl(raw: string): string {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return mask(raw);
  }
  const auth = url.username || url.password ? "…@" : "";
  const query = url.search ? `?${maskedQuery(url.search.slice(1))}` : "";
  const fragment = url.hash ? "#…" : "";
  return `${url.protocol}//${auth}${url.host}${maskedPath(url.pathname)}${query}${fragment}`;
}
