/** The shape of the fixture in kit-research `keeping-score-code-health-vs-kit` §3. */
export const DEEP_FIXTURE = `export function deep(a: number, b: number[], c: boolean, d: number, e: boolean, f: boolean) {
  if (a > 0) {
    for (const x of b) {
      if (c) {
        while (d > x) {
          if (e) {
            if (f) d -= 1;
          }
          d -= 1;
        }
      }
    }
  }
  return d;
}
`;
