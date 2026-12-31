# Goals

What success is for kit now. A person sets the goals. An agent weighs an idea against them and does
not change them; a pull request that does is the owner's to decide.

Set by the owner, December 2026.

| Goal | Reached when | How it is measured |
|---|---|---|
| kit is not in the way | Fewer than 1 of 100 commands an agent runs is stopped without need | Every stop the trial's testers report, and the refusals in kit's audit log. A person judges whether a stop was needed. |
| It works on every platform it ships to | The Linux, Windows and macOS checks are green | `.github/workflows/ci.yml`, `windows.yml` and `macos.yml`. The macOS job runs only the tests it lists; what it does not run is not proven. |
| It holds outside its own repository | Outside projects have run kit for a month | The trial that started in December 2026, on macOS and Windows |

A needless stop is never fixed by letting a harmful command through. When the two pull apart, the gate
stays closed and the case goes to the owner.

## What kit protects

Ask who is really harmed if the protection fails, not only how sensitive the information is.

| kit protects | The question |
|---|---|
| Control | Who can act as you, move money, or change production? |
| Integrity | Is the data still true? A record changed without anyone noticing can be worse than a leaked one. |
| Continuity | Can you keep working, and recover, when something breaks? That includes when kit itself is gone. |
| People | Some things cannot be changed after a leak: health data, a protected identity, a private conversation. |

A new gate or check names the one it protects. If it protects none of them, do not build it.

## Until the trial ends

- Fix what the testers hit.
- Fix real errors and security holes, each with a test that fails first.
- A new idea waits. Write it down; do not build it.

The owner says when the trial ends and may make an exception.

## What guides a decision

- [`docs/adr`](docs/adr): the decisions already made. `kit adr check` holds the ones that code can hold.
- [ADR-0014](docs/adr/0014-each-area-has-a-decision-owner.md): who decides what.
- [`docs/plans/2026-11-21-direction.md`](docs/plans/2026-11-21-direction.md): the earlier proposed order of
  work. Where it and this page differ, this page holds.
