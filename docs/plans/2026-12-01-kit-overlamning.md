# Uppgift: automatisk överlämning mellan agenter

Skriven 1 december 2026. Status: öppen. Gäller kit.

## Bakgrund

Användaren växlar mellan Claude och Codex i samma projekt. Allt som nästa agent
behöver ska finnas där båda läser: `AGENTS.md` som länk till `CLAUDE.md`,
beslut med `kit memory share`, uppgifter i PAL och planer i `docs/plans/`.
Claudes eget minne läser Codex inte (se `2026-12-01-kit-minne-per-kontext.md`).

## Lösning

Byte mellan Claude och Codex, eller till en ny session, ska inte bero på att
någon kommer ihåg att lämna över.

- **Utlösare 1:** Claude Codes hook `PreCompact`, som körs innan kontexten
  komprimeras.
- **Utlösare 2:** varning om att kontots användningsgräns närmar sig. Kontrollera
  först om Claude Code eller Codex ger en sådan signal som en hook eller
  statusraden kan läsa.
- **Kommando:** till exempel `kit handover`:
  1. Agenten skriver en sammanfattning på 2–4 rader.
  2. kit sparar den i PAL, kopplad till projekt och uppgift.
  3. kit skriver en kort överlämningsfil i repot: vad som pågår och nästa steg.
  4. Ingen automatisk commit. kit varnar om ändringar som inte är committade.
- **Mottagare:** nästa agent läser överlämningen via kits hook vid start, i
  både Claude och Codex.

## Relaterade uppgifter

- ctx, verktyget som väljer kontext utifrån mappen: startprogram per kontext.
- `2026-12-01-kit-minne-per-kontext.md`: ett minne per kontext i kit.
- `2026-12-01-kit-overlamning.md`: automatisk överlämning mellan agenter.
