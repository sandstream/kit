# Uppgift: ett minne per kontext i kit

Skriven 1 december 2026. Status: öppen. Gäller både ctx och kit.

Beslutet om anonymiserade lärdomar från kunduppdrag gäller också här.

## Läget 1 december 2026

- kit sparar alla samtal i en gemensam databas, `~/.kit/memory.db`.
  `kit memory search --global` söker i alla projekt.
- kit läser bara samtal från `~/.claude/projects`, eller från
  `KIT_CLAUDE_DIR`. Det står i `dist/memory/parser.js`, funktionen
  `getClaudeProjectsDir`.
- ctx sätter `CLAUDE_CONFIG_DIR` per kontext. Samtal i en kontext med eget
  konto hamnar därför i `~/.workctx/<kontext>/claude/projects`, och kit läser
  dem inte. Isoleringen är en slump. kit är inte byggt för den.
- Kontexter som använder `~/.claude` hamnar alla i samma databas. Samtal om en
  kund kan alltså hittas från en session för en annan kund.
- kit har redan variablerna `KIT_MEMORY_DB`, `KIT_MEMORY_DIR`,
  `KIT_CLAUDE_DIR` och `KIT_CODEX_DIR`. Ingen har provat att alla vägar
  använder dem: hooks, MCP och sökningen.

## Krav

1. **Ett minne per kontext.** Varje kontext får en egen databas, till exempel
   `~/.workctx/<kontext>/kit/memory.db`.
2. **Rätt källor.** kit läser samtal från kontextens `CLAUDE_CONFIG_DIR` och
   `CODEX_HOME`.
3. **Radering per kund.** När ett uppdrag slutar ska det räcka att ta bort
   kontextens mapp. Ingenting från kunden får finnas kvar i en gemensam databas.
4. **Ingen sökning över kontextgränser.** `--global` söker bara inom den
   aktuella kontexten.
5. **Delat minne i teamet.** Det delade minnet (`.kit/shared/memory.jsonl`)
   följer repot och påverkas inte. Det är redan per repo.

## Väg

- **Kort sikt, i ctx:** ctx sätter `KIT_MEMORY_DB`, `KIT_CLAUDE_DIR` och
  `KIT_CODEX_DIR` per kontext, på samma sätt som `CLAUDE_CONFIG_DIR`. Prova
  först att hooks, MCP, indexering och sökning använder variablerna.
- **Lång sikt, i kit:** skriv in kraven ovan i fas 2 och 3 i
  `docs/plans/2026-11-03-kit-modules-plan.md` i kit-repot. Planen säger i dag
  att den befintliga databasen ska bevaras. Uppdelningen per kontext kräver
  därför ett granskat beslut och en flytt av befintliga data.
- **Befintliga data:** den gemensamma databasen innehåller redan samtal från
  flera kontexter. Bestäm om de ska delas upp per kontext eller ligga kvar.

## Claudes minnesfiler till Codex

kit läser Claudes sessioner (`projects/*.jsonl`) men inte Claudes egna
minnesfiler (`projects/<projekt>/memory/*.md`). Det kontrollerades i kits kod
1 december 2026. Minnesfilerna är Claudes sammanfattning av vad som gäller,
och Codex ser dem inte.

1. kit läser Claudes minnesfiler per projekt och indexerar dem som en egen typ,
   skild från samtal.
2. kit läser från kontextens `CLAUDE_CONFIG_DIR`, inte bara `~/.claude`.
3. Codex hook vid start visar projektets minnesfiler, inte bara sökträffar.
4. När Claude ändrar eller tar bort en minnesfil följer kit med.

Passar i fas 3 av kits plan för moduler, där importen blir adaptrar.

## Varför

En konsult arbetar för flera kunder. En kund kan ge konsulten ett eget
Claude-konto, eller låta arbetet gå genom konsultbolagets konto. I båda fallen
måste kundens data kunna hållas åtskild och raderas per kund. Ett avtal om
personuppgifter gäller ett abonnemang i taget.

## Relaterade uppgifter

- ctx, verktyget som väljer kontext utifrån mappen: startprogram per kontext.
- `2026-12-01-kit-minne-per-kontext.md`: ett minne per kontext i kit.
- `2026-12-01-kit-overlamning.md`: automatisk överlämning mellan agenter.
