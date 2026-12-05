### Fixed

- **Stack detection reads a Java repo as Java when its build applies the Kotlin plugin.**
  spring-framework and retrofit were detected as Kotlin in the kit-research sweep of 2026-12-04:
  their Groovy `build.gradle` applies the Kotlin plugin for a few Kotlin extension modules, and any
  Kotlin build signal decided the language. The source files decide now: more `.kt` than `.java`
  files is Kotlin, counted by the same bounded walk as the source census (`.kts` build scripts are
  not sources). The build signals (Android, a `.kts` build, the Kotlin plugin) decide only when the
  repo has no JVM source. A Kotlin repo whose sources sit below `app/` or another module directory
  is now read as Kotlin too, where it used to fall back to Java.
