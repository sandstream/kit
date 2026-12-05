### Fixed

- **Stack detection lets a JVM repo's sources decide Java, Kotlin or Scala.** In the kit-research
  sweep of 2026-12-04, spring-framework and retrofit were detected as Kotlin: their Groovy
  `build.gradle` applies the Kotlin plugin for a few Kotlin extension modules, and any Kotlin build
  signal decided the language. apache/spark, a Scala repo built with Maven, was detected as Java.
  The source files decide now: the most `.java`, `.kt` or `.scala` files wins, counted by the same
  bounded walk as the source census (`.kts` build scripts are not sources). The build signals
  (Android, a `.kts` build, the Kotlin plugin) decide only when the repo has no JVM source. A Kotlin
  repo whose sources sit below `app/` or another module directory is now read as Kotlin too, where it
  used to fall back to Java.
