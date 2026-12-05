/**
 * kit-research `kit-compatibility-top-repos.md`, Re-run 2026-12-04: spring-framework and retrofit,
 * Java repos, were read as Kotlin. Their Groovy `build.gradle` applies the Kotlin plugin for a few
 * Kotlin extension modules, and that build signal decided the language. apache/spark, a Scala repo
 * built with Maven, was read as Java. The sources decide now.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

import { detectStack } from "./stack-detector.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

function sources(prefix: string, ext: string, n: number): Record<string, string> {
  const files: Record<string, string> = {};
  for (let i = 0; i < n; i++) files[join(prefix, `F${i}${ext}`)] = "";
  return files;
}

async function language(files: Record<string, string>): Promise<string> {
  const dir = mkdtempSync(join(tmpdir(), "kit-detect-jvm-"));
  try {
    for (const [rel, body] of Object.entries(files)) {
      mkdirSync(dirname(join(dir, rel)), { recursive: true });
      writeFileSync(join(dir, rel), body);
    }
    return (await detectStack(dir)).language;
  } finally {
    rmTemp(dir);
  }
}

const GROOVY_WITH_KOTLIN_PLUGIN = "plugins { id 'org.jetbrains.kotlin.jvm' version '2.1.0' }\n";
const KOTLIN_DSL = 'plugins { kotlin("jvm") version "2.1.0" }\n';

describe("detectStack on JVM repos: the sources decide Java, Kotlin or Scala", () => {
  it("reads a Java repo with a few Kotlin extension modules as Java", async () => {
    const files = {
      "build.gradle": GROOVY_WITH_KOTLIN_PLUGIN,
      "settings.gradle": "",
      ...sources(join("core", "src", "main", "java"), ".java", 12),
      ...sources(join("core-kotlin", "src", "main", "kotlin"), ".kt", 2),
    };
    assert.equal(await language(files), "java");
  });

  it("reads a Java repo with a Kotlin DSL build as Java; build scripts are not sources", async () => {
    const files = {
      "build.gradle.kts": KOTLIN_DSL,
      ...sources(join("lib", "src", "main", "java"), ".java", 5),
      ...sources("gradle", ".gradle.kts", 8),
    };
    assert.equal(await language(files), "java");
  });

  it("reads a Maven-built Scala repo as Scala, and a Java repo with some Scala as Java", async () => {
    const scala = {
      "pom.xml": "<project/>",
      ...sources(join("core", "src", "main", "scala"), ".scala", 7),
      ...sources(join("launcher", "src", "main", "java"), ".java", 3),
    };
    assert.equal(await language(scala), "scala");
    const java = {
      "pom.xml": "<project/>",
      ...sources(join("core", "src", "main", "java"), ".java", 7),
      ...sources(join("table", "src", "main", "scala"), ".scala", 3),
    };
    assert.equal(await language(java), "java");
  });

  it("still reads a Kotlin repo as Kotlin, and a source-less Kotlin build too", async () => {
    const kotlin = {
      "build.gradle": "",
      ...sources(join("app", "src", "main", "kotlin"), ".kt", 9),
      ...sources(join("app", "src", "test", "java"), ".java", 2),
    };
    assert.equal(await language(kotlin), "kotlin");
    assert.equal(await language({ "build.gradle.kts": KOTLIN_DSL }), "kotlin");
    assert.equal(await language({ "pom.xml": "<project/>" }), "java");
  });
});
