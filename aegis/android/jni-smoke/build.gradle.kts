// Host-side test of the JNI surface: the app's own Native.kt against
// libaegis_jni.so built for the host (target/debug), on a desktop JVM.
// It checks that every external function's name and signature matches the
// Rust exports and that the Sink callback, panics and refusals behave.
plugins {
    kotlin("jvm") version "2.0.21"
    application
}

kotlin { compilerOptions { jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17) } }
java { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 }

// The app's Native.kt, copied as-is so this test compiles the shipped file.
val nativeKt = tasks.register<Sync>("nativeKt") {
    from("../app/src/main/java/org/continuon/aegis/Native.kt")
    into(layout.buildDirectory.dir("native"))
}

sourceSets {
    main {
        kotlin.srcDir("src")
        kotlin.srcDir(nativeKt)
    }
}

dependencies {
    // org.json as Android itself ships it (AOSP, Apache-2.0), from the
    // Robolectric build of the Android 15 framework; test-only, never shipped.
    implementation("org.robolectric:android-all:15-robolectric-12650502")
}

application {
    mainClass.set("SmokeKt")
    applicationDefaultJvmArgs = listOf("-Djava.library.path=" + rootDir.resolve("../../../target/debug").canonicalPath)
}

// As the app's task: every component the smoke test compiles or runs with,
// checked by run.sh with check_gradle_licences.py --shipped, so a build-tool
// exception (such as the Kotlin compiler's LGPL trove4j) cannot become a
// dependency here either.
tasks.register("shippedComponents") {
    val classpaths = listOf("compileClasspath", "runtimeClasspath").map { configurations.named(it) }
    val out = layout.buildDirectory.file("shipped-components.txt")
    outputs.file(out)
    // A licence gate input: always regenerate, never trust an old list.
    outputs.upToDateWhen { false }
    doLast {
        val ids = classpaths.flatMap { it.get().incoming.resolutionResult.allComponents }
            .mapNotNull { it.id as? org.gradle.api.artifacts.component.ModuleComponentIdentifier }
            .map { "${it.group}:${it.module}:${it.version}" }
            .toSortedSet()
        out.get().asFile.writeText(ids.joinToString("\n", postfix = "\n"))
    }
}
