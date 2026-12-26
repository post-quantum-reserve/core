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

// The app's own files, copied as-is so this test compiles what ships. Vault.kt
// needs the Android Keystore, so src/Vault.kt stands in for it, and src/Ui.kt
// writes down what a screen says instead of drawing it.
val nativeKt = tasks.register<Sync>("nativeKt") {
    from("../app/src/main/java/org/continuon/aegis") { include("Native.kt", "ElectrumLink.kt", "CoverGuard.kt", "SealedFile.kt", "Aegis.kt", "ChainSync.kt", "TrezorRun.kt", "Amounts.kt", "PickedFile.kt", "SummaryView.kt") }
    into(layout.buildDirectory.dir("native"))
}

// The promise machine (promises/README.md) also runs the real Vault.kt. Only
// the clock differs: it reads the machine's.
val promisesKt = tasks.register<Sync>("promisesKt") {
    from("../app/src/main/java/org/continuon/aegis") { include("Native.kt", "ElectrumLink.kt", "SealedFile.kt", "Aegis.kt", "ChainSync.kt", "Vault.kt") }
    into(layout.buildDirectory.dir("promises"))
    val clock = "System.currentTimeMillis()"
    val mine = "promises.Clock.millis()"
    filter { it.replace(clock, mine) }
    doLast {
        // A second place that reads the clock needs a look: is it the machine's too?
        val n = destinationDir.walk().filter { it.isFile }.sumOf { it.readText().split(mine).size - 1 }
        if (n != 1) throw GradleException("The app reads the clock in $n places, expected 1 (Aegis.now).")
    }
}

sourceSets {
    main {
        kotlin.srcDir("src")
        kotlin.srcDir(nativeKt)
    }
    create("promises") {
        kotlin.srcDir("promises")
        kotlin.srcDir(promisesKt)
    }
}

dependencies {
    // org.json as Android itself ships it (AOSP, Apache-2.0), from the
    // Robolectric build of the Android 15 framework; test-only, never shipped.
    implementation("org.robolectric:android-all:15-robolectric-12650502")
    "promisesImplementation"("org.robolectric:android-all:15-robolectric-12650502")
}

application {
    mainClass.set("SmokeKt")
    applicationDefaultJvmArgs = listOf(
        "-Djava.library.path=" + rootDir.resolve("../../../target/debug").canonicalPath,
        // The regtest chain of aegis-chain's tests, and run.sh's throwaway certificates.
        "-Daegis.fixture=" + rootDir.resolve("../../../crates/aegis-chain/tests/data/regtest_server.json").canonicalPath,
        // A payment and a software Trezor's replies, written by aegis-jni's Rust tests.
        "-Daegis.trezor=" + rootDir.resolve("../../../crates/aegis-jni/tests/data/trezor_payment.json").canonicalPath,
        // Files that older versions of the app saved (#725).
        "-Daegis.saved=" + rootDir.resolve("../../../crates/aegis-jni/tests/data/saved").canonicalPath,
        "-Daegis.app=" + rootDir.resolve("../app/src/main/java").canonicalPath,
        "-Daegis.tls=" + rootDir.resolve("build/tls").canonicalPath,
    )
}

// Writes the class path, so that run.sh can start several machines at once.
tasks.register("promisesPath") {
    val path = sourceSets["promises"].runtimeClasspath
    val out = layout.buildDirectory.file("promises-path.txt")
    dependsOn("promisesClasses")
    inputs.files(path)
    outputs.file(out)
    doLast { out.get().asFile.writeText(path.asPath) }
}

// As the app's task: every component the smoke test compiles or runs with,
// checked by run.sh with check_gradle_licences.py --shipped, so a build-tool
// exception (such as the Kotlin compiler's LGPL trove4j) cannot become a
// dependency here either.
tasks.register("shippedComponents") {
    val classpaths = listOf("compileClasspath", "runtimeClasspath", "promisesCompileClasspath", "promisesRuntimeClasspath").map { configurations.named(it) }
    val out = layout.buildDirectory.file("shipped-components.txt")
    outputs.file(out)
    // A licence gate input: always regenerate, never trust an old list.
    outputs.upToDateWhen { false }
    doLast {
        // Only Maven components are checked against deny.toml, so anything
        // else on these classpaths (a local jar, another project) fails here
        // rather than reaching the APK unchecked.
        val ids = sortedSetOf<String>()
        for (c in classpaths) {
            val conf = c.get()
            val local = conf.allDependencies.withType(org.gradle.api.artifacts.FileCollectionDependency::class.java)
            if (local.isNotEmpty()) {
                throw GradleException("${conf.name}: file dependencies bypass the licence gate; use a verified Maven component.")
            }
            val result = conf.incoming.resolutionResult
            for (comp in result.allComponents) {
                if (comp == result.root) continue
                val id = comp.id as? org.gradle.api.artifacts.component.ModuleComponentIdentifier
                    ?: throw GradleException("${conf.name}: ${comp.id.displayName} is not a Maven component; the licence gate checks only those.")
                ids += "${id.group}:${id.module}:${id.version}"
            }
        }
        out.get().asFile.writeText(ids.joinToString("\n", postfix = "\n"))
    }
}
