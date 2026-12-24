plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "org.continuon.aegis"
    compileSdk = 35

    defaultConfig {
        applicationId = "org.continuon.aegis"
        minSdk = 30
        targetSdk = 35
        versionCode = 1
        versionName = "0.1.0"
        ndk {
            // libaegis_jni.so is built by cargo before Gradle runs
            // (see README.md); these are the ABIs the workflow builds.
            abiFilters += listOf("arm64-v8a", "x86_64")
        }
    }

    buildTypes {
        getByName("debug") {
            isDebuggable = true
            // A separate application id, so it never replaces a release build.
            applicationIdSuffix = ".debug"
            versionNameSuffix = "-debug"
            manifestPlaceholders["appLabel"] = "Aegis debug"
        }
        getByName("release") {
            // Unsigned: the release key never touches a build machine
            // (README.md, "Release build"). No R8: the APK holds the code
            // the compiler emitted, one tool fewer between it and the source.
            isMinifyEnabled = false
            manifestPlaceholders["appLabel"] = "Aegis"
            // No git revision or checkout state in the APK.
            vcsInfo.include = false
        }
    }

    // AGP would add a block encrypted to Google, which nobody else can check.
    dependenciesInfo {
        includeInApk = false
        includeInBundle = false
    }

    // build.sh has cargo strip the library with the pinned toolchain; AGP
    // would use whichever NDK it finds.
    packaging {
        jniLibs.keepDebugSymbols += "**/*.so"
    }

    // The release lint task resolves a separate tool tree that
    // gradle/verification-metadata.xml does not list.
    lint {
        checkReleaseBuilds = false
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }
}

dependencies {
    // ZXing core (Apache-2.0): QR decoding from camera frames and QR encoding
    // for the animated display. No other third-party library.
    implementation("com.google.zxing:core:3.5.3")
}

// The Maven components the app's code compiles against or packs into the APK
// (both build types' classpaths), one group:name:version
// per line, for scripts/check_gradle_licences.py --shipped: these must be on
// the deny.toml allowlist outright, with no build-tool exception.
tasks.register("shippedComponents") {
    val classpaths = listOf(
        "debugCompileClasspath", "debugRuntimeClasspath",
        "releaseCompileClasspath", "releaseRuntimeClasspath",
    ).map { configurations.named(it) }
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
