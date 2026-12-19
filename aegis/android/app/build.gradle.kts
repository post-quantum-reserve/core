plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "org.continuon.aegis"
    compileSdk = 35

    defaultConfig {
        // Debug app only: a separate application id so it never replaces a
        // release build, and no INTERNET permission (see AndroidManifest.xml).
        applicationId = "org.continuon.aegis.debug"
        minSdk = 30
        targetSdk = 35
        versionCode = 1
        versionName = "0.1.0-debug"
        ndk {
            // libaegis_jni.so is built by cargo before Gradle runs
            // (see README.md); these are the ABIs the workflow builds.
            abiFilters += listOf("arm64-v8a", "x86_64")
        }
    }

    buildTypes {
        getByName("debug") {
            isDebuggable = true
        }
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
