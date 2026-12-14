plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.ranchimall.peercloud"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.ranchimall.peercloud"
        minSdk = 26
        targetSdk = 35
        versionCode = 1
        versionName = "0.1.0"

        // nodejs-mobile ships these ABIs; x86_64 is for the emulator.
        ndk {
            abiFilters += listOf("arm64-v8a", "x86_64")
        }

        externalNativeBuild {
            cmake {
                arguments += "-DANDROID_STL=c++_shared"
            }
        }
    }

    externalNativeBuild {
        cmake {
            path = file("CMakeLists.txt")
        }
    }

    // libnode.so lives outside src/main/jniLibs; package it from app/libnode/bin.
    sourceSets["main"].jniLibs.srcDirs("libnode/bin")

    buildTypes {
        release {
            isMinifyEnabled = false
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

/**
 * Fail with an actionable message instead of a mysterious missing-asset build.
 * Run these once on a machine with Node:
 *
 *   node android/scripts/prepare-node-project.mjs
 *
 * and copy the nodejs-mobile include/ + bin/ folders into app/libnode/.
 */
val checkNodeProject by tasks.registering {
    doLast {
        val main = file("src/main/assets/nodejs-project/main.js")
        if (!main.exists()) {
            throw GradleException(
                "Missing app/src/main/assets/nodejs-project/main.js. " +
                    "Run: node android/scripts/prepare-node-project.mjs"
            )
        }

        for (abi in listOf("arm64-v8a", "x86_64")) {
            val lib = file("libnode/bin/$abi/libnode.so")
            if (!lib.exists()) {
                throw GradleException(
                    "Missing app/libnode/bin/$abi/libnode.so. " +
                        "Download nodejs-mobile's Android build and copy include/ and bin/ into app/libnode/."
                )
            }
        }
    }
}

tasks.named("preBuild") {
    dependsOn(checkNodeProject)
}
