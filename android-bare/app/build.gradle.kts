plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.ranchimall.peercloud"
    compileSdk = 36

    defaultConfig {
        applicationId = "com.ranchimall.peercloud"
        // Bare Kit 3 requires Android 10 / API 29.
        minSdk = 29
        targetSdk = 35
        versionCode = 15
        versionName = "0.2.5-baseline"

        ndk {
            abiFilters += "arm64-v8a"
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

}

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
    }
}

dependencies {
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.2")
    implementation("com.github.holepunchto.bare-kit-kotlin:bare-kit-kotlin:v0.2.7")
    implementation("org.java-websocket:Java-WebSocket:1.6.0")
}
