import java.util.Properties

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

// Release signing lives outside the source tree: keystore.properties is
// gitignored and points at keystore/ranchimall-release.jks. Keeping one stable
// key matters — Android treats every signature as a different app, and a
// signed release build (debuggable=false) is also far less likely to trip
// Play Protect than a debug APK.
val keystorePropertiesFile = rootProject.file("keystore.properties")
val keystoreProperties = Properties().apply {
    if (keystorePropertiesFile.exists()) {
        keystorePropertiesFile.inputStream().use { load(it) }
    }
}
val hasReleaseSigning = keystorePropertiesFile.exists()

android {
    namespace = "com.ranchimall.peercloud"
    compileSdk = 36

    defaultConfig {
        applicationId = "com.ranchimall.peercloud"
        // Bare Kit 3 requires Android 10 / API 29.
        minSdk = 29
        targetSdk = 35
        versionCode = 278
        versionName = "0.9.44"

        ndk {
            abiFilters += "arm64-v8a"
        }
    }

    signingConfigs {
        if (hasReleaseSigning) {
            create("release") {
                storeFile = rootProject.file(keystoreProperties.getProperty("storeFile"))
                storePassword = keystoreProperties.getProperty("storePassword")
                keyAlias = keystoreProperties.getProperty("keyAlias")
                keyPassword = keystoreProperties.getProperty("keyPassword")
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            if (hasReleaseSigning) {
                signingConfig = signingConfigs.getByName("release")
            }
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
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.2")
    implementation("com.github.holepunchto.bare-kit-kotlin:bare-kit-kotlin:v0.2.7")
    implementation("org.java-websocket:Java-WebSocket:1.6.0")
}
