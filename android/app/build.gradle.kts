import java.util.Base64

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

// The Android app deploys the SAME Cloudflare Worker as the desktop app:
// copy worker.js + core.mjs from the repo's worker/ directory into assets.
val copyWorkerAssets = tasks.register<Copy>("copyWorkerAssets") {
    from(rootProject.projectDir.resolve("../worker"))
    include("worker.js", "core.mjs")
    into(layout.buildDirectory.dir("generated/workerAssets"))
}

android {
    namespace = "com.azadnet.app"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.azadnet.app"
        minSdk = 29
        targetSdk = 35
        versionCode = 8
        versionName = "0.3.4"
    }

    // Release signing: CI provides the keystore via env vars. When they are
    // absent (local builds), the release build falls back to debug signing so
    // the build never fails.
    signingConfigs {
        create("release") {
            val ksB64 = System.getenv("AZADNET_KS_B64")
            if (!ksB64.isNullOrBlank()) {
                val ksFile = File(System.getProperty("java.io.tmpdir"), "azadnet-release.keystore")
                ksFile.writeBytes(Base64.getDecoder().decode(ksB64))
                storeFile = ksFile
                storePassword = System.getenv("AZADNET_KS_PASS")
                keyAlias = System.getenv("AZADNET_KEY_ALIAS") ?: "azadnet"
                keyPassword = System.getenv("AZADNET_KEY_PASS") ?: System.getenv("AZADNET_KS_PASS")
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
            signingConfig = signingConfigs.getByName("release").takeIf { it.storeFile != null }
                ?: signingConfigs.getByName("debug")
        }
        debug {
            applicationIdSuffix = ".debug"
        }
    }

    testOptions {
        unitTests.all {
            it.testLogging {
                showStandardStreams = true
                events("passed", "failed")
            }
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }

    sourceSets {
        getByName("main") {
            assets.srcDir(layout.buildDirectory.dir("generated/workerAssets"))
        }
    }

    packaging {
        resources.excludes += "/META-INF/{AL2.0,LGPL2.1}"
    }
}

tasks.named("preBuild") {
    dependsOn(copyWorkerAssets)
}

dependencies {
    implementation(files("libs/hev-socks5-tunnel.aar"))
    val composeBom = platform("androidx.compose:compose-bom:2024.12.01")
    implementation(composeBom)
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("androidx.activity:activity-compose:1.9.3")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.8.7")
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")
    implementation("com.squareup.okhttp3:okhttp:4.12.0")

    debugImplementation("androidx.compose.ui:ui-tooling")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.9.0")
    testImplementation("org.json:json:20240303")
}
