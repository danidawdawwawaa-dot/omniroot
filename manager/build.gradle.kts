// Top-level build file. Kotlin 2.x requires the Compose compiler to be applied
// as a separate Gradle plugin; it is no longer bundled with AGP or configured
// through composeOptions.
//
// Versions match what scripts/check-compile.sh actually verified: Kotlin 2.2.20
// with compose-compiler-plugin 2.2.20 against the Android 35 platform jar and
// Compose 1.7.5 / Material3 1.3.1 (compose-bom 2024.10.01).
plugins {
    id("com.android.application") version "8.9.1" apply false
    id("org.jetbrains.kotlin.android") version "2.2.20" apply false
    id("org.jetbrains.kotlin.plugin.compose") version "2.2.20" apply false
}

tasks.register<Delete>("clean") {
    delete(rootProject.layout.buildDirectory)
}
