// Top-level build file. Kotlin 2.x requires the Compose compiler to be applied
// as a separate Gradle plugin; it is no longer bundled with AGP or configured
// through composeOptions.
plugins {
    id("com.android.application") version "8.7.3" apply false
    id("org.jetbrains.kotlin.android") version "2.0.21" apply false
    id("org.jetbrains.kotlin.plugin.compose") version "2.0.21" apply false
}

tasks.register<Delete>("clean") {
    delete(rootProject.layout.buildDirectory)
}
