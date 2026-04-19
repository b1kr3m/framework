plugins {
    kotlin("jvm") version "1.9.24"
    id("com.gradleup.shadow") version "8.3.6"
}

group = "dev.recon"
version = "0.1.0"

repositories {
    mavenCentral()
}

dependencies {
    // Burp Suite Montoya API — compileOnly because Burp provides it at runtime
    compileOnly("net.portswigger.burp.extensions:montoya-api:2026.4")

    // JSON serialization for structured logging
    implementation("com.google.code.gson:gson:2.11.0")

    // Testing
    testImplementation(kotlin("test"))
    testImplementation("net.portswigger.burp.extensions:montoya-api:2026.4")
}

kotlin {
    jvmToolchain(21)
}

tasks.test {
    useJUnitPlatform()
}

// shadowJar bundles all dependencies into a single JAR for Burp
tasks.shadowJar {
    archiveBaseName.set("recon-framework")
    archiveClassifier.set("")
    archiveVersion.set(version.toString())

    // Minimize to reduce JAR size — only include classes actually used
    minimize()
}

// Default build task produces the fat JAR
tasks.build {
    dependsOn(tasks.shadowJar)
}
