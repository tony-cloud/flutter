// Warms Gradle's dependency cache for Android builds. AndroidMavenArtifacts
// supplies the standalone project's settings and the selected Flutter SDK.
val flutterRoot = file(providers.gradleProperty("flutter-root").get())
val extras = gradle.extensions.extraProperties
val verifiedMaven = if (extras.has("shorebirdAndroidMaven")) {
    extras.get("shorebirdAndroidMaven") as Map<*, *>
} else {
    null
}

val localVersion = if (verifiedMaven == null) {
    "1.0.0-${flutterRoot.resolve("bin/cache/engine.stamp").readText().trim()}"
} else {
    null
}
val releaseVersion = (verifiedMaven?.get("releaseVersion") as String?) ?: localVersion!!
val officialVersion = (verifiedMaven?.get("officialVersion") as String?) ?: localVersion!!

repositories {
    google()
    mavenCentral()
    if (verifiedMaven == null) {
        val realm = flutterRoot.resolve("bin/cache/engine.realm").readText().trim()
        val storageUrl = System.getenv("FLUTTER_STORAGE_BASE_URL") ?: "https://storage.googleapis.com"
        maven {
            url = uri(
                if (storageUrl.trimEnd('/').endsWith("/download.flutter.io")) storageUrl
                else "${storageUrl.trimEnd('/')}/${if (realm.isEmpty()) "" else "$realm/"}download.flutter.io"
            )
        }
    }
}

val engineModules = listOf("flutter_embedding", "armeabi_v7a", "arm64_v8a", "x86_64")
val engineConfigurations = mapOf(
    "release" to releaseVersion,
    "profile" to officialVersion,
    "debug" to officialVersion
).map { (mode, version) ->
    val configuration = configurations.create("flutter${mode.replaceFirstChar { it.uppercase() }}") {
        isCanBeConsumed = false
    }
    val modules = if (mode == "debug") engineModules + "x86" else engineModules
    modules.forEach { module ->
        dependencies.add(configuration.name, "io.flutter:${module}_$mode:$version")
    }
    configuration
}

val engineFiles = files(engineConfigurations)
tasks.register("resolveDependencies") {
    inputs.files(engineFiles)
    doLast {
        engineFiles.forEach { logger.info("Resolved $it") }
    }
}
