// Copyright 2026 The Open Shorebird Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

package com.flutter.gradle

import com.android.build.api.variant.AndroidComponentsExtension
import com.flutter.gradle.tasks.BaseFlutterTask
import com.flutter.gradle.tasks.BaseFlutterTaskHelper
import io.mockk.every
import io.mockk.mockk
import org.gradle.api.GradleException
import org.gradle.api.UnknownDomainObjectException
import org.gradle.api.file.FileCollection
import org.gradle.api.tasks.InputFile
import org.gradle.api.tasks.InputFiles
import org.gradle.api.tasks.Optional
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.process.ExecSpec
import org.gradle.process.ProcessForkOptions
import org.gradle.testfixtures.ProjectBuilder
import java.io.File
import java.nio.file.Files
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlin.io.path.createTempDirectory
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class ShorebirdEngineJarsTest {
    private val hardened = mapOf("SHOREBIRD_SECURITY_PROFILE" to "hardened")

    @Test
    fun `only hardened builds hand engine jars to flutter assemble`() {
        assertTrue(ShorebirdEngineJars.isHardened(hardened))
        assertTrue(ShorebirdEngineJars.isHardened(mapOf("SHOREBIRD_SECURITY_PROFILE" to "hardened-diversified")))
        assertFalse(ShorebirdEngineJars.isHardened(emptyMap()))
        assertFalse(ShorebirdEngineJars.isHardened(mapOf("SHOREBIRD_SECURITY_PROFILE" to "legacy")))
        assertNull(ShorebirdEngineJars.forVariant(mockk(), "debug", "debug", emptyMap()))
        assertNull(ShorebirdEngineJars.forVariant(mockk(), "profile", "profile", emptyMap()))
        assertNull(ShorebirdEngineJars.forVariant(mockk(), "release", "release", emptyMap()))
    }

    @Test
    fun `engine modules are the per-ABI io_flutter jars of the build mode`() {
        assertTrue(ShorebirdEngineJars.isEngineModule("io.flutter", "arm64_v8a_release", "release"))
        assertTrue(ShorebirdEngineJars.isEngineModule("io.flutter", "x86_64_release", "release"))
        assertFalse(ShorebirdEngineJars.isEngineModule("io.flutter", "flutter_embedding_release", "release"))
        assertFalse(ShorebirdEngineJars.isEngineModule("io.flutter", "arm64_v8a_debug", "release"))
        assertFalse(ShorebirdEngineJars.isEngineModule("com.example", "arm64_v8a_release", "release"))
    }

    @Test
    fun `strip tool follows the selected NDK lazily on each supported host`() {
        val project = ProjectBuilder.builder().build()
        val components = mockk<AndroidComponentsExtension<*, *, *>>(relaxed = true)
        project.extensions.add(AndroidComponentsExtension::class.java, "androidComponents", components)
        val ndk = project.objects.directoryProperty()
        every { components.sdkComponents.ndkDirectory } returns ndk
        val mac = ShorebirdEngineJars.stripTool(project, "Mac OS X")
        assertFalse(mac.isPresent)
        ndk.set(project.layout.projectDirectory.dir("selected-ndk"))
        val root = ndk.get().dir("toolchains/llvm/prebuilt")
        assertEquals(root.file("darwin-x86_64/bin/llvm-strip").asFile, mac.get().asFile)
        assertEquals(
            root.file("linux-x86_64/bin/llvm-strip").asFile,
            ShorebirdEngineJars.stripTool(project, "Linux").get().asFile
        )
        assertEquals(
            root.file("windows-x86_64/bin/llvm-strip.exe").asFile,
            ShorebirdEngineJars.stripTool(project, "Windows 11").get().asFile
        )
        assertFailsWith<GradleException> { ShorebirdEngineJars.stripTool(project, "unknown") }
    }

    @Test
    fun `missing strip tool fails before launching flutter assemble`() {
        val jars = listOf(File("/m/arm64.jar"))
        assertFailsWith<GradleException> { ShorebirdEngineJars.environment(jars, null) }
        assertFailsWith<GradleException> { ShorebirdEngineJars.environment(jars, File("/missing/llvm-strip")) }
    }

    @Test
    fun `resolves exactly the engine jars of the variant runtime classpath`() {
        val repository = createTempDirectory("shorebird-maven").toFile()
        try {
            fun publish(module: String): File {
                val directory = File(repository, "io/flutter/$module/1.0.0-abc")
                directory.mkdirs()
                File(directory, "$module-1.0.0-abc.pom").writeText(
                    """
                    <project xmlns="http://maven.apache.org/POM/4.0.0">
                      <modelVersion>4.0.0</modelVersion>
                      <groupId>io.flutter</groupId>
                      <artifactId>$module</artifactId>
                      <version>1.0.0-abc</version>
                    </project>
                    """.trimIndent()
                )
                val jar = File(directory, "$module-1.0.0-abc.jar")
                ZipOutputStream(jar.outputStream()).use {
                    it.putNextEntry(ZipEntry("lib/arm64-v8a/libflutter.so"))
                    it.write(byteArrayOf(0x7f))
                    it.closeEntry()
                }
                return jar
            }
            val project = ProjectBuilder.builder().build()
            project.repositories.maven { url = repository.toURI() }
            for (mode in listOf("debug", "profile", "release")) {
                val engine = publish("arm64_v8a_$mode")
                publish("flutter_embedding_$mode")
                val variant = "free${mode.replaceFirstChar { it.uppercaseChar() }}"
                val configuration = project.configurations.create("${variant}RuntimeClasspath")
                project.dependencies.add(configuration.name, "io.flutter:arm64_v8a_$mode:1.0.0-abc")
                project.dependencies.add(configuration.name, "io.flutter:flutter_embedding_$mode:1.0.0-abc")
                val jars = ShorebirdEngineJars.forVariant(project, variant, mode, hardened)!!
                assertEquals(setOf(engine.canonicalFile), jars.files.map { it.canonicalFile }.toSet())
            }
            assertFailsWith<UnknownDomainObjectException> {
                ShorebirdEngineJars.forVariant(project, "paidRelease", "release", hardened)
            }
        } finally {
            repository.deleteRecursively()
        }
    }

    @Test
    fun `the jars are an optional task input and reach flutter assemble through its environment`() {
        val getter = BaseFlutterTask::class.java.getMethod("getShorebirdEngineJars")
        assertTrue(getter.isAnnotationPresent(InputFiles::class.java))
        assertTrue(getter.isAnnotationPresent(Optional::class.java))

        val stripGetter = BaseFlutterTask::class.java.getMethod("getShorebirdEngineStrip")
        assertTrue(stripGetter.isAnnotationPresent(InputFile::class.java))
        assertTrue(stripGetter.isAnnotationPresent(Optional::class.java))
        assertEquals(PathSensitivity.NONE, stripGetter.getAnnotation(PathSensitive::class.java).value)

        val project = ProjectBuilder.builder().build()
        val strip = project.layout.projectDirectory.file("llvm-strip")
        val objcopy = project.file("llvm-objcopy")
        objcopy.writeText("test")
        objcopy.setExecutable(true)
        if (File.separatorChar == '/') {
            Files.createSymbolicLink(strip.asFile.toPath(), objcopy.toPath())
        } else {
            objcopy.copyTo(strip.asFile)
        }
        val task = mockk<BaseFlutterTask>(relaxed = true)
        val jars = mockk<FileCollection>()
        every { jars.files } returns setOf(File("/m/x86_64.jar"), File("/m/arm64.jar"))
        every { task.sourceDir } returns File("/project")
        every { task.flutterExecutable } returns File("/flutter/bin/flutter")
        every { task.localEngine } returns null
        every { task.localEngineHost } returns null
        every { task.verbose } returns false
        every { task.buildMode } returns "release"
        every { task.deferredComponents } returns false
        every { task.targetPlatformValues } returns listOf("android-arm64")
        every { task.shorebirdEngineJars } returns jars
        every { task.shorebirdEngineStrip } returns project.provider { strip }
        val spec = mockk<ExecSpec>(relaxed = true)
        val environment = mutableMapOf<String, Any>("SHOREBIRD_ANDROID_ENGINE_STRIP" to "/ambient/llvm-strip")
        every { spec.environment(any<Map<String, Any>>()) } answers {
            environment.putAll(firstArg<Map<String, Any>>())
            spec
        }
        every { spec.workingDir(any()) } returns mockk<ProcessForkOptions>()
        BaseFlutterTaskHelper.createExecSpecActionFromTask(task).execute(spec)
        assertEquals(
            mapOf<String, Any>(
                "SHOREBIRD_ANDROID_ENGINE_JARS" to """["/m/arm64.jar","/m/x86_64.jar"]""",
                "SHOREBIRD_ANDROID_ENGINE_STRIP" to strip.asFile.absolutePath
            ),
            environment
        )
    }
}
