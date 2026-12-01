// Copyright 2014 The Flutter Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

package com.flutter.gradle

import org.gradle.api.Project
import org.gradle.api.initialization.Settings
import org.gradle.api.internal.GradleInternal
import java.io.File

internal object ShorebirdAndroidMaven {
    fun configure(settings: Settings, flutterRoot: File) {
        settings.apply {
            from(flutterRoot.resolve("packages/flutter_tools/gradle/shorebird_android_maven.gradle"))
        }
    }

    fun configure(project: Project, flutterRoot: File): Map<*, *>? {
        // Module projects and older Android settings can apply only the project plugin.
        configure((project.gradle as GradleInternal).settings, flutterRoot)
        val extras = project.gradle.extensions.extraProperties
        return if (extras.has("shorebirdAndroidMaven")) {
            extras.get("shorebirdAndroidMaven") as Map<*, *>
        } else {
            null
        }
    }
}
