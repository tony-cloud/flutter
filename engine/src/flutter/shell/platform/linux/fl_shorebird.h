#ifndef FLUTTER_SHELL_PLATFORM_LINUX_FL_SHOREBIRD_H_
#define FLUTTER_SHELL_PLATFORM_LINUX_FL_SHOREBIRD_H_

#include <glib-object.h>
#include <string>

#include "flutter/shell/common/shorebird/updater.h"

namespace flutter {

gboolean SetUpShorebird(const char* assets_path,
                        const char* original_aot_path,
                        std::string& patch_path);
shorebird::StartupResult SetUpShorebirdForStartup(
    const char* assets_path,
    const char* original_aot_path,
    std::string& patch_path,
    shorebird::CheckedStartupAttempt& attempt,
    bool* development_fixture = nullptr);
bool LoadLinuxBundledAot(const char* original_aot_path,
                         shorebird::StartupResult startup,
                         const shorebird::CheckedStartupAttempt& attempt,
                         bool development_fixture,
                         const std::function<bool(int)>& load_fd);

}  // namespace flutter

#endif  // FLUTTER_SHELL_PLATFORM_LINUX_FL_SHOREBIRD_H_
