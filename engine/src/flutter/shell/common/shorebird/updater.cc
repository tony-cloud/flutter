// Copyright 2013 The Flutter Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "flutter/shell/common/shorebird/updater.h"

#include "flutter/common/settings.h"

#include <algorithm>
#include <utility>

#include "flutter/fml/build_config.h"
#include "flutter/fml/logging.h"

#if !FML_OS_WIN
#include <unistd.h>
#endif

#if SHOREBIRD_PLATFORM_SUPPORTED
#include "flutter/shell/common/shorebird/shorebird_installation_key_provider.h"
#include "third_party/updater/library/include/updater_admission.h"
#include "third_party/updater/library/include/updater_engine.h"
#endif

namespace flutter {
namespace shorebird {

namespace {
#if SHOREBIRD_SECURITY_DIVERSIFIED
#if !SHOREBIRD_SECURITY_HARDENED
#error "SHOREBIRD_SECURITY_DIVERSIFIED requires SHOREBIRD_SECURITY_HARDENED"
#endif
// Contract v3 (P5): hardened plus a release-specific bytecode opcode map.
constexpr char kEngineSecurityProfile[] = "hardened-diversified";
#elif SHOREBIRD_SECURITY_HARDENED
constexpr char kEngineSecurityProfile[] = "hardened";
#else
constexpr char kEngineSecurityProfile[] = "legacy";
#endif

constexpr bool SameProfile(const char* a, const char* b) {
  while (*a != '\0' && *a == *b) {
    ++a;
    ++b;
  }
  return *a == *b;
}

// Contract v3 knows exactly three compiled profiles; GN asserts the same.
static_assert(SameProfile(kEngineSecurityProfile, "legacy") ||
                  SameProfile(kEngineSecurityProfile, "hardened") ||
                  SameProfile(kEngineSecurityProfile, "hardened-diversified"),
              "unknown compiled Shorebird security profile");

thread_local std::string last_init_integrity_failure;

#if SHOREBIRD_PLATFORM_SUPPORTED
ShorebirdMacOSResourceLocator MacOSResourceLocator(
    const MacOSPolicyResource& resource) {
  const auto span = [](const std::string& path) {
    return ShorebirdPathBytes{reinterpret_cast<const uint8_t*>(path.data()),
                              path.size()};
  };
  return {span(resource.owner_bundle), span(resource.executable),
          span(resource.yaml)};
}

StartupResult FromAdmissionResult(ShorebirdAdmissionResult result) {
  switch (result) {
    case ShorebirdAdmissionAdmitted:
      return StartupResult::kAdmitted;
    case ShorebirdAdmissionIntegrityRefused:
      return StartupResult::kIntegrityRefused;
    case ShorebirdAdmissionIncompatible:
      return StartupResult::kIncompatible;
    case ShorebirdAdmissionConfigurationRefused:
      return StartupResult::kConfigurationRefused;
  }
  return StartupResult::kIntegrityRefused;
}

StartupResult ReadAdmissionResult(ShorebirdAdmissionResult result) {
  auto converted = FromAdmissionResult(result);
  if (converted == StartupResult::kIntegrityRefused) {
    last_init_integrity_failure = shorebird_last_admission_status();
    FML_LOG(ERROR) << "Shorebird installed policy refused ("
                   << last_init_integrity_failure
                   << "). Reinstall the app "
                      "from its original source.";
  }
  return converted;
}
#endif
}  // namespace

const char* EngineSecurityProfile() {
  return kEngineSecurityProfile;
}

bool BindAndroidInstalledSigners(const uint8_t* digests, size_t signer_count) {
#if SHOREBIRD_SECURITY_HARDENED && FML_OS_ANDROID && \
    SHOREBIRD_PLATFORM_SUPPORTED
  return shorebird_bind_android_signers(digests, signer_count);
#else
  return true;
#endif
}

bool BindLinuxInstallPaths(const std::string& yaml,
                           const std::string& original_aot,
                           const std::string& scope) {
#if SHOREBIRD_SECURITY_HARDENED && FML_OS_LINUX && SHOREBIRD_PLATFORM_SUPPORTED
  return shorebird_bind_linux_install_paths(
      yaml.c_str(), original_aot.c_str(),
      scope.empty() ? nullptr : scope.c_str(), nullptr);
#else
  return true;
#endif
}

int OpenLinuxBundledBase() {
#if SHOREBIRD_SECURITY_HARDENED && FML_OS_LINUX && SHOREBIRD_PLATFORM_SUPPORTED
  return shorebird_open_linux_bundled_base();
#else
  return -1;
#endif
}

int OpenAdmittedLinuxBase() {
#if SHOREBIRD_SECURITY_HARDENED && FML_OS_LINUX && SHOREBIRD_PLATFORM_SUPPORTED
  return shorebird_open_admitted_linux_base();
#else
  return -1;
#endif
}

std::string PreparedSourceIdentity(uint64_t selection_id) {
  std::string identity(1, 'S');
  for (int shift = 56; shift >= 0; shift -= 8) {
    identity.push_back(static_cast<char>(selection_id >> shift));
  }
  return identity;
}

PreparedBootSource::PreparedBootSource(Kind kind,
                                       uint64_t selection_id,
                                       uint64_t patch_number,
                                       uint64_t image_size,
                                       int fd,
                                       std::string path,
                                       std::shared_ptr<const uint8_t> memory,
                                       std::string verified_selection_json)
    : kind_(kind),
      selection_id_(selection_id),
      patch_number_(patch_number),
      image_size_(image_size),
      fd_(fd),
      path_(std::move(path)),
      memory_(std::move(memory)),
      verified_selection_json_(std::move(verified_selection_json)) {}

PreparedBootSource::~PreparedBootSource() {
#if !FML_OS_WIN
  if (fd_ >= 0) {
    close(fd_);
  }
#endif
}

int PreparedBootSource::TakeFD() {
  int fd = fd_;
  fd_ = -1;
  return fd;
}

// Static member definitions
class CheckedStartupState {
  friend class Updater;

  enum class Admission { kUnarmed, kPending, kAdmitted, kRefused };
  struct Source {
    bool bundled_base;
    std::string identity;

    bool operator==(const Source&) const = default;
  };

  Admission admission_ = Admission::kUnarmed;
  bool consuming_ = false;
  std::optional<Source> confirmed_source_;
  bool ios_aot_link_ = false;
  std::optional<AotLinkActivation> aot_link_;
};

std::unique_ptr<Updater> Updater::instance_;
std::mutex Updater::instance_mutex_;
std::mutex Updater::prepared_load_mutex_;
std::atomic<uint64_t> Updater::loaded_selection_id_{0};
std::mutex Updater::startup_mutex_;
CheckedStartupAttempt Updater::current_startup_;
std::atomic<bool> Updater::prepared_sources_{false};
std::atomic<uint32_t> Updater::required_selection_protocol_{1};
std::atomic<bool> Updater::prepared_recovery_failed_{false};
std::atomic<bool> Updater::launch_started_{false};
std::atomic<bool> Updater::launch_completed_{false};
std::atomic<bool> Updater::launch_report_finished_{false};
std::atomic<bool> Updater::initialized_{false};
std::atomic<bool> Updater::update_thread_started_{false};

Updater& Updater::Instance() {
  std::lock_guard<std::mutex> lock(instance_mutex_);
  if (!instance_) {
#if SHOREBIRD_PLATFORM_SUPPORTED
    instance_ = std::make_unique<RealUpdater>();
#else
    instance_ = std::make_unique<NoOpUpdater>();
#endif
  }
  return *instance_;
}

void Updater::SetInstanceForTesting(std::unique_ptr<Updater> instance) {
  std::lock_guard<std::mutex> lock(instance_mutex_);
  instance_ = std::move(instance);
}

void Updater::ResetInstanceForTesting() {
  std::lock_guard<std::mutex> lock(instance_mutex_);
  instance_.reset();
}

void Updater::ResetLaunchStateForTesting() {
  loaded_selection_id_.store(0);
  prepared_sources_.store(false);
  required_selection_protocol_.store(1);
  {
    std::lock_guard<std::mutex> lock(startup_mutex_);
    current_startup_.reset();
  }
  prepared_recovery_failed_.store(false);
  launch_started_.store(false);
  launch_completed_.store(false);
  launch_report_finished_.store(false);
  initialized_.store(false);
  update_thread_started_.store(false);
}

const std::string& Updater::last_init_integrity_failure() const {
  return ::flutter::shorebird::last_init_integrity_failure;
}

StartupResult Updater::AdmitInstalledYaml(const std::string& yaml) {
  ::flutter::shorebird::last_init_integrity_failure.clear();
  if (UpdaterSecurityProfile() != EngineSecurityProfile()) {
    ::flutter::shorebird::last_init_integrity_failure = "profile_mismatch";
    return StartupResult::kIntegrityRefused;
  }
  return StartupResult::kAdmitted;
}

StartupResult Updater::InitFailureResult() const {
#if SHOREBIRD_SECURITY_HARDENED
  auto status = IntegrityStatus();
  if (status != "ok" && status != "not_checked") {
    ::flutter::shorebird::last_init_integrity_failure = std::move(status);
    return StartupResult::kIntegrityRefused;
  }
#endif
  return StartupResult::kConfigurationRefused;
}

bool Updater::Init(const AppConfig& config) {
  return InitForStartup(config) == StartupResult::kAdmitted;
}

bool Updater::DoInitWithHost(const AppConfig& config,
                             const EstablishShorebirdHost& establish_host) {
  uint8_t fingerprint[32];
  if (establish_host && establish_host(config.release_scope_json,
                                       fingerprint) != HostReadiness::kReady) {
    RecordConfigurationRefusal();
    return false;
  }
  return DoInit(config);
}

uint32_t CompiledSelectionProtocol(std::string_view yaml) {
  constexpr std::string_view marker = "selection_protocol:";
  uint32_t protocol = 1;
  bool found = false;
  while (!yaml.empty()) {
    const auto end = yaml.find('\n');
    const auto line = yaml.substr(0, end);
    yaml = end == std::string_view::npos ? std::string_view()
                                        : yaml.substr(end + 1);
    if (!line.starts_with(marker)) {
      continue;
    }
    if (found) {
      return 0;
    }
    found = true;
    auto value = line.substr(marker.size());
    const auto begin = value.find_first_not_of(" \t\r");
    if (begin == std::string_view::npos) {
      return 0;
    }
    value = value.substr(begin, value.find_last_not_of(" \t\r") - begin + 1);
    if (value.size() == 3 && value.front() == value.back() &&
        (value.front() == '"' || value.front() == '\'')) {
      value = value.substr(1, 1);
    }
    if (value.size() != 1 || value.front() < '1' || value.front() > '3') {
      return 0;
    }
    protocol = value.front() - '0';
  }
  return protocol;
}

StartupResult Updater::InitForStartup(
    const AppConfig& config,
    const EstablishShorebirdHost& establish_host) {
  const auto admission =
      config.macos_resource
          ? AdmitInstalledMacOSYaml(config.yaml_config, *config.macos_resource)
          : AdmitInstalledYaml(config.yaml_config);
  const auto attempt =
      config.startup_attempt ? config.startup_attempt : NewStartupAttempt();
  TrackRawAdmission(attempt, admission);
  if (admission != StartupResult::kAdmitted) {
    return admission;
  }
  const auto protocol = CompiledSelectionProtocol(config.yaml_config);
  if (RequiresPreparedSelection() || config.max_native_image_bytes != 0 ||
      protocol != 1 || config.UsesPreparedSelection()) {
    RequireCheckedStartup(attempt);
  }
  // A later engine may correct the checked scope with a fresh attempt, but
  // cannot choose a weaker route after an admitted protocol declaration.
  if (protocol != 1) {
    RequireSelectionProtocol(attempt, protocol);
  }
  if (config.max_native_image_bytes != 0 || config.UsesPreparedSelection()) {
    RequirePreparedBootSource(attempt);
  }
  if (protocol == 0 || config.selection_protocol != protocol ||
      protocol < required_selection_protocol_.load()) {
    RecordConfigurationRefusal();
    return FinishCheckedStartup(attempt, StartupResult::kConfigurationRefused);
  }
  {
    std::lock_guard<std::mutex> lock(startup_mutex_);
    if (current_startup_ &&
        (attempt != current_startup_ ||
         attempt->admission_ == CheckedStartupState::Admission::kRefused)) {
      return StartupResult::kIncompatible;
    }
  }
  if (!DoInitWithHost(config, establish_host)) {
    return FinishCheckedStartup(attempt, InitFailureResult());
  }
  if (config.ios_aot_link && protocol == 3) {
    std::lock_guard<std::mutex> lock(startup_mutex_);
    attempt->ios_aot_link_ = true;
  }
  return FinishCheckedStartup(attempt, StartupResult::kAdmitted);
}

bool Updater::RequiresPreparedSelection() const {
  return required_selection_protocol_.load() > 1;
}

CheckedStartupAttempt Updater::NewStartupAttempt() {
  return std::make_shared<CheckedStartupState>();
}

bool Updater::IsCheckedStartup(const CheckedStartupAttempt& attempt) {
  std::lock_guard<std::mutex> lock(startup_mutex_);
  return attempt &&
         attempt->admission_ != CheckedStartupState::Admission::kUnarmed;
}

void Updater::RequireCheckedStartup(const CheckedStartupAttempt& attempt) {
  ArmCheckedStartup(attempt, false);
}

void Updater::TrackRawAdmission(const CheckedStartupAttempt& attempt,
                                StartupResult result) {
  if (!EnforcesInstalledPolicy()) {
    return;
  }
  switch (result) {
    case StartupResult::kAdmitted:
      ArmCheckedStartup(attempt, false);
      break;
    case StartupResult::kConfigurationRefused:
    case StartupResult::kIncompatible:
      ArmCheckedStartup(attempt, true);
      break;
    case StartupResult::kIntegrityRefused:
    case StartupResult::kUnconfigured:
      break;
  }
}

void Updater::ArmCheckedStartup(const CheckedStartupAttempt& attempt,
                                bool refused) {
  FML_DCHECK(attempt);
  std::lock_guard<std::mutex> lock(startup_mutex_);
  using Admission = CheckedStartupState::Admission;
  if (attempt->admission_ == Admission::kUnarmed) {
    attempt->admission_ = refused ? Admission::kRefused : Admission::kPending;
    current_startup_ = attempt;
  } else if (refused && attempt == current_startup_) {
    attempt->admission_ = Admission::kRefused;
  }
}

StartupResult Updater::FinishCheckedStartup(
    const CheckedStartupAttempt& attempt,
    StartupResult result) {
  std::lock_guard<std::mutex> lock(startup_mutex_);
  using Admission = CheckedStartupState::Admission;
  if (attempt->admission_ == Admission::kUnarmed && !current_startup_) {
    if (result == StartupResult::kAdmitted) {
      initialized_.store(true);
    }
    return result;
  }
  if (attempt != current_startup_ ||
      attempt->admission_ == Admission::kRefused) {
    return result == StartupResult::kAdmitted ? StartupResult::kIncompatible
                                              : result;
  }
  attempt->admission_ = result == StartupResult::kAdmitted
                            ? Admission::kAdmitted
                            : Admission::kRefused;
  if (result == StartupResult::kAdmitted) {
    initialized_.store(true);
  }
  return result;
}

void Updater::RefuseStartup(const CheckedStartupAttempt& attempt) {
  if (attempt) {
    FinishCheckedStartup(attempt, StartupResult::kConfigurationRefused);
  }
}

bool Updater::IsCurrentAdmitted(const CheckedStartupAttempt& attempt) const {
  std::lock_guard<std::mutex> lock(startup_mutex_);
  using Admission = CheckedStartupState::Admission;
  return !current_startup_
             ? !attempt || attempt->admission_ == Admission::kUnarmed
             : attempt == current_startup_ &&
                   attempt->admission_ == Admission::kAdmitted &&
                   !(attempt->ios_aot_link_ &&
                     prepared_recovery_failed_.load());
}

bool Updater::AllowsStartupWork(const CheckedStartupAttempt& attempt) const {
  if (!attempt && EnforcesInstalledPolicy()) {
    return false;
  }
  return IsCurrentAdmitted(attempt) && DynamicOperationAllowed() &&
         IsCurrentAdmitted(attempt);
}

bool Updater::AllowsStartupHost(const CheckedStartupAttempt& attempt) const {
  const auto pending = [&] {
    std::lock_guard<std::mutex> lock(startup_mutex_);
    using Admission = CheckedStartupState::Admission;
    if (!current_startup_) {
      return !attempt || attempt->admission_ == Admission::kUnarmed;
    }
    return attempt == current_startup_ &&
           attempt->admission_ == Admission::kPending;
  };
  return pending() && StartupIntegrityOpen() && pending();
}

bool Updater::CanReportStartup(const CheckedStartupAttempt& attempt) const {
  const bool hardened = EnforcesInstalledPolicy();
  {
    std::lock_guard<std::mutex> lock(startup_mutex_);
    if ((hardened || current_startup_) &&
        (!attempt || !attempt->confirmed_source_)) {
      return false;
    }
    if (attempt && attempt->confirmed_source_ &&
        (attempt->confirmed_source_->bundled_base || attempt->ios_aot_link_) &&
        prepared_recovery_failed_.load()) {
      return false;
    }
  }
  return DynamicOperationAllowed();
}

bool Updater::CommitStartupSource(const CheckedStartupAttempt& attempt,
                                  bool bundled_base,
                                  const std::string& identity,
                                  bool independently_proven_base) {
  if (identity.empty() || !AllowsStartupWork(attempt)) {
    return false;
  }
  const CheckedStartupState::Source source{bundled_base, identity};
  bool checked = false;
  {
    std::lock_guard<std::mutex> lock(startup_mutex_);
    checked = static_cast<bool>(current_startup_);
    if (checked) {
      if (attempt != current_startup_ ||
          attempt->admission_ != CheckedStartupState::Admission::kAdmitted ||
          attempt->consuming_ ||
          (attempt->confirmed_source_ &&
           *attempt->confirmed_source_ != source)) {
        return false;
      }
      attempt->consuming_ = true;
    }
  }
  // The current attempt reserves just this consumption. Rust commits outside
  // the attempt lock, and a later ordinary refusal cannot cancel its receipt.
  const bool committed =
      CommitLoadSource(bundled_base, identity, independently_proven_base);
  if (checked) {
    std::lock_guard<std::mutex> lock(startup_mutex_);
    attempt->consuming_ = false;
    if (committed) {
      attempt->confirmed_source_ = source;
    }
  }
  return committed;
}

bool Updater::CommitBundledRecoverySource(const std::string& identity) {
  return CommitLoadSource(true, identity, true);
}

bool Updater::ReuseStartupSource(const CheckedStartupAttempt& previous,
                                 const CheckedStartupAttempt& attempt) {
  std::optional<CheckedStartupState::Source> source;
  {
    std::lock_guard<std::mutex> lock(startup_mutex_);
    if (!current_startup_) {
      return true;
    }
    if (!previous || previous == attempt) {
      return false;
    }
    source = previous->confirmed_source_;
  }
  if (!source ||
      !CommitStartupSource(attempt, source->bundled_base, source->identity)) {
    return false;
  }
  std::lock_guard<std::mutex> lock(startup_mutex_);
  if (attempt->ios_aot_link_ && previous->aot_link_) {
    attempt->aot_link_ = previous->aot_link_;
    attempt->aot_link_->main_succeeded = false;
  }
  return true;
}

void Updater::RecordAotLink(const CheckedStartupAttempt& attempt,
                            const PreparedBootSource& source,
                            uint64_t linked_entries) {
  std::lock_guard<std::mutex> lock(startup_mutex_);
  if (!attempt || attempt != current_startup_ ||
      attempt->admission_ != CheckedStartupState::Admission::kAdmitted ||
      !attempt->ios_aot_link_ ||
      source.kind() != PreparedBootSource::Kind::kMemory ||
      !attempt->confirmed_source_ || attempt->confirmed_source_->bundled_base ||
      attempt->confirmed_source_->identity !=
          PreparedSourceIdentity(source.selection_id()) ||
      attempt->aot_link_) {
    return;
  }
  attempt->aot_link_ = AotLinkActivation{source.selection_id(),
                                         source.patch_number(), linked_entries};
  FML_LOG(INFO) << "Shorebird iOS AOT linked patch " << source.patch_number()
                << " selection " << source.selection_id() << " entries "
                << linked_entries;
}

std::optional<AotLinkActivation> Updater::CurrentAotLinkActivation() const {
  if (!DynamicOperationAllowed()) {
    return std::nullopt;
  }
  std::lock_guard<std::mutex> lock(startup_mutex_);
  if (!current_startup_ || prepared_recovery_failed_.load() ||
      current_startup_->admission_ !=
          CheckedStartupState::Admission::kAdmitted) {
    return std::nullopt;
  }
  return current_startup_->aot_link_;
}

void Updater::BindLaunchCallbacks(Settings& settings) {
  const auto attempt = settings.shorebird_startup_attempt;
#if SHOREBIRD_SECURITY_HARDENED
  if (!settings.shorebird_updater_configured) {
    return;
  }
#endif
  settings.shorebird_launch_success_callback = [attempt] {
    Instance().ReportLaunchSuccess(attempt);
  };
  settings.shorebird_launch_failure_callback = [attempt] {
    Instance().ReportLaunchFailure(attempt);
  };
  settings.shorebird_launch_deferred_callback =
      [attempt](const std::string& path) {
        return Instance().ReportLaunchDeferred(path, attempt);
      };
  if (attempt) {
    settings.shorebird_checked_main_result_callback =
        [attempt](bool succeeded) {
          auto& updater = Instance();
          if (!succeeded) {
            return updater.ReportLaunchFailure(attempt);
          }
          if (!updater.ReportLaunchSuccess(attempt)) {
            return false;
          }
          std::lock_guard<std::mutex> lock(startup_mutex_);
          if (attempt->aot_link_ && !prepared_recovery_failed_.load()) {
            auto& activation = *attempt->aot_link_;
            activation.main_succeeded = true;
            FML_LOG(INFO) << "Shorebird iOS AOT main succeeded for patch "
                          << activation.patch_number << " selection "
                          << activation.selection_id;
          }
          return true;
        };
  }
}

void Updater::RequireSelectionProtocol(const CheckedStartupAttempt& attempt,
                                       uint32_t protocol) {
  const auto required = std::max(protocol, 2u);
  auto previous = required_selection_protocol_.load();
  while (previous < required &&
         !required_selection_protocol_.compare_exchange_weak(previous,
                                                             required)) {
  }
  RequirePreparedBootSource(attempt);
}

void Updater::RequirePreparedBootSource(const CheckedStartupAttempt& attempt) {
  RequireCheckedStartup(attempt);
  prepared_sources_.store(true);
}

bool Updater::UsesPreparedBootSource() const {
  return prepared_sources_.load();
}

std::unique_ptr<PreparedBootSource> Updater::PrepareBootSource() {
  return nullptr;
}

std::unique_ptr<PreparedBootSource> Updater::PrepareStartupSource(
    const CheckedStartupAttempt& attempt) {
  if (!AllowsStartupWork(attempt)) {
    return nullptr;
  }
  auto source = PrepareBootSource();
  return AllowsStartupWork(attempt) ? std::move(source) : nullptr;
}

bool Updater::BeginBootSource(uint64_t selection_id,
                              const CheckedStartupAttempt& attempt) {
  if (!AllowsStartupWork(attempt) || !DoBeginBootSource(selection_id)) {
    return false;
  }
  launch_started_.store(true);
  return true;
}

bool Updater::AbortBootSource(uint64_t selection_id) {
  if (!DynamicOperationAllowed()) {
    return false;
  }
  if (DoAbortBootSource(selection_id)) {
    return true;
  }
  // Failed bookkeeping must not turn the subsequent base boot into a success
  // report for a candidate whose breadcrumb could not be cleared.
  prepared_recovery_failed_.store(true);
  return false;
}

bool Updater::AbortInvalidBootSource(uint64_t selection_id) {
  return DynamicOperationAllowed() && DoAbortInvalidBootSource(selection_id);
}

bool Updater::LoadPreparedBootSource(
    const CheckedStartupAttempt& attempt,
    const std::function<bool(PreparedBootSource&)>& load_patch,
    const std::function<bool()>& load_base) {
  if (!AllowsStartupWork(attempt)) {
    return false;
  }
  const bool hardened = EnforcesInstalledPolicy();
  if (prepared_recovery_failed_.load()) {
    // Retain the unresolved breadcrumb for crash recovery. A later engine
    // must not try the candidate again in this process.
    return !hardened && loaded_selection_id_.load() == 0 &&
           AllowsStartupWork(attempt) && load_base();
  }
  auto source = PrepareStartupSource(attempt);
  std::unique_lock<std::mutex> lock(prepared_load_mutex_);
  if (!AllowsStartupWork(attempt)) {
    return false;
  }
  enum class PatchLoad { kLoaded, kCommitRefused, kLoaderFailed };
  const auto run_patch = [&]() -> PatchLoad {
    if (hardened && source->kind() == PreparedBootSource::Kind::kPath) {
      // The PATH consumer commits the digest of its owned bytes.
      return AllowsStartupWork(attempt) && load_patch(*source)
                 ? PatchLoad::kLoaded
                 : PatchLoad::kLoaderFailed;
    }
    const auto identity = PreparedSourceIdentity(source->selection_id());
    if (hardened) {
      if (!CommitStartupSource(attempt, false, identity)) {
        return PatchLoad::kCommitRefused;
      }
      if (!load_patch(*source)) {
        if (loaded_selection_id_.load() == 0) {
          ReportLaunchFailure(attempt);
        }
        return PatchLoad::kLoaderFailed;
      }
      return PatchLoad::kLoaded;
    }
    const bool loaded = AllowsStartupWork(attempt) && load_patch(*source) &&
                        CommitStartupSource(attempt, false, identity);
    return loaded ? PatchLoad::kLoaded : PatchLoad::kLoaderFailed;
  };
  const auto run_base = [&] {
    if (hardened) {
      return AllowsStartupWork(attempt) && load_base();
    }
    return AllowsStartupWork(attempt) && load_base() &&
           CommitStartupSource(attempt, true, "B");
  };
  const auto can_retry_base = [&] {
    if (loaded_selection_id_.load() != 0 || prepared_recovery_failed_.load() ||
        !AllowsStartupWork(attempt)) {
      return false;
    }
    if (!hardened) {
      return true;
    }
    std::lock_guard<std::mutex> startup_lock(startup_mutex_);
    return attempt && attempt == current_startup_ &&
           attempt->admission_ == CheckedStartupState::Admission::kAdmitted &&
           !attempt->consuming_ && !attempt->confirmed_source_;
  };
  const auto retry_base = [&] {
    if (!can_retry_base()) {
      return false;
    }
    // Release the old lease before asking Rust for the current process choice.
    // A committed choice stays pinned there. Only an explicit BASE can recover.
    lock.unlock();
    source.reset();
    auto fallback = PrepareStartupSource(attempt);
    lock.lock();
    return fallback && fallback->kind() == PreparedBootSource::Kind::kBase &&
           can_retry_base() &&
           BeginBootSource(fallback->selection_id(), attempt) &&
           run_base();
  };
  if (!source) {
    // A Windows memory lease can become unavailable after preparation and
    // before it is acquired. Reopen the selection once without retrying a patch.
    return hardened && retry_base();
  }
  const auto loaded_id = loaded_selection_id_.load();
  if (loaded_id != 0) {
    // A running process cannot switch images when a later engine fails to
    // consume its frozen PATH/FD. Refuse that engine without aborting the
    // selection or executing bundled instructions alongside the loaded patch.
    return source->kind() != PreparedBootSource::Kind::kBase &&
           source->selection_id() == loaded_id &&
           BeginBootSource(loaded_id, attempt) &&
           run_patch() == PatchLoad::kLoaded;
  }
  if (prepared_recovery_failed_.load()) {
    return !hardened && AllowsStartupWork(attempt) && load_base();
  }
  if (BeginBootSource(source->selection_id(), attempt)) {
    if (source->kind() == PreparedBootSource::Kind::kBase) {
      return run_base();
    }
    const auto result = run_patch();
    if (result == PatchLoad::kLoaded) {
      loaded_selection_id_.store(source->selection_id());
      return true;
    }
    if (hardened) {
      // Once the loader runs it can have executed instructions from the
      // committed source. Only refusal before dispatch permits BASE recovery.
      return result == PatchLoad::kCommitRefused && retry_base();
    }
    if (!AbortBootSource(source->selection_id())) {
      return AllowsStartupWork(attempt) && load_base();
    }
  }
  return retry_base();
}

void Updater::ReportLaunchStart(const CheckedStartupAttempt& attempt) {
  if (UsesPreparedBootSource() || EnforcesInstalledPolicy() ||
      !AllowsStartupWork(attempt)) {
    // Only the checked loader-bound begin may start this selection.
    return;
  }
  // Guard: only the first engine in a process should promote next_boot →
  // current_boot in the Rust updater. See class-level comment for rationale.
  bool expected = false;
  if (!launch_started_.compare_exchange_strong(expected, true)) {
    return;
  }
  DoReportLaunchStart();
}

bool Updater::ReportLaunchSuccess(const CheckedStartupAttempt& attempt) {
  if (!CanReportStartup(attempt)) {
    return false;
  }
  // Guard: only report success once per process. Subsequent engines reuse
  // the same patch and don't need to re-confirm the boot. A boot already
  // reported as failed keeps that outcome, so the success is not forwarded.
  bool expected = false;
  if (launch_completed_.compare_exchange_strong(expected, true)) {
    DoReportLaunchSuccess();
    launch_report_finished_.store(true);
  }

  // Outside the guard above: a patch that failed to load already claimed it
  // from TryLoadFromPatch, and the base-code boot reaching here is the launch
  // that most needs a replacement patch. See the class comment.
  if (launch_report_finished_.load()) {
    MaybeStartUpdateThread(attempt);
  }
  return true;
}

void Updater::MaybeStartUpdateThread(const CheckedStartupAttempt& attempt) {
  // Two paths reach here and they do not share an invariant. After a
  // successful boot the success report has gone to the updater, so an
  // install can no longer retire the patch we booted and the patch check
  // names it. After a failed patch load the failure report claimed the
  // guard in ReportLaunchSuccess, nothing is recorded as booted, and the
  // process is running base code. See the class comment.
  // We do not support synchronous updates on launch;
  // users can implement custom check-for-updates using
  // package:shorebird_code_push.
  // https://github.com/shorebirdtech/shorebird/issues/950
  // Normal for a build that never configured the updater: Android only calls
  // ConfigureShorebird in release mode, and iOS skips it when the bundle has
  // no shorebird.yaml. Also covers an Init that failed.
  // Checked before the guard below so an engine that never configured cannot
  // claim it on behalf of one that did.
  if (prepared_recovery_failed_.load() || !initialized_.load() ||
      !AllowsStartupWork(attempt)) {
    FML_LOG(INFO) << "Shorebird updater not configured, not checking for "
                     "updates.";
    return;
  }
  if (update_thread_started_.load() || !ShouldAutoUpdate()) {
    return;
  }
  // Claim the worker only after the provider query and the independent grant.
  bool expected = false;
  if (AllowsStartupWork(attempt) &&
      update_thread_started_.compare_exchange_strong(expected, true)) {
    FML_LOG(INFO) << "Starting Shorebird update";
    StartUpdateThread();
  }
}

bool Updater::ReportLaunchFailure(const CheckedStartupAttempt& attempt) {
  if (!CanReportStartup(attempt)) {
    return false;
  }
  // Guard: only report failure once per process.
  bool expected = false;
  if (!launch_completed_.compare_exchange_strong(expected, true)) {
    return true;
  }
  if (attempt) {
    std::lock_guard<std::mutex> lock(startup_mutex_);
    if (attempt->ios_aot_link_) {
      // The process-wide VM gates cannot switch images after commitment.
      prepared_recovery_failed_.store(true);
      attempt->aot_link_.reset();
    }
  }
  DoReportLaunchFailure();
  launch_report_finished_.store(true);
  return true;
}

bool Updater::ReportLaunchDeferred(const std::string& expected_patch_path,
                                   const CheckedStartupAttempt& attempt) {
  if (!DynamicOperationAllowed()) {
    return false;
  }
  bool deferred;
  if (UsesPreparedBootSource()) {
    // Legacy deferral forbids every later preparation. Prepared interpreters
    // instead abort this exact token retryably, retaining encrypted content
    // and authorization while allowing a begun BASE in a fresh group.
    auto source = PrepareStartupSource(attempt);
    deferred = source && source->kind() == PreparedBootSource::Kind::kPath &&
               source->path() == expected_patch_path &&
               AbortBootSource(source->selection_id());
  } else {
    if (!EnforcesInstalledPolicy()) {
      bool expected = false;
      if (!launch_completed_.compare_exchange_strong(expected, true)) {
        return !prepared_recovery_failed_.load();
      }
    }
    deferred = DoReportLaunchDeferred(expected_patch_path);
  }
  if (!deferred) {
    prepared_recovery_failed_.store(true);
  }
  if (deferred && !EnforcesInstalledPolicy() && !UsesPreparedBootSource()) {
    launch_report_finished_.store(true);
  }
  return deferred;
}

#if SHOREBIRD_PLATFORM_SUPPORTED
// RealUpdater implementation - wraps the Rust C API

bool RealUpdater::SupportsPreparedBootSources() const {
#if (FML_OS_IOS && SHOREBIRD_MIXED_MODE && SHOREBIRD_SECURITY_HARDENED) || \
    FML_OS_LINUX || FML_OS_WIN ||                                          \
    (FML_OS_ANDROID && !SHOREBIRD_USE_INTERPRETER) ||                      \
    (FML_OS_MACOSX && !FML_OS_IOS && SHOREBIRD_SECURITY_HARDENED)
  return true;
#else
  return false;
#endif
}

std::string RealUpdater::UpdaterSecurityProfile() const {
  const char* profile = shorebird_compiled_security_profile();
  return profile == nullptr ? std::string() : std::string(profile);
}

std::string RealUpdater::IntegrityStatus() const {
  const char* status = shorebird_integrity_status();
  return status == nullptr ? std::string() : std::string(status);
}

StartupResult RealUpdater::AdmitInstalledYaml(const std::string& yaml) {
  ::flutter::shorebird::last_init_integrity_failure.clear();
#if !SHOREBIRD_SECURITY_HARDENED
  if (yaml.empty() && UpdaterSecurityProfile() == EngineSecurityProfile()) {
    return StartupResult::kUnconfigured;
  }
#endif
  return ReadAdmissionResult(shorebird_admit_installed_yaml(
      reinterpret_cast<const uint8_t*>(yaml.data()), yaml.size(),
      EngineSecurityProfile(), nullptr));
}

StartupResult RealUpdater::AdmitInstalledMacOSYaml(
    const std::string& yaml,
    const MacOSPolicyResource& resource) {
  ::flutter::shorebird::last_init_integrity_failure.clear();
  const auto locator = MacOSResourceLocator(resource);
  return ReadAdmissionResult(shorebird_admit_installed_yaml(
      reinterpret_cast<const uint8_t*>(yaml.data()), yaml.size(),
      EngineSecurityProfile(), &locator));
}

StartupResult RealUpdater::InitFailureResult() const {
  const auto failure = ReadAdmissionResult(shorebird_last_admission_result());
  return failure == StartupResult::kAdmitted
             ? StartupResult::kConfigurationRefused
             : failure;
}

bool RealUpdater::DynamicOperationAllowed() const {
  return shorebird_dynamic_operation_allowed();
}

bool RealUpdater::StartupIntegrityOpen() const {
  return shorebird_admission_open();
}

bool RealUpdater::ValidatePatchSource(const std::string& identity) const {
  return shorebird_validate_patch_source(
      reinterpret_cast<const uint8_t*>(identity.data()), identity.size());
}

bool RealUpdater::RejectStagedPatch(const std::string& identity) {
  return shorebird_reject_staged_patch(
      reinterpret_cast<const uint8_t*>(identity.data()), identity.size());
}

bool RealUpdater::CommitLoadSource(bool bundled_base,
                                   const std::string& identity,
                                   bool independently_proven_base) {
#if SHOREBIRD_SECURITY_HARDENED
  const auto* bytes = reinterpret_cast<const uint8_t*>(identity.data());
  if (independently_proven_base &&
      !shorebird_bind_bundled_base(bytes, identity.size())) {
    return false;
  }
  return shorebird_commit_load_source(bundled_base, bytes, identity.size(),
                                      independently_proven_base);
#else
  return true;
#endif
}

void RealUpdater::RecordConfigurationRefusal() {
  shorebird_record_configuration_refusal();
}

bool RealUpdater::DoInit(const AppConfig& config) {
  return DoInitWithHost(config, {});
}

bool RealUpdater::DoInitWithHost(const AppConfig& config,
                                 const EstablishShorebirdHost& establish_host) {
#if !SHOREBIRD_SECURITY_HARDENED
  if (establish_host) {
    return Updater::DoInitWithHost(config, establish_host);
  }
#endif
  if (config.ios_aot_link &&
      (!establish_host || config.selection_protocol != 3 ||
       !SupportsPreparedBootSources() || !EnforcesInstalledPolicy() ||
       config.max_native_image_bytes == 0)) {
    RecordConfigurationRefusal();
    return false;
  }
  if (config.selection_protocol == 3 &&
      !EnsurePlatformInstallationKeyProvider(config.app_storage_dir,
                                             config.installation_key_app_id)) {
    RecordConfigurationRefusal();
    return false;
  }
  // Convert paths to C strings
  std::vector<const char*> c_paths;
  c_paths.reserve(config.original_libapp_paths.size());
  for (const auto& path : config.original_libapp_paths) {
    c_paths.push_back(path.c_str());
  }

  AppParameters params;
  params.release_version = config.release_version.c_str();
  params.original_libapp_paths = c_paths.data();
  params.original_libapp_paths_size = static_cast<int>(c_paths.size());
  params.app_storage_dir = config.app_storage_dir.c_str();
  params.code_cache_dir = config.code_cache_dir.c_str();

  // Convert our FileCallbacks to the Rust struct
  ::FileCallbacks rust_callbacks;
  rust_callbacks.open = config.file_callbacks.open;
  rust_callbacks.read = config.file_callbacks.read;
  rust_callbacks.seek = config.file_callbacks.seek;
  rust_callbacks.close = config.file_callbacks.close;

  if (establish_host) {
    const ::FileCallbacks baseline =
        config.UsesPreparedSelection()
            ? ::FileCallbacks{config.release_baseline_callbacks.open,
                              config.release_baseline_callbacks.read,
                              config.release_baseline_callbacks.seek,
                              config.release_baseline_callbacks.close}
            : rust_callbacks;
    ShorebirdEngineOptions options = {};
    options.struct_size = sizeof(options);
    options.max_native_image_bytes = config.max_native_image_bytes;
#if FML_OS_IOS && SHOREBIRD_MIXED_MODE && SHOREBIRD_SECURITY_HARDENED
    if (config.ios_aot_link) {
      options.native_source_capability = 2;  // VERIFIED_MEMORY_V1
    }
#endif
    struct ReadinessAttempt {
      const EstablishShorebirdHost* pending;
      const std::string& scope;
    } attempt{&establish_host, config.release_scope_json};
    const auto locator =
        config.macos_resource
            ? std::optional(MacOSResourceLocator(*config.macos_resource))
            : std::nullopt;
    const auto initialize = config.selection_protocol == 3
                                ? shorebird_init_selection_v3_with_host
                                : shorebird_init_with_host;
    return initialize(
        &params, rust_callbacks, config.yaml_config.c_str(), &options,
        config.UsesPreparedSelection() ? config.release_scope_json.c_str()
                                     : nullptr,
        baseline,
        [](void* context, uint8_t* fingerprint) {
          auto& attempt = *static_cast<ReadinessAttempt*>(context);
          const auto* establish = std::exchange(attempt.pending, nullptr);
          return static_cast<int32_t>(
              establish && fingerprint
                  ? (*establish)(attempt.scope, fingerprint)
                  : HostReadiness::kConfigurationRefused);
        },
        &attempt, locator ? &*locator : nullptr);
  }

  if (config.UsesPreparedSelection()) {
    ::FileCallbacks baseline = {config.release_baseline_callbacks.open,
                                config.release_baseline_callbacks.read,
                                config.release_baseline_callbacks.seek,
                                config.release_baseline_callbacks.close};
    ShorebirdEngineOptions options = {};
    options.struct_size = sizeof(options);
#if FML_OS_WIN
    options.native_source_capability = 2;
#elif FML_OS_LINUX || (FML_OS_ANDROID && !SHOREBIRD_USE_INTERPRETER)
    options.native_source_capability = 1;
#endif
    options.max_native_image_bytes = config.max_native_image_bytes;
    const auto initialize = config.selection_protocol == 3
                                ? shorebird_init_selection_v3
                                : shorebird_init_selection_v2;
    return initialize(
        &params, rust_callbacks, config.yaml_config.c_str(), &options,
        config.release_scope_json.c_str(), baseline);
  }

  if (config.max_native_image_bytes != 0) {
#if FML_OS_LINUX || FML_OS_WIN ||                     \
    (FML_OS_ANDROID && !SHOREBIRD_USE_INTERPRETER) || \
    (FML_OS_MACOSX && !FML_OS_IOS && SHOREBIRD_SECURITY_HARDENED)
    ShorebirdEngineOptions options = {};
    options.struct_size = sizeof(options);
#if FML_OS_WIN
    options.native_source_capability = 2;  // VERIFIED_MEMORY_V1
#elif FML_OS_LINUX || FML_OS_ANDROID
    options.native_source_capability = 1;  // SEALED_FD_V1
#endif
    options.max_native_image_bytes = config.max_native_image_bytes;
    return shorebird_init_with_options(&params, rust_callbacks,
                                       config.yaml_config.c_str(), &options);
#else
    FML_LOG(ERROR)
        << "Prepared native sources are unsupported on this platform";
    return false;
#endif
  }
  return shorebird_init(&params, rust_callbacks, config.yaml_config.c_str());
}

bool RealUpdater::ResolveInterpreterKeyV3(uint64_t selection_id,
                                          const uint8_t* sha256,
                                          std::string_view key_id,
                                          uint8_t* out) {
  return shorebird_resolve_interpreter_key_v3(
      selection_id, sha256, 32,
      reinterpret_cast<const uint8_t*>(key_id.data()), key_id.size(), out, 32);
}

std::unique_ptr<PreparedBootSource> RealUpdater::PrepareBootSource() {
  if (!DynamicOperationAllowed()) {
    return nullptr;
  }
  ShorebirdBootSource source = {};
  source.struct_size = sizeof(source);
  source.fd = -1;
  if (!shorebird_prepare_boot_source(&source)) {
    shorebird_release_boot_source(&source);
    return nullptr;
  }
  const bool valid =
      source.selection_id != 0 &&
      ((source.kind == 0 && source.patch_number == 0 && source.fd == -1 &&
        !source.path) ||
       (source.kind == 1 && source.patch_number != 0 && source.fd == -1 &&
        source.path) ||
       (source.kind == 2 && source.patch_number != 0 && source.fd >= 0 &&
        !source.path && source.image_size != 0) ||
       (source.kind == 3 && source.patch_number != 0 && source.fd == -1 &&
        !source.path && source.image_size != 0));
  if (!valid) {
    shorebird_release_boot_source(&source);
    return nullptr;
  }
  std::shared_ptr<const uint8_t> memory;
  if (source.kind == 3) {
    ShorebirdBootMemory lease = {};
    lease.struct_size = sizeof(lease);
    if (!shorebird_acquire_boot_source_memory(source.selection_id, &lease) ||
        !lease.data || !lease.private_owner ||
        lease.length != source.image_size) {
      shorebird_release_boot_source_memory(&lease);
      shorebird_release_boot_source(&source);
      return nullptr;
    }
    memory = std::shared_ptr<const uint8_t>(
        lease.data, [lease](const uint8_t*) mutable {
          shorebird_release_boot_source_memory(&lease);
        });
  }
  char* context = shorebird_boot_selection_context_json(source.selection_id);
  std::string verified_context = context ? context : "";
  if (context) {
    shorebird_free_string(context);
  }
  auto result = std::make_unique<PreparedBootSource>(
      static_cast<PreparedBootSource::Kind>(source.kind), source.selection_id,
      source.patch_number, source.image_size, source.fd,
      source.path ? source.path : "", std::move(memory),
      std::move(verified_context));
  source.fd = -1;  // Ownership transferred to the C++ source.
  shorebird_release_boot_source(&source);
  return DynamicOperationAllowed() ? std::move(result) : nullptr;
}

bool RealUpdater::DoBeginBootSource(uint64_t selection_id) {
  return shorebird_begin_boot_source(selection_id);
}

bool RealUpdater::DoAbortBootSource(uint64_t selection_id) {
  return shorebird_abort_boot_source(selection_id,
                                     SHOREBIRD_BOOT_SOURCE_RETRYABLE);
}

bool RealUpdater::DoAbortInvalidBootSource(uint64_t selection_id) {
  return shorebird_abort_boot_source(selection_id,
                                     SHOREBIRD_BOOT_SOURCE_INVALID_IMAGE);
}

void RealUpdater::ValidateNextBootPatch() {
  shorebird_validate_next_boot_patch();
}

std::string RealUpdater::NextBootPatchPath() {
  char* c_path = shorebird_next_boot_patch_path();
  if (c_path == nullptr) {
    return "";
  }
  std::string path(c_path);
  shorebird_free_string(c_path);
  return path;
}

void RealUpdater::DoReportLaunchStart() {
  shorebird_report_launch_start();
}

void RealUpdater::DoReportLaunchSuccess() {
  shorebird_report_launch_success();
}

void RealUpdater::DoReportLaunchFailure() {
  shorebird_report_launch_failure();
}

bool RealUpdater::DoReportLaunchDeferred(
    const std::string& expected_patch_path) {
  return shorebird_report_launch_deferred(expected_patch_path.c_str());
}

bool RealUpdater::ShouldAutoUpdate() {
  return shorebird_should_auto_update();
}

void RealUpdater::StartUpdateThread() {
  shorebird_start_update_thread();
}
#endif  // SHOREBIRD_PLATFORM_SUPPORTED

// MockUpdater implementation - for testing

bool MockUpdater::DoInit(const AppConfig& config) {
  init_count_++;
  last_release_version_ = config.release_version;
  last_yaml_config_ = config.yaml_config;
  call_log_.push_back("Init");
  return init_result_;
}

void MockUpdater::ValidateNextBootPatch() {
  validate_count_++;
  call_log_.push_back("ValidateNextBootPatch");
}

std::string MockUpdater::NextBootPatchPath() {
  call_log_.push_back("NextBootPatchPath");
  return next_boot_patch_path_;
}

void MockUpdater::DoReportLaunchStart() {
  launch_start_count_++;
  call_log_.push_back("ReportLaunchStart");
}

void MockUpdater::DoReportLaunchSuccess() {
  launch_success_count_++;
  call_log_.push_back("ReportLaunchSuccess");
}

void MockUpdater::DoReportLaunchFailure() {
  launch_failure_count_++;
  call_log_.push_back("ReportLaunchFailure");
}

bool MockUpdater::DoReportLaunchDeferred(
    const std::string& expected_patch_path) {
  launch_deferred_count_++;
  call_log_.push_back("ReportLaunchDeferred");
  return launch_deferred_result_;
}

bool MockUpdater::ShouldAutoUpdate() {
  call_log_.push_back("ShouldAutoUpdate");
  return should_auto_update_;
}

void MockUpdater::StartUpdateThread() {
  start_update_thread_count_++;
  call_log_.push_back("StartUpdateThread");
}

void MockUpdater::Reset() {
  init_count_ = 0;
  validate_count_ = 0;
  launch_start_count_ = 0;
  launch_success_count_ = 0;
  launch_failure_count_ = 0;
  launch_deferred_count_ = 0;
  start_update_thread_count_ = 0;
  init_result_ = true;
  should_auto_update_ = false;
  launch_deferred_result_ = true;
  next_boot_patch_path_.clear();
  last_release_version_.clear();
  last_yaml_config_.clear();
  call_log_.clear();
}

}  // namespace shorebird
}  // namespace flutter
